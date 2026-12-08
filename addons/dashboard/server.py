#!/usr/bin/env python3
"""HomeGuard v2 — Router OS Web App for open-aot5222zy (port 8080).

Doorman-inspired feature parity + LAN Drop (LocalSend-style web share):
- Connected devices (/proc/net/arp + host /etc/hosts), duration, RX/TX bytes, battery %
- Admin PIN-protected 1-tap Pause/Resume Internet + Per-Device App Blocker (AdGuard Home)
- Per-device Bedtime Schedule (auto-enforced every 30s)
- New-Device Guard (auto-quarantine unknown MACs until approved)
- 1-tap Wake-on-LAN magic packets
- Router LED Night Mode (all /sys/class/leds/* ON/OFF) & CPU speed selector
- Live Airtel ISP Uptime & Ping panel (from local :8086 monitor)
- Built-in Web LAN Drop (LocalSend-style instant file/text share in RAM, auto-purges after 15m)
- Background auto-maintenance cleaner
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

AGH_BASE = os.environ.get("AGH_BASE", "http://127.0.0.1:3000")
ISP_BASE = os.environ.get("ISP_BASE", "http://127.0.0.1:8086")
HOST_HOSTS = os.environ.get("HOST_HOSTS", "/mnt/host-hosts")
STATE_FILE = Path(os.environ.get("HOMEGUARD_STATE", "/mnt/dashboard/state.json"))
DROP_DIR = Path("/tmp/landrop")
DROP_TTL_SEC = 900  # 15 minutes auto-delete
ADMIN_PIN = os.environ.get("HOMEGUARD_PIN", "1234")

APP_CATALOG = [
    ("youtube", "YouTube"),
    ("instagram", "Instagram"),
    ("tiktok", "TikTok"),
    ("snapchat", "Snapchat"),
    ("facebook", "Facebook"),
    ("roblox", "Roblox"),
    ("netflix", "Netflix"),
    ("reddit", "Reddit"),
    ("discord", "Discord"),
    ("twitter", "X / Twitter"),
]

FIRST_SEEN: dict[str, float] = {}
HEARTBEATS: dict[str, dict] = {}
STATE_LOCK = threading.Lock()
STATE: dict = {
    "guard_enabled": False,
    "approved_macs": [],
    "schedules": {},  # ip -> {"start": "22:00", "end": "07:00"}
    "aliases": {},  # mac -> custom friendly name
    "leds_off": False,
}

# Compact OUI prefix table (uppercase XX:XX:XX -> vendor) for zero-dependency offline lookup
OUI_VENDORS = {
    "C0:C7:DB": "Apple", "F0:18:98": "Apple", "3C:06:30": "Apple", "A4:83:E7": "Apple",
    "DC:A6:32": "Raspberry Pi", "B8:27:EB": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "C8:16:DA": "Realme / OPPO", "E8:5A:8B": "Xiaomi", "64:CC:2E": "Xiaomi",
    "78:86:2E": "Intel / PC", "00:1A:2B": "Samsung", "D0:22:BE": "Samsung",
    "FC:65:DE": "Amazon", "44:65:0D": "Amazon", "B0:CE:18": "OnePlus",
}

DNS_FINGERPRINTS = [
    (("icloud.com", "apple.com", "push-apple.com", "mzstatic.com"), "Apple device"),
    (("samsungcloud.com", "samsung.com", "samsungqbe.com"), "Samsung device"),
    (("miui.com", "xiaomi.com", "xiaomi.net"), "Xiaomi / Redmi"),
    (("heytapdl.com", "coloros.com", "oppomobile.com", "realme.com"), "Realme / OPPO"),
    (("windowsupdate.com", "msftconnecttest.com", "microsoft.com"), "Windows PC"),
    (("firetvcaptiveportal.com", "amazonvideo.com", "a2z.com"), "Amazon / Fire TV"),
    (("lgtvcommon.com", "lge.com"), "LG Smart TV"),
    (("connectivitycheck.gstatic.com", "googleapis.com", "android.clients.google.com"), "Android device"),
]


def identify_mac(mac: str) -> tuple[str, bool]:
    """Return (vendor_or_hint, is_randomized_private_mac)."""
    if not mac or len(mac) < 8:
        return ("", False)
    try:
        first_byte = int(mac.split(":")[0], 16)
        is_private = bool(first_byte & 0x02)
    except ValueError:
        is_private = False
    if is_private:
        return ("Private MAC", True)
    prefix = mac[:8].upper()
    return (OUI_VENDORS.get(prefix, ""), False)


def fingerprint_from_domains(ip: str) -> str:
    doms = _get_device_domains(ip, limit=30)
    names = [d["domain"] for d in doms]
    for suffixes, label in DNS_FINGERPRINTS:
        if any(any(n == s or n.endswith("." + s) for s in suffixes) for n in names):
            return label
    return ""
DROP_ITEMS: dict[str, dict] = {}  # id -> {id, name, sender, size, text, ts, path}


def load_state() -> None:
    if STATE_FILE.exists():
        try:
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                STATE.update(data)
        except Exception:
            pass


def save_state() -> None:
    try:
        STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        STATE_FILE.write_text(json.dumps(STATE, indent=2), encoding="utf-8")
    except OSError:
        pass


def _read_text(path: str, default: str = "") -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return default


def _ipt_bin() -> str:
    for candidate in ("iptables-legacy", "iptables"):
        if shutil.which(candidate):
            return candidate
    return "iptables"


def _run_ipt(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run([_ipt_bin(), "-w", "5"] + args, capture_output=True, text=True, check=False)


def ensure_iptables_chains() -> None:
    for chain in ("HOMEGUARD_BLOCK", "HOMEGUARD_ACCT"):
        _run_ipt(["-N", chain])
        if _run_ipt(["-C", "FORWARD", "-j", chain]).returncode != 0:
            _run_ipt(["-I", "FORWARD", "1", "-j", chain])


def _read_hostnames() -> dict[str, str]:
    names: dict[str, str] = {}
    for p in (HOST_HOSTS, "/etc/hosts"):
        for line in _read_text(p).splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].count(".") == 3 and not parts[0].startswith("127."):
                names[parts[0]] = parts[1]
    return names


def _read_arp_devices() -> list[dict]:
    hostnames = _read_hostnames()
    now = time.time()
    devices: list[dict] = []
    seen_ips: set[str] = set()

    for line in _read_text("/proc/net/arp").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        ip, _hw, flags, mac, _mask, dev = parts[:6]
        if dev != "br0" or mac == "00:00:00:00:00:00":
            continue
        seen_ips.add(ip)
        online = flags == "0x2"
        if online and ip not in FIRST_SEEN:
            FIRST_SEEN[ip] = now
        elif not online:
            FIRST_SEEN.pop(ip, None)
        devices.append({
            "ip": ip,
            "mac": mac.lower(),
            "name": hostnames.get(ip, ip),
            "online": online,
            "connected_sec": int(now - FIRST_SEEN[ip]) if ip in FIRST_SEEN else 0,
        })

    for ip, hb in HEARTBEATS.items():
        if ip not in seen_ips:
            devices.append({
                "ip": ip,
                "mac": hb.get("mac", ""),
                "name": hb.get("name") or hostnames.get(ip, ip),
                "online": (now - hb.get("ts", 0)) < 300,
                "connected_sec": int(now - FIRST_SEEN.get(ip, now)),
            })

    devices.sort(key=lambda d: (not d["online"], d["ip"]))
    return devices


def _read_wifi_stations() -> dict[str, dict]:
    """Read real per-MAC Wi-Fi byte counters & signal dBm from wlan0/wlan1 via `iw` (works with fc_mgr HW offload)."""
    stats: dict[str, dict] = {}
    iw_bin = shutil.which("iw")
    if not iw_bin:
        return stats
    for iface in ("wlan0", "wlan1"):
        res = subprocess.run([iw_bin, "dev", iface, "station", "dump"], capture_output=True, text=True, check=False)
        if res.returncode != 0:
            continue
        cur_mac = None
        for line in res.stdout.splitlines():
            s = line.strip()
            if s.startswith("Station "):
                parts = s.split()
                cur_mac = parts[1].lower() if len(parts) >= 2 else None
                if cur_mac and cur_mac not in stats:
                    stats[cur_mac] = {"rx_bytes": 0, "tx_bytes": 0, "signal": None, "band": "5G" if iface == "wlan0" else "2.4G"}
            elif cur_mac and s.startswith("rx bytes:"):
                try:
                    # AP rx = client upload
                    stats[cur_mac]["tx_bytes"] += int(s.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif cur_mac and s.startswith("tx bytes:"):
                try:
                    # AP tx = client download
                    stats[cur_mac]["rx_bytes"] += int(s.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif cur_mac and s.startswith("signal:"):
                val = s.split(":", 1)[1].strip().split()[0]
                try:
                    stats[cur_mac]["signal"] = int(val)
                except ValueError:
                    pass
    return stats


def _get_device_domains(ip: str, limit: int = 25) -> list[dict]:
    url = AGH_BASE.rstrip("/") + f"/control/querylog?search={urllib.parse.quote(ip)}&limit=100"
    res = _http_json(url)
    if not isinstance(res, dict):
        return []
    seen: set[str] = set()
    out: list[dict] = []
    for entry in res.get("data") or []:
        if entry.get("client") != ip:
            continue
        q = entry.get("question") or {}
        dom = str(q.get("name") or "").rstrip(".").lower()
        if not dom or dom in seen:
            continue
        seen.add(dom)
        reason = str(entry.get("reason") or "")
        out.append({
            "domain": dom,
            "blocked": reason.startswith("Filtered"),
            "reason": reason,
            "time": str(entry.get("time") or ""),
        })
        if len(out) >= limit:
            break
    return out


def set_domain_rule(domain: str, ip: str, block: bool) -> bool:
    dom = domain.strip().lower().lstrip("|").rstrip("^.")
    if not dom or " " in dom:
        return False
    status = _http_json(AGH_BASE.rstrip("/") + "/control/filtering/status")
    rules = list((status or {}).get("user_rules") or []) if isinstance(status, dict) else []
    rule = f"||{dom}^$client={ip}" if ip else f"||{dom}^"
    rules = [r for r in rules if r.strip() != rule]
    if block:
        rules.append(rule)
    res = _http_json(AGH_BASE.rstrip("/") + "/control/filtering/set_rules", {"rules": rules})
    return res is not None


def _sync_accounting(ips: list[str]) -> dict[str, dict[str, int]]:
    usage: dict[str, dict[str, int]] = {ip: {"rx_bytes": 0, "tx_bytes": 0} for ip in ips}
    out = _run_ipt(["-L", "HOMEGUARD_ACCT", "-v", "-n", "-x"]).stdout
    tracked_src, tracked_dst = set(), set()
    for line in out.splitlines()[2:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        try:
            nbytes = int(parts[1])
        except ValueError:
            continue
        src, dst = parts[7], parts[8]
        if src in usage:
            usage[src]["tx_bytes"] += nbytes
            tracked_src.add(src)
        if dst in usage:
            usage[dst]["rx_bytes"] += nbytes
            tracked_dst.add(dst)
    for ip in ips:
        if ip not in tracked_src:
            _run_ipt(["-A", "HOMEGUARD_ACCT", "-s", ip, "-j", "RETURN"])
        if ip not in tracked_dst:
            _run_ipt(["-A", "HOMEGUARD_ACCT", "-d", ip, "-j", "RETURN"])
    return usage


def _read_paused_ips() -> set[str]:
    paused: set[str] = set()
    out = _run_ipt(["-L", "HOMEGUARD_BLOCK", "-n"]).stdout
    for line in out.splitlines()[2:]:
        parts = line.split()
        if len(parts) >= 5 and parts[0] == "DROP" and parts[3] != "0.0.0.0/0":
            paused.add(parts[3])
    return paused


def set_device_paused(ip: str, paused: bool) -> None:
    ensure_iptables_chains()
    if paused:
        if _run_ipt(["-C", "HOMEGUARD_BLOCK", "-s", ip, "-j", "DROP"]).returncode != 0:
            _run_ipt(["-I", "HOMEGUARD_BLOCK", "1", "-s", ip, "-j", "DROP"])
        if _run_ipt(["-C", "HOMEGUARD_BLOCK", "-d", ip, "-j", "DROP"]).returncode != 0:
            _run_ipt(["-I", "HOMEGUARD_BLOCK", "1", "-d", ip, "-j", "DROP"])
    else:
        while _run_ipt(["-D", "HOMEGUARD_BLOCK", "-s", ip, "-j", "DROP"]).returncode == 0:
            pass
        while _run_ipt(["-D", "HOMEGUARD_BLOCK", "-d", ip, "-j", "DROP"]).returncode == 0:
            pass


def send_wol(mac: str) -> bool:
    clean = mac.replace(":", "").replace("-", "").strip()
    if len(clean) != 12:
        return False
    try:
        packet = b"\xff" * 6 + bytes.fromhex(clean) * 16
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.sendto(packet, ("192.168.1.255", 9))
        return True
    except Exception:
        return False


def set_leds(off: bool) -> None:
    val = "0" if off else "1"
    leds_root = Path("/sys/class/leds")
    if leds_root.exists():
        for led in leds_root.iterdir():
            b = led / "brightness"
            if b.exists():
                try:
                    b.write_text(val, encoding="utf-8")
                except OSError:
                    pass
    with STATE_LOCK:
        STATE["leds_off"] = off
        save_state()


def set_cpu_freq(khz: str) -> bool:
    if khz not in ("500000", "600000", "800000", "1000000", "1100000", "1200000"):
        return False
    try:
        Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_setspeed").write_text(khz, encoding="utf-8")
        return True
    except OSError:
        return False


def _http_json(url: str, payload: dict | None = None) -> dict | list | None:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            raw = resp.read().decode("utf-8", errors="ignore").strip()
            return json.loads(raw) if raw else {}
    except Exception:
        return None


def _get_agh_blocked_by_ip() -> dict[str, list[str]]:
    res = _http_json(AGH_BASE.rstrip("/") + "/control/clients")
    mapping: dict[str, list[str]] = {}
    if isinstance(res, dict):
        for c in res.get("clients") or []:
            svcs = c.get("blocked_services") or []
            for ident in c.get("ids") or []:
                mapping[ident] = list(svcs)
    return mapping


def set_device_blocked_apps(ip: str, name: str, apps: list[str]) -> bool:
    valid_ids = {aid for aid, _ in APP_CATALOG}
    clean_apps = [a for a in apps if a in valid_ids]
    clients_resp = _http_json(AGH_BASE.rstrip("/") + "/control/clients")
    existing = None
    if isinstance(clients_resp, dict):
        for c in clients_resp.get("clients") or []:
            if ip in (c.get("ids") or []):
                existing = c
                break
    client_obj = {
        "name": existing["name"] if existing else (name or ip),
        "ids": existing["ids"] if existing else [ip],
        "use_global_settings": True,
        "filtering_enabled": True,
        "use_global_blocked_services": len(clean_apps) == 0,
        "blocked_services": clean_apps,
        "blocked_services_schedule": {"time_zone": "UTC"},
    }
    if existing:
        res = _http_json(AGH_BASE.rstrip("/") + "/control/clients/update", {"name": existing["name"], "data": client_obj})
    else:
        res = _http_json(AGH_BASE.rstrip("/") + "/control/clients/add", client_obj)
    return res is not None


def _in_schedule(now_hm: str, start: str, end: str) -> bool:
    if start == end:
        return False
    if start < end:
        return start <= now_hm < end
    return now_hm >= start or now_hm < end


def background_worker() -> None:
    DROP_DIR.mkdir(parents=True, exist_ok=True)
    last_prune = 0.0
    while True:
        try:
            now = time.time()
            now_hm = datetime.now().strftime("%H:%M")
            devices = _read_arp_devices()

            # 1. Enforce bedtime schedules & new-device guard
            with STATE_LOCK:
                schedules = dict(STATE.get("schedules") or {})
                guard = bool(STATE.get("guard_enabled", False))
                approved = set(STATE.get("approved_macs") or [])

            for d in devices:
                ip, mac = d["ip"], d["mac"]
                if guard and mac and mac not in approved:
                    set_device_paused(ip, True)
                    continue
                sched = schedules.get(ip)
                if sched and sched.get("start") and sched.get("end"):
                    if _in_schedule(now_hm, sched["start"], sched["end"]):
                        set_device_paused(ip, True)

            # 2. Auto-expire LAN Drop files (>15 min)
            expired = [k for k, v in list(DROP_ITEMS.items()) if (now - v["ts"]) > DROP_TTL_SEC]
            for k in expired:
                item = DROP_ITEMS.pop(k, None)
                if item and item.get("path"):
                    try:
                        os.unlink(item["path"])
                    except OSError:
                        pass

            # 3. Auto-prune apk cache every 6 hours
            if (now - last_prune) > 21600:
                for p in Path("/var/cache/apk").glob("*"):
                    try:
                        p.unlink()
                    except OSError:
                        pass
                last_prune = now
        except Exception:
            pass
        time.sleep(30)


def collect_metrics() -> dict:
    mem: dict[str, int] = {}
    for line in _read_text("/proc/meminfo").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            parts = v.strip().split()
            if parts and parts[0].isdigit():
                mem[k.strip()] = int(parts[0])
    total_mb = round(mem.get("MemTotal", 0) / 1024, 1)
    avail_mb = round(mem.get("MemAvailable", 0) / 1024, 1)
    used_mb = round(max(total_mb - avail_mb, 0.0), 1)
    temp_raw = _read_text("/sys/class/thermal/thermal_zone0/temp")
    temp_c = round(int(temp_raw) / 1000.0, 1) if temp_raw.isdigit() else None
    cpu_khz = _read_text("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", "1200000")
    uptime_raw = _read_text("/proc/uptime").split()
    uptime_s = int(float(uptime_raw[0])) if uptime_raw else 0

    storage = {}
    for label, path in [("app", "/mnt/app"), ("root", "/"), ("usb", "/mnt/usb")]:
        if os.path.exists(path):
            try:
                du = shutil.disk_usage(path)
                storage[label] = {
                    "total_mb": round(du.total / (1024 * 1024), 1),
                    "free_mb": round(du.free / (1024 * 1024), 1),
                    "used_pct": round((du.used / du.total) * 100, 1) if du.total else 0.0,
                }
            except OSError:
                pass

    devices = _read_arp_devices()
    usage = _sync_accounting([d["ip"] for d in devices]) if devices else {}
    wifi_stats = _read_wifi_stations()
    paused_ips = _read_paused_ips() if devices else set()
    blocked_map = _get_agh_blocked_by_ip() if devices else {}
    isp = _http_json(ISP_BASE.rstrip("/") + "/api/isp")
    now = time.time()

    with STATE_LOCK:
        guard = bool(STATE.get("guard_enabled", False))
        approved = set(STATE.get("approved_macs") or [])
        schedules = dict(STATE.get("schedules") or {})
        aliases = dict(STATE.get("aliases") or {})
        leds_off = bool(STATE.get("leds_off", False))

    for d in devices:
        ip = d["ip"]
        mac = d["mac"]
        vendor, is_private = identify_mac(mac)
        hb = HEARTBEATS.get(ip)
        d["battery"] = hb.get("battery") if hb else None
        d["charging"] = hb.get("charging", False) if hb else False
        d["platform"] = hb.get("platform", "") if hb else ""
        if mac in aliases and aliases[mac]:
            d["name"] = aliases[mac]
        elif hb and hb.get("name"):
            d["name"] = hb["name"]
        elif d["name"].startswith("Unknown_") or d["name"] == ip:
            hint = fingerprint_from_domains(ip) or (vendor if vendor and not is_private else "")
            d["name"] = hint if hint else ("Private MAC (" + mac[-5:] + ")" if is_private else d["name"])
        d["vendor"] = vendor
        d["private_mac"] = is_private
        ws = wifi_stats.get(mac, {})
        ipt_rx = usage.get(ip, {}).get("rx_bytes", 0)
        ipt_tx = usage.get(ip, {}).get("tx_bytes", 0)
        d["rx_bytes"] = max(ws.get("rx_bytes", 0), ipt_rx)
        d["tx_bytes"] = max(ws.get("tx_bytes", 0), ipt_tx)
        d["signal"] = ws.get("signal")
        d["band"] = ws.get("band")
        d["paused"] = ip in paused_ips
        d["blocked_apps"] = blocked_map.get(ip, [])
        d["approved"] = (not guard) or (d["mac"] in approved)
        d["schedule"] = schedules.get(ip)

    drops = [
        {"id": v["id"], "name": v["name"], "sender": v["sender"], "size": v["size"], "text": v["text"], "age_sec": int(now - v["ts"])}
        for v in sorted(DROP_ITEMS.values(), key=lambda x: x["ts"], reverse=True)
    ]

    return {
        "hostname": socket.gethostname(),
        "alpine": _read_text("/etc/alpine-release", "unknown"),
        "kernel": os.uname().release,
        "arch": os.uname().machine,
        "uptime_sec": uptime_s,
        "temp_c": temp_c,
        "cpu_khz": cpu_khz,
        "leds_off": leds_off,
        "guard_enabled": guard,
        "memory": {"total_mb": total_mb, "used_mb": used_mb, "avail_mb": avail_mb},
        "storage": storage,
        "isp": isp,
        "devices": devices,
        "drops": drops,
        "app_catalog": [{"id": aid, "label": label} for aid, label in APP_CATALOG],
    }


HTML_PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
<title>HomeGuard v2 - open-aot5222zy</title>
<style>
  :root {
    color-scheme: light dark;
    --paper: #eef2f6;
    --raise: #f8fafc;
    --ink: #0f172a;
    --ink-2: #334155;
    --ink-3: #64748b;
    --rule: rgba(15, 23, 42, 0.14);
    --rule-soft: rgba(15, 23, 42, 0.08);
    --signal: #e11d48;
    --caution: #2563eb;
    --sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Helvetica Neue", "Segoe UI", system-ui, sans-serif;
    --mono: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
    --out: cubic-bezier(0.23, 1, 0.32, 1);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --paper: #0b1120;
      --raise: #111a2e;
      --ink: #f1f5f9;
      --ink-2: #cbd5e1;
      --ink-3: #94a3b8;
      --rule: rgba(241, 245, 249, 0.16);
      --rule-soft: rgba(241, 245, 249, 0.08);
      --signal: #fb7185;
      --caution: #60a5fa;
    }
  }

  * { box-sizing: border-box; }
  html { font-size: 18px; -webkit-text-size-adjust: 100%; }
  body {
    margin: 0;
    background: var(--paper);
    color: var(--ink);
    font-family: var(--sans);
    font-size: 17px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
    -webkit-tap-highlight-color: transparent;
    min-height: 100vh;
  }
  .wrap {
    max-width: 1080px;
    margin: 0 auto;
    padding: max(32px, env(safe-area-inset-top)) clamp(18px, 4vw, 40px) 96px;
  }
  .mono, .num { font-family: var(--mono); font-variant-numeric: tabular-nums; }
  :focus-visible { outline: 2px solid var(--ink); outline-offset: 2px; border-radius: 3px; }

  /* masthead */
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    justify-content: space-between;
    gap: 16px 24px;
    padding-bottom: 20px;
    border-bottom: 1px solid var(--ink);
  }
  h1 {
    margin: 0;
    font-size: clamp(1.9rem, 5vw, 2.6rem);
    font-weight: 600;
    letter-spacing: -0.035em;
    line-height: 1;
  }
  h1 sup {
    font-family: var(--mono);
    font-size: 0.8rem;
    font-weight: 500;
    letter-spacing: 0;
    color: var(--ink-3);
    vertical-align: top;
    margin-left: 4px;
  }
  .meta {
    margin-top: 10px;
    font-family: var(--mono);
    font-size: 0.74rem;
    color: var(--ink-3);
    display: flex;
    gap: 8px;
    align-items: center;
    flex-wrap: wrap;
  }
  .link-state {
    width: 7px; height: 7px;
    background: var(--ink);
    border-radius: 50%;
    flex-shrink: 0;
  }
  .link-state.err { background: var(--signal); }

  /* buttons */
  button { font: inherit; color: inherit; }
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    min-height: 34px;
    padding: 0 14px;
    background: transparent;
    border: 1px solid var(--rule);
    border-radius: 6px;
    font-size: 0.82rem;
    font-weight: 500;
    color: var(--ink);
    text-decoration: none;
    cursor: pointer;
    user-select: none;
    white-space: nowrap;
    transition: transform 140ms var(--out), background-color 140ms var(--out), border-color 140ms var(--out), color 140ms var(--out);
  }
  .btn:active { transform: scale(0.97); }
  @media (hover: hover) and (pointer: fine) {
    .btn:hover { border-color: var(--ink); }
  }
  .btn.solid { background: var(--ink); border-color: var(--ink); color: var(--paper); }
  .btn.sm { min-height: 30px; padding: 0 11px; font-size: 0.78rem; }
  .btn.quiet { border-color: transparent; color: var(--ink-2); padding: 0 8px; }
  .btn.alert { color: var(--signal); border-color: color-mix(in srgb, var(--signal) 45%, transparent); }
  .btn.on { background: var(--ink); color: var(--paper); border-color: var(--ink); }
  .btn svg { width: 14px; height: 14px; stroke: currentColor; fill: none; stroke-width: 1.7; stroke-linecap: round; stroke-linejoin: round; }

  /* services */
  .dock {
    display: flex;
    flex-wrap: wrap;
    gap: 4px 22px;
    padding: 14px 0;
    border-bottom: 1px solid var(--rule);
    font-size: 0.82rem;
  }
  .dock a {
    color: var(--ink-2);
    text-decoration: none;
    padding: 4px 0;
    transition: color 140ms var(--out);
  }
  .dock a span { font-family: var(--mono); font-size: 0.72rem; color: var(--ink-3); margin-left: 6px; }
  @media (hover: hover) and (pointer: fine) { .dock a:hover { color: var(--ink); } }

  /* readout */
  .stats {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    border-bottom: 1px solid var(--rule);
  }
  .stat {
    padding: 22px 18px 20px 0;
    min-width: 0;
  }
  .stat + .stat { padding-left: 18px; border-left: 1px solid var(--rule-soft); }
  .stat-l { font-size: 0.78rem; color: var(--ink-3); }
  .stat-v {
    margin-top: 8px;
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    font-size: 1.55rem;
    font-weight: 400;
    letter-spacing: -0.03em;
    line-height: 1.1;
    white-space: nowrap;
  }
  .stat-v small { font-size: 0.72rem; color: var(--ink-3); letter-spacing: 0; margin-left: 3px; }
  .stat-v.warn { color: var(--caution); }
  .stat-v.err { color: var(--signal); }
  .gauge { height: 2px; background: var(--rule-soft); margin-top: 14px; }
  .gauge i { display: block; height: 100%; background: var(--ink); transition: width 400ms var(--out); }
  .gauge i.warn { background: var(--caution); }
  .gauge i.err { background: var(--signal); }
  .stat-s { margin-top: 8px; font-family: var(--mono); font-size: 0.7rem; color: var(--ink-3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  @media (max-width: 880px) {
    .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .stat, .stat + .stat { padding: 18px 14px 16px 0; border-left: 0; border-bottom: 1px solid var(--rule-soft); }
    .stat:nth-child(even) { padding-left: 14px; border-left: 1px solid var(--rule-soft); }
    .stat:last-child { grid-column: 1 / -1; border-bottom: 0; padding-left: 0; border-left: 0; }
  }

  /* admin strip */
  .admin-bar {
    display: none;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 12px 28px;
    padding: 14px 0;
    border-bottom: 1px solid var(--rule);
  }
  body.admin .admin-bar { display: flex; }
  .admin-bar .grp { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 10px; }
  .grp-l { font-size: 0.78rem; color: var(--ink-3); margin-right: 2px; }
  .seg { display: inline-flex; border: 1px solid var(--rule); border-radius: 6px; overflow: hidden; }
  .seg button {
    background: transparent;
    border: 0;
    border-left: 1px solid var(--rule);
    min-height: 32px;
    padding: 0 12px;
    font-family: var(--mono);
    font-size: 0.76rem;
    color: var(--ink-2);
    cursor: pointer;
    transition: background-color 140ms var(--out), color 140ms var(--out), transform 140ms var(--out);
  }
  .seg button:first-child { border-left: 0; }
  .seg button:active { transform: scale(0.97); }
  .seg button.on { background: var(--ink); color: var(--paper); }

  /* sections */
  .sect-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 6px 16px;
    margin: 44px 0 4px;
  }
  .sect-head h2 { margin: 0; font-size: 1.05rem; font-weight: 600; letter-spacing: -0.015em; }
  .sect-head h2 .num { font-weight: 400; color: var(--ink-3); font-size: 0.82rem; margin-left: 8px; letter-spacing: 0; }
  .note { font-size: 0.78rem; color: var(--ink-3); }

  /* lan drop */
  .drop-tools {
    display: grid;
    grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr);
    gap: 14px;
    padding: 14px 0 18px;
    border-bottom: 1px solid var(--rule);
  }
  @media (max-width: 720px) { .drop-tools { grid-template-columns: 1fr; } }
  .say { display: flex; gap: 8px; }
  input[type="text"], input[type="password"], input[type="time"] {
    font: inherit;
    font-size: 0.9rem;
    color: var(--ink);
    background: var(--raise);
    border: 1px solid var(--rule);
    border-radius: 6px;
    padding: 0 12px;
    min-height: 40px;
    min-width: 0;
    outline: none;
    transition: border-color 140ms var(--out);
  }
  input:focus { border-color: var(--ink); }
  input::placeholder { color: var(--ink-3); }
  .say input { flex: 1; }
  .dropzone {
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 40px;
    padding: 0 12px;
    border: 1px dashed var(--ink-3);
    border-radius: 6px;
    font-size: 0.82rem;
    color: var(--ink-2);
    text-align: center;
    cursor: pointer;
    transition: border-color 140ms var(--out), background-color 140ms var(--out), color 140ms var(--out);
  }
  .dropzone:hover, .dropzone.drag { border-color: var(--ink); border-style: solid; background: var(--raise); color: var(--ink); }
  .drop-item {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px 16px;
    padding: 12px 0;
    border-bottom: 1px solid var(--rule-soft);
  }
  .drop-main { flex: 1 1 260px; min-width: 0; }
  .drop-text { font-family: var(--mono); font-size: 0.82rem; display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .drop-meta { display: flex; align-items: center; gap: 6px; font-size: 0.74rem; color: var(--ink-3); font-family: var(--mono); }
  .drop-meta .sep { margin-right: 6px; }
  .empty { padding: 18px 0; font-size: 0.86rem; color: var(--ink-3); }

  /* devices */
  .dev {
    display: grid;
    grid-template-columns: minmax(0, 1.5fr) minmax(0, 1.4fr) auto;
    align-items: center;
    gap: 6px 28px;
    padding: 18px 0 18px 14px;
    border-bottom: 1px solid var(--rule-soft);
    position: relative;
  }
  .dev::before {
    content: "";
    position: absolute;
    left: 0; top: 18px; bottom: 18px;
    width: 2px;
    background: var(--ink);
  }
  .dev.offline::before { background: var(--rule); }
  .dev.paused::before { background: var(--signal); }
  .dev-name { font-size: 1rem; font-weight: 600; letter-spacing: -0.01em; display: flex; gap: 8px; align-items: baseline; flex-wrap: wrap; }
  .dev-name b { font-weight: 600; overflow: hidden; text-overflow: ellipsis; max-width: 100%; }
  .dev.offline .dev-name b { color: var(--ink-3); }
  .flag { font-size: 0.72rem; font-weight: 500; color: var(--caution); }
  .flag.red { color: var(--signal); }
  .dev-meta { margin-top: 3px; font-family: var(--mono); font-size: 0.72rem; color: var(--ink-3); word-break: break-all; }
  .dev-nums { display: flex; gap: 26px; }
  .dn .dl { display: block; font-size: 0.7rem; color: var(--ink-3); }
  .dn .dv { display: block; font-family: var(--mono); font-variant-numeric: tabular-nums; font-size: 0.86rem; margin-top: 1px; }
  .batt { font-family: var(--mono); font-variant-numeric: tabular-nums; font-size: 0.8rem; color: var(--ink-2); text-align: right; white-space: nowrap; }
  .batt.low { color: var(--signal); }
  .batt .bar { display: block; height: 2px; width: 44px; background: var(--rule-soft); margin: 6px 0 0 auto; }
  .batt .bar i { display: block; height: 100%; background: var(--ink); }
  .batt.low .bar i { background: var(--signal); }
  .batt.na { color: var(--ink-3); }
  .controls { grid-column: 1 / -1; display: none; flex-direction: column; gap: 12px; padding-top: 12px; }
  body.admin .controls { display: flex; }
  .ctrl-row { display: flex; flex-wrap: wrap; gap: 6px; }
  .apps-l { font-size: 0.74rem; color: var(--ink-3); margin-bottom: 6px; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; }
  .chip {
    min-height: 28px;
    padding: 0 10px;
    background: transparent;
    border: 1px solid var(--rule);
    border-radius: 99px;
    font-size: 0.76rem;
    color: var(--ink-2);
    cursor: pointer;
    transition: transform 140ms var(--out), background-color 140ms var(--out), color 140ms var(--out), border-color 140ms var(--out);
  }
  .chip:active { transform: scale(0.97); }
  @media (hover: hover) and (pointer: fine) { .chip:hover { border-color: var(--ink); } }
  .chip.blocked { background: var(--signal); border-color: var(--signal); color: #fff; text-decoration: line-through; text-decoration-thickness: 1px; }
  @media (max-width: 760px) {
    .dev { grid-template-columns: minmax(0, 1fr) auto; }
    .dev-nums { grid-column: 1 / -1; grid-row: 2; gap: 24px; margin-top: 8px; }
  }

  /* modal */
  .scrim {
    position: fixed; inset: 0; z-index: 100;
    display: flex; align-items: center; justify-content: center;
    padding: 16px;
    background: rgba(10, 10, 10, 0.45);
    opacity: 0; visibility: hidden;
    transition: opacity 180ms var(--out), visibility 0s linear 180ms;
  }
  .scrim.open { opacity: 1; visibility: visible; transition-delay: 0s; }
  .modal {
    width: 100%; max-width: 380px;
    background: var(--paper);
    border: 1px solid var(--ink);
    border-radius: 10px;
    padding: 22px;
    transform: translateY(8px) scale(0.98);
    transition: transform 220ms var(--out);
  }
  .scrim.open .modal { transform: none; }
  .modal h3 { margin: 0 0 6px; font-size: 1.1rem; letter-spacing: -0.02em; }
  .modal p { margin: 0 0 16px; font-size: 0.84rem; color: var(--ink-2); }
  .modal-err { display: none; margin-bottom: 12px; font-size: 0.82rem; color: var(--signal); }
  .modal-err.show { display: block; }
  .field { display: flex; flex-direction: column; gap: 6px; margin-bottom: 14px; }
  .field label { font-size: 0.76rem; color: var(--ink-3); }
  .pin-input { width: 100%; font-family: var(--mono) !important; font-size: 1.3rem !important; letter-spacing: 0.3em; text-align: center; }
  .field-row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .presets { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 16px; }
  .modal-actions { display: flex; justify-content: flex-end; gap: 8px; }

  /* toasts */
  .toast-stack { position: fixed; right: 20px; bottom: max(20px, env(safe-area-inset-bottom)); display: flex; flex-direction: column; align-items: flex-end; gap: 8px; z-index: 200; pointer-events: none; }
  @media (max-width: 520px) { .toast-stack { left: 14px; right: 14px; align-items: stretch; } }
  .toast {
    background: var(--ink); color: var(--paper);
    padding: 10px 14px; border-radius: 6px;
    font-size: 0.82rem;
    animation: toast-in 220ms var(--out);
    transition: opacity 180ms var(--out), transform 180ms var(--out);
  }
  .toast.err { background: var(--signal); color: #fff; }
  @keyframes toast-in { from { opacity: 0; transform: translateY(8px); } }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>HomeGuard<sup>v2</sup></h1>
      <div class="meta"><span class="link-state" id="liveDot" title="Telemetry connected"></span><span id="meta">Connecting to router</span></div>
    </div>
    <button class="btn" id="adminBtn" onclick="onAdminBtn()"><span id="adminBtnLabel">Admin login</span></button>
  </header>

  <nav class="dock" aria-label="Router services">
    <a href="http://192.168.1.1:3000/" target="_blank" rel="noopener">AdGuard<span>:3000</span></a>
    <a href="http://192.168.1.1:3923/" target="_blank" rel="noopener">Copyparty<span>:3923</span></a>
    <a href="http://192.168.1.1:8082/" target="_blank" rel="noopener">MicroBin<span>:8082</span></a>
    <a href="http://192.168.1.1:8085/" target="_blank" rel="noopener">Gotify<span>:8085</span></a>
    <a href="http://192.168.1.1:8086/" target="_blank" rel="noopener">ISP logger<span>:8086</span></a>
  </nav>

  <section class="stats" id="stats" aria-label="System telemetry"></section>

  <section class="admin-bar" id="adminBar" aria-label="Admin hardware controls"></section>

  <div class="sect-head">
    <h2>LAN Drop<span class="num" id="dropCount">0 active</span></h2>
    <span class="note">Held in RAM, deleted after 15 minutes</span>
  </div>
  <section aria-label="LAN Drop">
    <div class="drop-tools">
      <div class="say">
        <input type="text" id="dropText" placeholder="Paste a link or note to share on Wi-Fi" autocomplete="off" />
        <button class="btn solid" onclick="sendDropText()">Share</button>
      </div>
      <div class="dropzone" id="dropZone" onclick="document.getElementById('dropFile').click()">
        <span id="dropZoneLabel">Drop a file or click to upload (max 25 MB)</span>
        <input type="file" id="dropFile" hidden onchange="sendDropFile(this.files[0])" />
      </div>
    </div>
    <div id="dropList"><div class="empty">Nothing shared right now.</div></div>
  </section>

  <div class="sect-head">
    <h2>Network clients<span class="num" id="devCount">0</span></h2>
    <span class="note num" id="syncTime"></span>
  </div>
  <section id="devices" aria-label="Connected devices"></section>
</div>

<div class="scrim" id="pinModal" onclick="backdropClose(event,'pinModal')">
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="pinTitle">
    <h3 id="pinTitle">Admin PIN</h3>
    <p>Unlocks pause, app blocking, bedtime and hardware switches for this browser session.</p>
    <div class="modal-err" id="pinErr"></div>
    <form onsubmit="submitPin(event)">
      <div class="field">
        <label for="pinInput">PIN</label>
        <input type="password" id="pinInput" class="pin-input" inputmode="numeric" autocomplete="off" required />
      </div>
      <div class="modal-actions">
        <button type="button" class="btn quiet" onclick="closeModal('pinModal')">Cancel</button>
        <button type="submit" class="btn solid">Unlock</button>
      </div>
    </form>
  </div>
</div>

<div class="scrim" id="bedModal" onclick="backdropClose(event,'bedModal')">
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="bedTitle">
    <h3 id="bedTitle">Bedtime</h3>
    <p id="bedTarget">Device</p>
    <form onsubmit="submitBedtime(event)">
      <div class="field-row">
        <div class="field">
          <label for="bedStart">Pause at</label>
          <input type="time" id="bedStart" required />
        </div>
        <div class="field">
          <label for="bedEnd">Resume at</label>
          <input type="time" id="bedEnd" required />
        </div>
      </div>
      <div class="presets">
        <button type="button" class="btn sm mono" onclick="applyBedPreset('21:00','06:30')">21:00-06:30</button>
        <button type="button" class="btn sm mono" onclick="applyBedPreset('22:00','07:00')">22:00-07:00</button>
        <button type="button" class="btn sm mono" onclick="applyBedPreset('23:00','07:00')">23:00-07:00</button>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn alert" id="bedClearBtn" onclick="clearBedtime()" style="margin-right:auto;display:none;">Clear</button>
        <button type="button" class="btn quiet" onclick="closeModal('bedModal')">Cancel</button>
        <button type="submit" class="btn solid">Save</button>
      </div>
    </form>
  </div>
</div>

<div class="toast-stack" id="toasts" aria-live="polite"></div>

<script>
let adminPin = sessionStorage.getItem('hg_pin') || '';
let lastData = null;
let bedDeviceIp = '';

if (adminPin) document.body.classList.add('admin');

function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function fmtBytes(b) {
  b = Number(b || 0);
  if (b < 1024) return b + ' B';
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
  if (b < 1073741824) return (b / 1048576).toFixed(1) + ' MB';
  return (b / 1073741824).toFixed(2) + ' GB';
}

function fmtDur(s) {
  s = Number(s || 0);
  if (!s) return '0m';
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d) return d + 'd ' + h + 'h';
  return h ? h + 'h ' + m + 'm' : m + 'm';
}

function toast(msg, kind) {
  const stack = document.getElementById('toasts');
  const el = document.createElement('div');
  el.className = 'toast ' + (kind || '');
  el.textContent = msg;
  stack.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transform = 'translateY(6px)';
    setTimeout(() => el.remove(), 190);
  }, 2600);
}

function openModal(id) {
  document.getElementById(id).classList.add('open');
}

function closeModal(id) {
  document.getElementById(id).classList.remove('open');
}

function backdropClose(ev, id) {
  if (ev.target.id === id) closeModal(id);
}

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    closeModal('pinModal');
    closeModal('bedModal');
  }
});

function updateAdminBtn() {
  const btn = document.getElementById('adminBtn');
  const lbl = document.getElementById('adminBtnLabel');
  if (adminPin) {
    btn.className = 'btn on';
    lbl.textContent = 'Admin on. Lock';
  } else {
    btn.className = 'btn';
    lbl.textContent = 'Admin login';
  }
}

function onAdminBtn() {
  if (adminPin) {
    adminPin = '';
    sessionStorage.removeItem('hg_pin');
    document.body.classList.remove('admin');
    updateAdminBtn();
    toast('Admin locked');
    return;
  }
  const err = document.getElementById('pinErr');
  err.classList.remove('show');
  err.textContent = '';
  const inp = document.getElementById('pinInput');
  inp.value = '';
  openModal('pinModal');
  setTimeout(() => inp.focus(), 40);
}

function submitPin(ev) {
  ev.preventDefault();
  const val = document.getElementById('pinInput').value.trim();
  if (!val) return;
  adminPin = val;
  sessionStorage.setItem('hg_pin', val);
  document.body.classList.add('admin');
  updateAdminBtn();
  closeModal('pinModal');
  toast('Admin unlocked');
  refresh();
}

async function postAdmin(path, body, okMsg) {
  try {
    const r = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Pin': adminPin },
      body: JSON.stringify(body)
    });
    if (r.status === 401) {
      adminPin = '';
      sessionStorage.removeItem('hg_pin');
      document.body.classList.remove('admin');
      updateAdminBtn();
      const err = document.getElementById('pinErr');
      err.textContent = 'Wrong PIN. Try again.';
      err.classList.add('show');
      document.getElementById('pinInput').value = '';
      openModal('pinModal');
      setTimeout(() => document.getElementById('pinInput').focus(), 40);
      toast('Wrong PIN', 'err');
      return false;
    }
    if (!r.ok) {
      toast('Action failed (HTTP ' + r.status + ')', 'err');
      return false;
    }
    if (okMsg) toast(okMsg);
    await refresh();
    return true;
  } catch (e) {
    toast('Router unreachable', 'err');
    return false;
  }
}

function openBedtime(ip) {
  const dev = (lastData && lastData.devices || []).find(x => x.ip === ip);
  bedDeviceIp = ip;
  document.getElementById('bedTarget').textContent = (dev ? dev.name + ' (' + ip + ')' : ip) + ' loses internet every day inside this window.';
  document.getElementById('bedStart').value = (dev && dev.schedule && dev.schedule.start) ? dev.schedule.start : '22:00';
  document.getElementById('bedEnd').value = (dev && dev.schedule && dev.schedule.end) ? dev.schedule.end : '07:00';
  document.getElementById('bedClearBtn').style.display = (dev && dev.schedule) ? 'inline-flex' : 'none';
  openModal('bedModal');
}

function applyBedPreset(s, e) {
  document.getElementById('bedStart').value = s;
  document.getElementById('bedEnd').value = e;
}

async function submitBedtime(ev) {
  ev.preventDefault();
  const start = document.getElementById('bedStart').value;
  const end = document.getElementById('bedEnd').value;
  if (!bedDeviceIp || !start || !end) return;
  closeModal('bedModal');
  await postAdmin('/api/admin/schedule', { ip: bedDeviceIp, start, end }, 'Bedtime set ' + start + '-' + end);
}

async function clearBedtime() {
  if (!bedDeviceIp) return;
  closeModal('bedModal');
  await postAdmin('/api/admin/schedule', { ip: bedDeviceIp, start: '', end: '' }, 'Bedtime cleared');
}

async function toggleApp(ip, appId) {
  const dev = (lastData && lastData.devices || []).find(x => x.ip === ip);
  if (!dev) return;
  const set = new Set(dev.blocked_apps || []);
  const wasBlocked = set.has(appId);
  if (wasBlocked) set.delete(appId); else set.add(appId);
  const label = ((lastData.app_catalog || []).find(a => a.id === appId) || { label: appId }).label;
  await postAdmin('/api/admin/apps', { ip: dev.ip, name: dev.name, apps: Array.from(set) }, (wasBlocked ? 'Unblocked ' : 'Blocked ') + label + ' for ' + dev.name);
}

async function sendDropText() {
  const el = document.getElementById('dropText');
  const text = el.value.trim();
  if (!text) return;
  const r = await fetch('/api/drop/text', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text })
  });
  if (r.ok) {
    el.value = '';
    toast('Shared');
    await refresh();
  } else {
    toast('Could not share text', 'err');
  }
}

async function sendDropFile(file) {
  if (!file) return;
  const lbl = document.getElementById('dropZoneLabel');
  lbl.textContent = 'Uploading ' + file.name;
  try {
    const r = await fetch('/api/drop/file?name=' + encodeURIComponent(file.name), { method: 'POST', body: file });
    if (r.ok) {
      toast('Uploaded ' + file.name);
      await refresh();
    } else {
      toast('Upload failed (max 25 MB)', 'err');
    }
  } catch (e) {
    toast('Upload error', 'err');
  } finally {
    document.getElementById('dropFile').value = '';
    lbl.textContent = 'Drop a file or click to upload (max 25 MB)';
  }
}

async function delDrop(id) {
  await fetch('/api/drop/del/' + encodeURIComponent(id), { method: 'POST' });
  toast('Removed');
  await refresh();
}

async function copyDrop(id) {
  const item = (lastData && lastData.drops || []).find(x => x.id === id);
  if (!item || !item.text) return;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(item.text);
    } else {
      const ta = document.createElement('textarea');
      ta.value = item.text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    toast('Copied');
  } catch (e) {
    toast('Copy failed', 'err');
  }
}

document.getElementById('dropText').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); sendDropText(); }
});
const dz = document.getElementById('dropZone');
['dragenter', 'dragover'].forEach(ev => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add('drag'); }));
['dragleave', 'drop'].forEach(ev => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove('drag'); }));
dz.addEventListener('drop', (e) => {
  if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
    sendDropFile(e.dataTransfer.files[0]);
  }
});

function stat(label, val, cls, pct, sub) {
  return `<div class="stat">
    <div class="stat-l">${label}</div>
    <div class="stat-v ${cls}">${val}</div>
    <div class="gauge"><i class="${cls}" style="width:${Math.max(0, Math.min(100, pct))}%"></i></div>
    <div class="stat-s">${sub}</div>
  </div>`;
}

function renderStats(d) {
  const isp = d.isp;
  const ispUp = isp && isp.status === 'UP';
  const ispPct = isp ? Number(isp.uptime_24h_pct || 0) : 0;
  const ispCls = !isp ? '' : (!ispUp ? 'err' : ispPct < 98 ? 'warn' : '');
  const rtt = isp && isp.latest_rtt_ms !== null && isp.latest_rtt_ms !== undefined ? isp.latest_rtt_ms : null;
  const ispVal = isp ? (ispUp ? (rtt !== null ? rtt + '<small>ms</small>' : 'Up') : 'Down') : 'N/A';
  const ispSub = isp ? ('24h uptime ' + ispPct.toFixed(2) + '%') : 'Monitor offline';

  const memTot = Number(d.memory.total_mb || 1);
  const memUsed = Number(d.memory.used_mb || 0);
  const memAvail = Number(d.memory.avail_mb || 0);
  const memPct = Math.min(100, Math.round((memUsed / memTot) * 100));
  const memCls = memPct > 85 ? 'err' : memPct > 70 ? 'warn' : '';

  const temp = d.temp_c;
  const hasTemp = temp !== null && temp !== undefined;
  const mhz = Math.round(Number(d.cpu_khz || 0) / 1000);
  const tempPct = hasTemp ? Math.round(((temp - 25) / 65) * 100) : 0;
  const tempCls = !hasTemp ? '' : (temp >= 78 ? 'err' : temp >= 65 ? 'warn' : '');

  const appSt = (d.storage && (d.storage.app || d.storage.root)) || { free_mb: 0, total_mb: 0, used_pct: 0 };
  const appPct = Number(appSt.used_pct || 0);
  const appCls = appPct > 88 ? 'err' : appPct > 75 ? 'warn' : '';

  document.getElementById('stats').innerHTML =
    stat('WAN latency', ispVal, ispCls, ispPct, esc(ispSub)) +
    stat('Memory free', memAvail + '<small>MiB</small>', memCls, memPct, memUsed + ' of ' + memTot + ' MiB used') +
    stat('SoC', (hasTemp ? temp + '<small>&deg;C</small>' : '--'), tempCls, tempPct, mhz + ' MHz &middot; ' + esc(d.arch)) +
    stat('Storage free', appSt.free_mb + '<small>MiB</small>', appCls, appPct, appPct + '% of ' + appSt.total_mb + ' MiB') +
    stat('Uptime', fmtDur(d.uptime_sec), '', 100, 'Linux ' + esc(d.kernel));
}

function renderAdminBar(d) {
  const curKhz = String(d.cpu_khz || '');
  const freqs = [['500000', '500M'], ['800000', '800M'], ['1200000', '1.2G']];
  document.getElementById('adminBar').innerHTML = `
    <div class="grp">
      <span class="grp-l">Admin</span>
      <button class="btn sm ${d.leds_off ? 'on' : ''}" aria-pressed="${!!d.leds_off}" onclick="postAdmin('/api/admin/leds',{off:${!d.leds_off}},'LEDs ${!d.leds_off ? 'off (night mode)' : 'on'}')">LED night mode</button>
      <button class="btn sm ${d.guard_enabled ? 'on' : ''}" aria-pressed="${!!d.guard_enabled}" onclick="postAdmin('/api/admin/guard',{enabled:${!d.guard_enabled}},'New-device guard ${!d.guard_enabled ? 'on' : 'off'}')">New-device guard</button>
    </div>
    <div class="grp">
      <span class="grp-l">CPU clock</span>
      <div class="seg" role="group" aria-label="CPU frequency">
        ${freqs.map(([khz, lbl]) => `<button class="${curKhz === khz ? 'on' : ''}" onclick="postAdmin('/api/admin/cpu',{khz:'${khz}'},'CPU set to ${lbl}')">${lbl}</button>`).join('')}
      </div>
    </div>
  `;
}

function renderDrops(d) {
  const drops = d.drops || [];
  document.getElementById('dropCount').textContent = drops.length + ' active';
  if (!drops.length) {
    document.getElementById('dropList').innerHTML = '<div class="empty">Nothing shared right now. Anything you add is readable from every device on this Wi-Fi.</div>';
    return;
  }
  document.getElementById('dropList').innerHTML = drops.map(item => {
    const minsLeft = Math.max(0, 15 - Math.floor((item.age_sec || 0) / 60));
    const content = item.text
      ? `<span class="drop-text" title="${esc(item.text)}">${esc(item.text)}</span>`
      : `<a class="btn sm" href="/api/drop/get/${encodeURIComponent(item.id)}">${esc(item.name)} <span class="mono">${fmtBytes(item.size)}</span></a>`;
    return `
      <div class="drop-item">
        <div class="drop-main">${content}</div>
        <div class="drop-meta">
          <span class="sep">${esc(item.sender)} &middot; ${minsLeft}m left</span>
          ${item.text ? `<button class="btn sm" onclick="copyDrop('${esc(item.id)}')">Copy</button>` : ''}
          <button class="btn sm quiet" onclick="delDrop('${esc(item.id)}')">Delete</button>
        </div>
      </div>
    `;
  }).join('');
}

function renderBattery(dev) {
  if (dev.battery === null || dev.battery === undefined) {
    return '<div class="batt na">No battery data</div>';
  }
  const pct = Math.max(0, Math.min(100, Number(dev.battery)));
  return `<div class="batt ${pct <= 20 ? 'low' : ''}" title="${dev.charging ? 'Charging' : 'On battery'}">${pct}%${dev.charging ? ' charging' : ''}<span class="bar"><i style="width:${pct}%"></i></span></div>`;
}

const openDomainIps = new Set();
const domainCache = {};

async function loadDomains(ip) {
  try {
    const r = await fetch('/api/domains?ip=' + encodeURIComponent(ip));
    if (r.ok) {
      const data = await r.json();
      domainCache[ip] = data.domains || [];
    }
  } catch (e) {}
}

async function toggleDomainsView(ip) {
  if (openDomainIps.has(ip)) {
    openDomainIps.delete(ip);
  } else {
    openDomainIps.add(ip);
    await loadDomains(ip);
  }
  if (lastData) renderDevices(lastData);
}

async function toggleDomain(ip, domain, block) {
  await postAdmin('/api/admin/block-domain', { ip, domain, block }, (block ? 'Blocked ' : 'Allowed ') + domain);
  await loadDomains(ip);
  if (lastData) renderDevices(lastData);
}

async function renameDevice(mac, current) {
  const name = window.prompt('Rename device (leave blank to reset):', current || '');
  if (name === null) return;
  await postAdmin('/api/admin/rename', { mac, name: name.trim() }, name.trim() ? ('Renamed to ' + name.trim()) : 'Name reset');
}

function renderDevices(d) {
  const devs = d.devices || [];
  const onlineCount = devs.filter(x => x.online).length;
  document.getElementById('devCount').textContent = onlineCount + ' of ' + devs.length + ' online';

  if (!devs.length) {
    document.getElementById('devices').innerHTML = '<div class="empty">No devices in the ARP table yet.</div>';
    return;
  }

  document.getElementById('devices').innerHTML = devs.map(dev => {
    const metaParts = [dev.ip, dev.mac, dev.vendor, dev.platform, dev.band ? (dev.band + (dev.signal != null ? ' ' + dev.signal + ' dBm' : '')) : ''].filter(Boolean);
    const schedText = dev.schedule ? (dev.schedule.start + '-' + dev.schedule.end) : '';
    const chips = (d.app_catalog || []).map(a => {
      const blocked = (dev.blocked_apps || []).includes(a.id);
      return `<button class="chip ${blocked ? 'blocked' : ''}" aria-pressed="${blocked}" onclick="toggleApp('${esc(dev.ip)}','${esc(a.id)}')" title="${blocked ? 'Click to unblock' : 'Click to block'}">${esc(a.label)}</button>`;
    }).join('');
    const domOpen = openDomainIps.has(dev.ip);
    const domItems = domainCache[dev.ip] || [];
    const domHtml = domOpen ? `
      <div style="margin-top:10px;padding-top:10px;border-top:1px solid var(--rule-soft);">
        <div class="apps-l" style="margin-bottom:6px;">Recent DNS requests (${domItems.length})</div>
        ${domItems.length ? domItems.map(item => `
          <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;padding:4px 0;border-bottom:1px solid var(--rule-soft);font-size:0.8rem;">
            <span class="mono" style="${item.blocked ? 'color:var(--signal);text-decoration:line-through;' : 'color:var(--ink-2);'}">${esc(item.domain)}</span>
            <button class="btn sm ${item.blocked ? '' : 'alert'}" onclick="toggleDomain('${esc(dev.ip)}','${esc(item.domain)}',${!item.blocked})">${item.blocked ? 'Allow' : 'Block'}</button>
          </div>
        `).join('') : '<div class="empty">No recent DNS queries logged yet for this IP.</div>'}
      </div>
    ` : '';

    return `
      <article class="dev ${dev.paused ? 'paused' : (dev.online ? '' : 'offline')}">
        <div>
          <div class="dev-name">
            <b>${esc(dev.name)}</b>
            ${dev.paused ? '<span class="flag red">Paused</span>' : ''}
            ${!dev.approved ? '<span class="flag">Quarantined</span>' : ''}
            ${schedText ? `<span class="flag">Bedtime ${esc(schedText)}</span>` : ''}
          </div>
          <div class="dev-meta">${esc(metaParts.join(' · '))}</div>
        </div>
        <div class="dev-nums">
          <div class="dn"><span class="dl">Connected</span><span class="dv">${fmtDur(dev.connected_sec)}</span></div>
          <div class="dn"><span class="dl">Down</span><span class="dv">${fmtBytes(dev.rx_bytes)}</span></div>
          <div class="dn"><span class="dl">Up</span><span class="dv">${fmtBytes(dev.tx_bytes)}</span></div>
        </div>
        ${renderBattery(dev)}

        <div class="controls">
          <div class="ctrl-row">
            <button class="btn sm ${dev.paused ? 'solid' : 'alert'}" onclick="postAdmin('/api/admin/pause',{ip:'${esc(dev.ip)}',paused:${!dev.paused}},'${dev.paused ? 'Resumed' : 'Paused'} ${esc(dev.name)}')">${dev.paused ? 'Resume internet' : 'Pause internet'}</button>
            ${!dev.approved && dev.mac ? `<button class="btn sm solid" onclick="postAdmin('/api/admin/approve',{mac:'${esc(dev.mac)}',ip:'${esc(dev.ip)}'},'Approved ${esc(dev.name)}')">Approve</button>` : ''}
            <button class="btn sm" onclick="openBedtime('${esc(dev.ip)}')">${schedText ? 'Bedtime ' + esc(schedText) : 'Set bedtime'}</button>
            ${dev.mac ? `<button class="btn sm" onclick="postAdmin('/api/admin/wol',{mac:'${esc(dev.mac)}'},'Magic packet sent to ${esc(dev.name)}')">Wake on LAN</button>` : ''}
            ${dev.mac ? `<button class="btn sm" onclick="renameDevice('${esc(dev.mac)}','${esc(dev.name)}')">Rename</button>` : ''}
            <button class="btn sm ${domOpen ? 'solid' : ''}" onclick="toggleDomainsView('${esc(dev.ip)}')">${domOpen ? 'Hide domains' : 'Recent domains'}</button>
          </div>
          <div>
            <div class="apps-l">Blocked apps</div>
            <div class="chips">${chips}</div>
          </div>
          ${domHtml}
        </div>
      </article>
    `;
  }).join('');
}

async function refresh() {
  try {
    const res = await fetch('/api/status');
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const d = await res.json();
    lastData = d;
    document.getElementById('liveDot').classList.remove('err');
    updateAdminBtn();
    const online = (d.devices || []).filter(x => x.online).length;
    document.getElementById('meta').textContent = `${d.hostname} · Linux ${d.kernel} · Alpine ${d.alpine} · ${online} online`;
    document.getElementById('syncTime').textContent = 'Synced ' + new Date().toLocaleTimeString();
    renderStats(d);
    renderAdminBar(d);
    renderDrops(d);
    renderDevices(d);
  } catch (e) {
    document.getElementById('liveDot').classList.add('err');
  }
}

updateAdminBtn();
refresh();
setInterval(refresh, 5000);
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(min(length, 32768))
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            return {}

    def _check_admin(self) -> bool:
        return self.headers.get("X-Admin-Pin", "") == ADMIN_PIN

    def do_GET(self) -> None:
        if self.path == "/api/status":
            self._send_json(200, collect_metrics())
            return
        if self.path.startswith("/api/domains"):
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            ip = (qs.get("ip") or [""])[0]
            self._send_json(200, {"ip": ip, "domains": _get_device_domains(ip) if ip else []})
            return
        if self.path.startswith("/api/drop/get/"):
            did = self.path.split("/")[-1]
            item = DROP_ITEMS.get(did)
            if not item or not item.get("path") or not os.path.exists(item["path"]):
                self.send_error(404)
                return
            data = Path(item["path"]).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{item["name"]}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path in ("/", "/index.html"):
            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_error(404)

    def do_POST(self) -> None:
        if self.path == "/api/heartbeat":
            data = self._read_json()
            ip = data.get("ip") or self.client_address[0]
            batt = data.get("battery")
            batt = max(0, min(100, int(batt))) if isinstance(batt, (int, float)) else None
            HEARTBEATS[ip] = {
                "name": str(data.get("name") or "")[:64],
                "platform": str(data.get("platform") or "")[:32],
                "battery": batt,
                "charging": bool(data.get("charging", False)),
                "ts": time.time(),
            }
            self._send_json(200, {"ok": True, "ip": ip})
            return

        if self.path == "/api/drop/text":
            data = self._read_json()
            txt = str(data.get("text") or "").strip()[:4096]
            if not txt:
                self._send_json(400, {"error": "empty"})
                return
            did = str(int(time.time() * 1000))
            DROP_ITEMS[did] = {"id": did, "name": "text", "sender": self.client_address[0], "size": len(txt), "text": txt, "ts": time.time(), "path": None}
            self._send_json(200, {"ok": True, "id": did})
            return

        if self.path.startswith("/api/drop/file"):
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            fname = os.path.basename((qs.get("name") or ["file.bin"])[0]) or "file.bin"
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0 or length > 25 * 1024 * 1024:
                self._send_json(413, {"error": "file must be 1B..25MB"})
                return
            DROP_DIR.mkdir(parents=True, exist_ok=True)
            did = str(int(time.time() * 1000))
            fpath = DROP_DIR / f"{did}_{fname}"
            fpath.write_bytes(self.rfile.read(length))
            DROP_ITEMS[did] = {"id": did, "name": fname, "sender": self.client_address[0], "size": length, "text": "", "ts": time.time(), "path": str(fpath)}
            self._send_json(200, {"ok": True, "id": did})
            return

        if self.path.startswith("/api/drop/del/"):
            did = self.path.split("/")[-1]
            item = DROP_ITEMS.pop(did, None)
            if item and item.get("path"):
                try:
                    os.unlink(item["path"])
                except OSError:
                    pass
            self._send_json(200, {"ok": True})
            return

        if self.path.startswith("/api/admin/"):
            if not self._check_admin():
                self._send_json(401, {"error": "unauthorized"})
                return
            data = self._read_json()
            if self.path == "/api/admin/pause":
                ip = str(data.get("ip") or "")
                set_device_paused(ip, bool(data.get("paused", False)))
                self._send_json(200, {"ok": True})
                return
            if self.path == "/api/admin/apps":
                ok = set_device_blocked_apps(str(data.get("ip") or ""), str(data.get("name") or ""), list(data.get("apps") or []))
                self._send_json(200 if ok else 502, {"ok": ok})
                return
            if self.path == "/api/admin/block-domain":
                ok = set_domain_rule(str(data.get("domain") or ""), str(data.get("ip") or ""), bool(data.get("block", True)))
                self._send_json(200 if ok else 502, {"ok": ok})
                return
            if self.path == "/api/admin/rename":
                mac = str(data.get("mac") or "").lower().strip()
                alias = str(data.get("name") or "").strip()[:48]
                if not mac:
                    self._send_json(400, {"error": "missing mac"})
                    return
                with STATE_LOCK:
                    aliases = STATE.setdefault("aliases", {})
                    if alias:
                        aliases[mac] = alias
                    else:
                        aliases.pop(mac, None)
                    save_state()
                self._send_json(200, {"ok": True})
                return
            if self.path == "/api/admin/schedule":
                ip = str(data.get("ip") or "")
                start, end = str(data.get("start") or ""), str(data.get("end") or "")
                with STATE_LOCK:
                    if start and end:
                        STATE["schedules"][ip] = {"start": start, "end": end}
                    else:
                        STATE["schedules"].pop(ip, None)
                    save_state()
                self._send_json(200, {"ok": True})
                return
            if self.path == "/api/admin/guard":
                enabled = bool(data.get("enabled", False))
                with STATE_LOCK:
                    if enabled and not STATE.get("approved_macs"):
                        STATE["approved_macs"] = [d["mac"] for d in _read_arp_devices() if d["mac"]]
                    STATE["guard_enabled"] = enabled
                    save_state()
                self._send_json(200, {"ok": True, "guard_enabled": enabled})
                return
            if self.path == "/api/admin/approve":
                mac = str(data.get("mac") or "").lower()
                ip = str(data.get("ip") or "")
                with STATE_LOCK:
                    if mac and mac not in STATE["approved_macs"]:
                        STATE["approved_macs"].append(mac)
                    save_state()
                if ip:
                    set_device_paused(ip, False)
                self._send_json(200, {"ok": True})
                return
            if self.path == "/api/admin/wol":
                ok = send_wol(str(data.get("mac") or ""))
                self._send_json(200 if ok else 400, {"ok": ok})
                return
            if self.path == "/api/admin/leds":
                set_leds(bool(data.get("off", False)))
                self._send_json(200, {"ok": True})
                return
            if self.path == "/api/admin/cpu":
                ok = set_cpu_freq(str(data.get("khz") or ""))
                self._send_json(200 if ok else 400, {"ok": ok})
                return

        self.send_error(404)

    def log_message(self, fmt: str, *args) -> None:
        return


def main() -> None:
    global ADMIN_PIN
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--admin-pin", default=ADMIN_PIN)
    args = p.parse_args()
    ADMIN_PIN = args.admin_pin
    load_state()
    ensure_iptables_chains()
    threading.Thread(target=background_worker, daemon=True).start()
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
