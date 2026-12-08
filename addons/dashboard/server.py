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
    "leds_off": False,
}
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
    paused_ips = _read_paused_ips() if devices else set()
    blocked_map = _get_agh_blocked_by_ip() if devices else {}
    isp = _http_json(ISP_BASE.rstrip("/") + "/api/isp")
    now = time.time()

    with STATE_LOCK:
        guard = bool(STATE.get("guard_enabled", False))
        approved = set(STATE.get("approved_macs") or [])
        schedules = dict(STATE.get("schedules") or {})
        leds_off = bool(STATE.get("leds_off", False))

    for d in devices:
        ip = d["ip"]
        hb = HEARTBEATS.get(ip)
        d["battery"] = hb.get("battery") if hb else None
        d["charging"] = hb.get("charging", False) if hb else False
        d["platform"] = hb.get("platform", "") if hb else ""
        if hb and hb.get("name"):
            d["name"] = hb["name"]
        d["rx_bytes"] = usage.get(ip, {}).get("rx_bytes", 0)
        d["tx_bytes"] = usage.get(ip, {}).get("tx_bytes", 0)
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
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>HomeGuard v2 — open-aot5222zy</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #090b0f;
    --surface: #10131a;
    --surface-2: #161b24;
    --surface-3: #1c222e;
    --border: rgba(255, 255, 255, 0.08);
    --border-strong: rgba(255, 255, 255, 0.15);
    --divider: rgba(255, 255, 255, 0.05);
    --text: #edf1f7;
    --text-2: #9ba5b7;
    --muted: #667085;
    --green: #22c55e;
    --green-bg: rgba(34, 197, 94, 0.12);
    --green-bd: rgba(34, 197, 94, 0.34);
    --red: #ef4444;
    --red-bg: rgba(239, 68, 68, 0.12);
    --red-bd: rgba(239, 68, 68, 0.36);
    --amber: #f59e0b;
    --amber-bg: rgba(245, 158, 11, 0.12);
    --amber-bd: rgba(245, 158, 11, 0.34);
    --cyan: #38bdf8;
    --cyan-bg: rgba(56, 189, 248, 0.12);
    --cyan-bd: rgba(56, 189, 248, 0.34);
    --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", system-ui, sans-serif;
    --mono: ui-monospace, "SF Mono", Menlo, Monaco, Consolas, monospace;
    --radius: 10px;
    --radius-sm: 7px;
    --ease: cubic-bezier(0.2, 0.8, 0.2, 1);
  }

  * { box-sizing: border-box; }

  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    -webkit-font-smoothing: antialiased;
    line-height: 1.45;
  }

  body {
    background-image:
      radial-gradient(rgba(255, 255, 255, 0.03) 1px, transparent 1px);
    background-size: 24px 24px;
    min-height: 100vh;
  }

  .wrap {
    max-width: 1140px;
    margin: 0 auto;
    padding: 20px 18px 64px;
  }

  .mono {
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
  }

  /* Header */
  header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 14px;
  }

  .brand {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .brand-row {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .live-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--green);
    box-shadow: 0 0 0 0 rgba(34, 197, 94, 0.55);
    animation: pulse 2.2s infinite;
    flex-shrink: 0;
  }

  .live-dot.err {
    background: var(--red);
    box-shadow: none;
    animation: none;
  }

  @keyframes pulse {
    0% { box-shadow: 0 0 0 0 rgba(34, 197, 94, 0.5); }
    70% { box-shadow: 0 0 0 7px rgba(34, 197, 94, 0); }
    100% { box-shadow: 0 0 0 0 rgba(34, 197, 94, 0); }
  }

  h1 {
    margin: 0;
    font-size: 1.15rem;
    font-weight: 650;
    letter-spacing: -0.02em;
    display: flex;
    align-items: center;
    gap: 7px;
  }

  .ver {
    font-family: var(--mono);
    font-size: 0.68rem;
    font-weight: 600;
    color: var(--text-2);
    background: var(--surface-2);
    border: 1px solid var(--border);
    padding: 2px 6px;
    border-radius: 5px;
    letter-spacing: 0.02em;
  }

  .hw-badge {
    font-family: var(--mono);
    font-size: 0.68rem;
    font-weight: 600;
    color: var(--cyan);
    background: var(--cyan-bg);
    border: 1px solid var(--cyan-bd);
    padding: 2px 8px;
    border-radius: 5px;
    letter-spacing: 0.04em;
  }

  .sub {
    font-family: var(--mono);
    font-size: 0.74rem;
    color: var(--muted);
    font-variant-numeric: tabular-nums;
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  /* Buttons */
  .btn, a.btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    background: var(--surface-2);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 7px 12px;
    font-family: var(--sans);
    font-size: 0.78rem;
    font-weight: 500;
    text-decoration: none;
    cursor: pointer;
    user-select: none;
    transition: background 140ms var(--ease), border-color 140ms var(--ease), color 140ms var(--ease), transform 100ms var(--ease);
    white-space: nowrap;
  }

  .btn:hover, a.btn:hover {
    background: var(--surface-3);
    border-color: var(--border-strong);
  }

  .btn:active, a.btn:active {
    transform: scale(0.98);
  }

  .btn.sm {
    padding: 5px 9px;
    font-size: 0.74rem;
  }

  .btn.primary {
    background: var(--cyan-bg);
    border-color: var(--cyan-bd);
    color: var(--cyan);
  }

  .btn.primary:hover {
    background: rgba(56, 189, 248, 0.2);
  }

  .btn.active {
    background: var(--green-bg);
    border-color: var(--green-bd);
    color: var(--green);
  }

  .btn.active:hover {
    background: rgba(34, 197, 94, 0.2);
  }

  .btn.danger {
    background: var(--red-bg);
    border-color: var(--red-bd);
    color: #fca5a5;
  }

  .btn.danger:hover {
    background: rgba(239, 68, 68, 0.2);
  }

  .btn.warn {
    background: var(--amber-bg);
    border-color: var(--amber-bd);
    color: #fcd34d;
  }

  .btn.ghost {
    background: transparent;
    border-color: var(--border);
    color: var(--text-2);
  }

  .btn.ghost:hover {
    color: var(--text);
    background: var(--surface-2);
  }

  /* Service Dock */
  .dock {
    display: flex;
    flex-wrap: wrap;
    gap: 7px;
    margin-bottom: 16px;
  }

  .dock-link {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 6px 10px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    color: var(--text-2);
    text-decoration: none;
    font-size: 0.76rem;
    font-weight: 500;
    transition: background 140ms var(--ease), border-color 140ms var(--ease), color 140ms var(--ease), transform 100ms var(--ease);
  }

  .dock-link:hover {
    background: var(--surface-2);
    border-color: var(--border-strong);
    color: var(--text);
  }

  .dock-link:active {
    transform: scale(0.98);
  }

  .dock-port {
    font-family: var(--mono);
    font-size: 0.68rem;
    color: var(--muted);
    background: var(--bg);
    border: 1px solid var(--border);
    padding: 1px 5px;
    border-radius: 4px;
  }

  /* Telemetry Strip */
  .stats {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 10px;
    margin-bottom: 16px;
  }

  @media (max-width: 920px) {
    .stats { grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); }
  }

  .stat {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 12px 13px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 6px;
    min-width: 0;
  }

  .stat-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 6px;
  }

  .stat-label {
    font-size: 0.66rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
  }

  .stat-val {
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    font-size: 1.05rem;
    font-weight: 650;
    color: var(--text);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .stat-val.ok { color: var(--green); }
  .stat-val.warn { color: var(--amber); }
  .stat-val.err { color: var(--red); }

  .stat-sub {
    font-family: var(--mono);
    font-size: 0.69rem;
    color: var(--muted);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .bar-track {
    width: 100%;
    height: 4px;
    background: rgba(255, 255, 255, 0.06);
    border-radius: 99px;
    overflow: hidden;
  }

  .bar-fill {
    height: 100%;
    border-radius: 99px;
    background: var(--green);
    transition: width 320ms var(--ease), background 200ms var(--ease);
  }

  .bar-fill.warn { background: var(--amber); }
  .bar-fill.err { background: var(--red); }
  .bar-fill.cyan { background: var(--cyan); }

  /* Admin Control Bar */
  .admin-bar {
    display: none;
    background: var(--surface);
    border: 1px solid var(--green-bd);
    border-radius: var(--radius);
    padding: 11px 14px;
    margin-bottom: 16px;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 12px;
  }

  body.admin .admin-bar {
    display: flex;
  }

  .admin-bar-group {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 14px;
  }

  .admin-tag {
    font-family: var(--mono);
    font-size: 0.66rem;
    font-weight: 650;
    letter-spacing: 0.09em;
    text-transform: uppercase;
    color: var(--green);
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .switch-btn {
    display: inline-flex;
    align-items: center;
    gap: 9px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 6px 10px;
    color: var(--text-2);
    font-size: 0.76rem;
    font-weight: 500;
    cursor: pointer;
    transition: border-color 140ms var(--ease), background 140ms var(--ease), color 140ms var(--ease);
  }

  .switch-btn:hover {
    border-color: var(--border-strong);
    color: var(--text);
  }

  .switch-track {
    width: 30px;
    height: 16px;
    border-radius: 99px;
    background: var(--bg);
    border: 1px solid var(--border-strong);
    position: relative;
    transition: background 160ms var(--ease), border-color 160ms var(--ease);
  }

  .switch-thumb {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--muted);
    position: absolute;
    top: 2px;
    left: 2px;
    transition: transform 160ms var(--ease), background 160ms var(--ease);
  }

  .switch-btn.on .switch-track {
    background: var(--green-bg);
    border-color: var(--green-bd);
  }

  .switch-btn.on .switch-thumb {
    transform: translateX(14px);
    background: var(--green);
  }

  .switch-btn.on-warn .switch-track {
    background: var(--amber-bg);
    border-color: var(--amber-bd);
  }

  .switch-btn.on-warn .switch-thumb {
    transform: translateX(14px);
    background: var(--amber);
  }

  .seg-wrap {
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }

  .seg-label {
    font-family: var(--mono);
    font-size: 0.68rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--muted);
  }

  .segmented {
    display: inline-flex;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 2px;
    gap: 2px;
  }

  .seg-btn {
    background: transparent;
    border: 1px solid transparent;
    color: var(--text-2);
    font-family: var(--mono);
    font-size: 0.72rem;
    font-weight: 600;
    padding: 4px 10px;
    border-radius: 5px;
    cursor: pointer;
    transition: all 140ms var(--ease);
  }

  .seg-btn:hover {
    color: var(--text);
  }

  .seg-btn.active {
    background: var(--surface-3);
    border-color: var(--border-strong);
    color: var(--cyan);
  }

  /* Panels */
  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 15px 16px;
    margin-bottom: 18px;
  }

  .panel-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
    margin-bottom: 12px;
  }

  .panel-title {
    font-size: 0.86rem;
    font-weight: 600;
    letter-spacing: -0.01em;
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .count-pill {
    font-family: var(--mono);
    font-size: 0.68rem;
    font-weight: 600;
    color: var(--text-2);
    background: var(--surface-2);
    border: 1px solid var(--border);
    padding: 2px 7px;
    border-radius: 99px;
  }

  /* LAN Drop */
  .drop-controls {
    display: grid;
    grid-template-columns: minmax(0, 1.3fr) minmax(0, 1fr);
    gap: 10px;
    margin-bottom: 12px;
  }

  @media (max-width: 720px) {
    .drop-controls { grid-template-columns: 1fr; }
  }

  .drop-text-box {
    display: flex;
    gap: 7px;
    align-items: stretch;
  }

  input[type="text"], input[type="password"], input[type="time"], textarea {
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 8px 11px;
    font-family: var(--sans);
    font-size: 0.82rem;
    outline: none;
    transition: border-color 140ms var(--ease), box-shadow 140ms var(--ease);
  }

  input:focus, textarea:focus {
    border-color: var(--cyan-bd);
    box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.12);
  }

  .drop-text-box input {
    flex: 1;
    min-width: 0;
  }

  .dropzone {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    padding: 8px 12px;
    background: var(--bg);
    border: 1px dashed var(--border-strong);
    border-radius: var(--radius-sm);
    color: var(--text-2);
    font-size: 0.77rem;
    cursor: pointer;
    transition: border-color 140ms var(--ease), background 140ms var(--ease), color 140ms var(--ease);
    text-align: center;
  }

  .dropzone:hover, .dropzone.drag {
    border-color: var(--cyan);
    background: var(--cyan-bg);
    color: var(--text);
  }

  .drop-list {
    display: flex;
    flex-direction: column;
  }

  .drop-empty {
    font-size: 0.78rem;
    color: var(--muted);
    padding: 8px 2px 2px;
  }

  .drop-item {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    padding: 9px 0;
    border-top: 1px solid var(--divider);
    flex-wrap: wrap;
  }

  .drop-main {
    display: flex;
    align-items: center;
    gap: 9px;
    min-width: 0;
    flex: 1;
  }

  .drop-code {
    font-family: var(--mono);
    font-size: 0.78rem;
    color: var(--text);
    background: var(--bg);
    border: 1px solid var(--border);
    padding: 4px 8px;
    border-radius: 5px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 480px;
  }

  .drop-meta {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .ttl-badge {
    font-family: var(--mono);
    font-size: 0.68rem;
    color: var(--amber);
    background: var(--amber-bg);
    border: 1px solid var(--amber-bd);
    padding: 2px 6px;
    border-radius: 4px;
    font-variant-numeric: tabular-nums;
  }

  /* Section Header */
  .section-bar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 12px;
    gap: 10px;
  }

  .section-title {
    font-size: 0.72rem;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.09em;
    color: var(--muted);
    display: flex;
    align-items: center;
    gap: 8px;
  }

  /* Devices Grid */
  .devices {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(330px, 1fr));
    gap: 12px;
  }

  @media (max-width: 420px) {
    .devices { grid-template-columns: 1fr; }
  }

  .dev {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 14px 15px;
    display: flex;
    flex-direction: column;
    gap: 11px;
    transition: border-color 150ms var(--ease);
  }

  .dev:hover {
    border-color: var(--border-strong);
  }

  .dev.paused {
    border-color: var(--red-bd);
    background: linear-gradient(180deg, rgba(239, 68, 68, 0.045) 0%, var(--surface) 44%);
  }

  .dev-top {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 10px;
  }

  .dev-id {
    min-width: 0;
  }

  .dev-name-row {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }

  .status-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--muted);
    flex-shrink: 0;
  }

  .status-dot.on {
    background: var(--green);
    box-shadow: 0 0 6px rgba(34, 197, 94, 0.45);
  }

  .status-dot.paused {
    background: var(--red);
    box-shadow: 0 0 6px rgba(239, 68, 68, 0.45);
  }

  .dev-name {
    font-weight: 600;
    font-size: 0.94rem;
    letter-spacing: -0.01em;
    color: var(--text);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .tag {
    font-family: var(--mono);
    font-size: 0.62rem;
    font-weight: 650;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    padding: 1px 6px;
    border-radius: 4px;
  }

  .tag.red {
    color: #fca5a5;
    background: var(--red-bg);
    border: 1px solid var(--red-bd);
  }

  .tag.amber {
    color: #fcd34d;
    background: var(--amber-bg);
    border: 1px solid var(--amber-bd);
  }

  .dev-meta {
    font-family: var(--mono);
    font-size: 0.71rem;
    color: var(--muted);
    margin-top: 3px;
    word-break: break-all;
  }

  /* Battery Pill */
  .batt {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 8px;
    border-radius: 6px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    font-size: 0.72rem;
    font-weight: 600;
    color: var(--muted);
    white-space: nowrap;
    flex-shrink: 0;
  }

  .batt-icon {
    width: 18px;
    height: 10px;
    border: 1.5px solid currentColor;
    border-radius: 2px;
    padding: 1px;
    position: relative;
    display: inline-flex;
    align-items: center;
  }

  .batt-icon::after {
    content: "";
    position: absolute;
    right: -3.5px;
    top: 2px;
    width: 2px;
    height: 4px;
    border-radius: 0 1px 1px 0;
    background: currentColor;
  }

  .batt-fill {
    height: 100%;
    background: currentColor;
    border-radius: 1px;
  }

  .batt.ok { color: var(--green); border-color: var(--green-bd); background: var(--green-bg); }
  .batt.warn { color: var(--amber); border-color: var(--amber-bd); background: var(--amber-bg); }
  .batt.low { color: var(--red); border-color: var(--red-bd); background: var(--red-bg); }

  /* Device Counters */
  .dev-metrics {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 6px;
    background: var(--bg);
    border: 1px solid var(--divider);
    border-radius: var(--radius-sm);
    padding: 7px 9px;
  }

  .dm {
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  .dm-l {
    font-size: 0.62rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--muted);
  }

  .dm-v {
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    font-size: 0.77rem;
    font-weight: 600;
    color: var(--text);
  }

  /* Admin Device Controls */
  .controls {
    display: none;
    padding-top: 10px;
    border-top: 1px solid var(--divider);
    flex-direction: column;
    gap: 10px;
  }

  body.admin .controls {
    display: flex;
  }

  .ctrl-row {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .apps-label {
    font-family: var(--mono);
    font-size: 0.64rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    margin-bottom: 5px;
  }

  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }

  .chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-family: var(--sans);
    font-size: 0.71rem;
    font-weight: 500;
    padding: 4px 8px;
    border-radius: 5px;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--text-2);
    cursor: pointer;
    transition: all 130ms var(--ease);
  }

  .chip:hover {
    border-color: var(--border-strong);
    color: var(--text);
    background: var(--surface-2);
  }

  .chip:active {
    transform: scale(0.97);
  }

  .chip-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--muted);
    opacity: 0.5;
  }

  .chip.blocked {
    background: var(--red-bg);
    border-color: var(--red-bd);
    color: #fecaca;
  }

  .chip.blocked .chip-dot {
    background: var(--red);
    opacity: 1;
  }

  /* Modals */
  .modal-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(5, 7, 10, 0.72);
    backdrop-filter: blur(4px);
    display: none;
    align-items: center;
    justify-content: center;
    padding: 16px;
    z-index: 100;
  }

  .modal-backdrop.open {
    display: flex;
  }

  .modal {
    width: 100%;
    max-width: 390px;
    background: var(--surface);
    border: 1px solid var(--border-strong);
    border-radius: 12px;
    padding: 18px;
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.65);
    animation: modalIn 160ms var(--ease);
  }

  @keyframes modalIn {
    from { opacity: 0; transform: translateY(6px) scale(0.985); }
    to { opacity: 1; transform: translateY(0) scale(1); }
  }

  .modal-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 12px;
  }

  .modal-title {
    font-size: 0.96rem;
    font-weight: 650;
    letter-spacing: -0.01em;
  }

  .modal-sub {
    font-size: 0.78rem;
    color: var(--text-2);
    margin-bottom: 14px;
  }

  .modal-err {
    font-size: 0.76rem;
    color: #fca5a5;
    background: var(--red-bg);
    border: 1px solid var(--red-bd);
    border-radius: 6px;
    padding: 7px 10px;
    margin-bottom: 12px;
    display: none;
  }

  .modal-err.show { display: block; }

  .field-row {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
    margin-bottom: 12px;
  }

  .field {
    display: flex;
    flex-direction: column;
    gap: 5px;
    margin-bottom: 12px;
  }

  .field label {
    font-family: var(--mono);
    font-size: 0.68rem;
    text-transform: uppercase;
    letter-spacing: 0.07em;
    color: var(--muted);
  }

  .pin-input {
    width: 100%;
    font-family: var(--mono) !important;
    font-size: 1.15rem !important;
    letter-spacing: 0.25em;
    text-align: center;
    padding: 10px 12px !important;
  }

  .presets {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-bottom: 14px;
  }

  .modal-actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 6px;
  }

  /* Toasts */
  .toast-stack {
    position: fixed;
    right: 18px;
    bottom: 18px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    z-index: 200;
    pointer-events: none;
  }

  @media (max-width: 520px) {
    .toast-stack { left: 14px; right: 14px; bottom: 14px; }
  }

  .toast {
    background: var(--surface-2);
    color: var(--text);
    border: 1px solid var(--border-strong);
    border-radius: 8px;
    padding: 9px 13px;
    font-size: 0.78rem;
    font-weight: 500;
    box-shadow: 0 10px 28px rgba(0, 0, 0, 0.5);
    animation: modalIn 150ms var(--ease);
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .toast.ok { border-color: var(--green-bd); }
  .toast.err { border-color: var(--red-bd); color: #fecaca; }
  .toast-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--cyan); flex-shrink: 0; }
  .toast.ok .toast-dot { background: var(--green); }
  .toast.err .toast-dot { background: var(--red); }

  svg.ic {
    width: 14px;
    height: 14px;
    stroke: currentColor;
    fill: none;
    stroke-width: 1.8;
    stroke-linecap: round;
    stroke-linejoin: round;
    flex-shrink: 0;
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="brand-row">
        <span class="live-dot" id="liveDot" title="Telemetry connected"></span>
        <h1>HomeGuard <span class="ver">v2</span></h1>
        <span class="hw-badge">AOT5222ZY &middot; RTL9607F</span>
      </div>
      <div class="sub" id="meta">Connecting to router telemetry...</div>
    </div>
    <div class="header-actions">
      <button class="btn" id="adminBtn" onclick="onAdminBtn()">
        <svg class="ic" viewBox="0 0 24 24"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
        <span id="adminBtnLabel">Admin Login</span>
      </button>
    </div>
  </header>

  <nav class="dock" aria-label="Router Services">
    <a class="dock-link" href="http://192.168.1.1:3000/" target="_blank" rel="noopener">
      <span>AdGuard Pro</span><span class="dock-port">:3000</span>
      <svg class="ic" viewBox="0 0 24 24"><path d="M7 17 17 7"/><path d="M7 7h10v10"/></svg>
    </a>
    <a class="dock-link" href="http://192.168.1.1:3923/" target="_blank" rel="noopener">
      <span>Copyparty</span><span class="dock-port">:3923</span>
      <svg class="ic" viewBox="0 0 24 24"><path d="M7 17 17 7"/><path d="M7 7h10v10"/></svg>
    </a>
    <a class="dock-link" href="http://192.168.1.1:8082/" target="_blank" rel="noopener">
      <span>MicroBin</span><span class="dock-port">:8082</span>
      <svg class="ic" viewBox="0 0 24 24"><path d="M7 17 17 7"/><path d="M7 7h10v10"/></svg>
    </a>
    <a class="dock-link" href="http://192.168.1.1:8085/" target="_blank" rel="noopener">
      <span>Gotify</span><span class="dock-port">:8085</span>
      <svg class="ic" viewBox="0 0 24 24"><path d="M7 17 17 7"/><path d="M7 7h10v10"/></svg>
    </a>
    <a class="dock-link" href="http://192.168.1.1:8086/" target="_blank" rel="noopener">
      <span>ISP Logger</span><span class="dock-port">:8086</span>
      <svg class="ic" viewBox="0 0 24 24"><path d="M7 17 17 7"/><path d="M7 7h10v10"/></svg>
    </a>
  </nav>

  <section class="stats" id="stats" aria-label="System Telemetry"></section>

  <section class="admin-bar" id="adminBar" aria-label="Admin Hardware Controls"></section>

  <section class="panel" aria-label="LAN Drop">
    <div class="panel-head">
      <div class="panel-title">
        <svg class="ic" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
        <span>LAN Drop</span>
        <span class="count-pill" id="dropCount">0 active</span>
      </div>
      <span class="sub">RAM-backed local share &middot; auto-purges after 15m</span>
    </div>
    <div class="drop-controls">
      <div class="drop-text-box">
        <input type="text" id="dropText" placeholder="Paste link, snippet, or note to share on Wi-Fi..." />
        <button class="btn primary" onclick="sendDropText()">Share</button>
      </div>
      <div class="dropzone" id="dropZone" onclick="document.getElementById('dropFile').click()">
        <svg class="ic" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
        <span id="dropZoneLabel">Drop file here or click to upload (max 25 MB)</span>
        <input type="file" id="dropFile" hidden onchange="sendDropFile(this.files[0])" />
      </div>
    </div>
    <div class="drop-list" id="dropList"><div class="drop-empty">No active drops. Share a link or file above to grab it on any device on Wi-Fi.</div></div>
  </section>

  <div class="section-bar">
    <div class="section-title">
      <span>Network Clients</span>
      <span class="count-pill" id="devCount">0</span>
    </div>
    <div class="sub" id="syncTime"></div>
  </div>
  <section class="devices" id="devices" aria-label="Connected Devices"></section>
</div>

<!-- Admin PIN Modal -->
<div class="modal-backdrop" id="pinModal" onclick="backdropClose(event,'pinModal')">
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="pinTitle">
    <div class="modal-head">
      <div class="modal-title" id="pinTitle">Admin Authentication</div>
      <button class="btn sm ghost" onclick="closeModal('pinModal')" aria-label="Close">Esc</button>
    </div>
    <div class="modal-sub">Enter the HomeGuard Admin PIN to unlock device controls, app blocking, and hardware switches.</div>
    <div class="modal-err" id="pinErr"></div>
    <form onsubmit="submitPin(event)">
      <div class="field">
        <label for="pinInput">Admin PIN</label>
        <input type="password" id="pinInput" class="pin-input" inputmode="numeric" autocomplete="off" placeholder="••••" required />
      </div>
      <div class="modal-actions">
        <button type="button" class="btn ghost" onclick="closeModal('pinModal')">Cancel</button>
        <button type="submit" class="btn active">Unlock Admin</button>
      </div>
    </form>
  </div>
</div>

<!-- Bedtime Schedule Modal -->
<div class="modal-backdrop" id="bedModal" onclick="backdropClose(event,'bedModal')">
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="bedTitle">
    <div class="modal-head">
      <div class="modal-title" id="bedTitle">Bedtime Schedule</div>
      <button class="btn sm ghost" onclick="closeModal('bedModal')" aria-label="Close">Esc</button>
    </div>
    <div class="modal-sub" id="bedTarget">Device</div>
    <form onsubmit="submitBedtime(event)">
      <div class="field-row">
        <div class="field" style="margin-bottom:0;">
          <label for="bedStart">Pause At</label>
          <input type="time" id="bedStart" required />
        </div>
        <div class="field" style="margin-bottom:0;">
          <label for="bedEnd">Resume At</label>
          <input type="time" id="bedEnd" required />
        </div>
      </div>
      <div class="presets">
        <button type="button" class="btn sm ghost mono" onclick="applyBedPreset('21:00','06:30')">21:00–06:30</button>
        <button type="button" class="btn sm ghost mono" onclick="applyBedPreset('22:00','07:00')">22:00–07:00</button>
        <button type="button" class="btn sm ghost mono" onclick="applyBedPreset('23:00','07:00')">23:00–07:00</button>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn danger" id="bedClearBtn" onclick="clearBedtime()" style="margin-right:auto;display:none;">Clear</button>
        <button type="button" class="btn ghost" onclick="closeModal('bedModal')">Cancel</button>
        <button type="submit" class="btn primary">Save Schedule</button>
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
  el.innerHTML = '<span class="toast-dot"></span><span>' + esc(msg) + '</span>';
  stack.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transform = 'translateY(4px)';
    el.style.transition = 'opacity 180ms ease, transform 180ms ease';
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
    btn.className = 'btn active';
    lbl.textContent = 'Admin Active (Lock)';
  } else {
    btn.className = 'btn';
    lbl.textContent = 'Admin Login';
  }
}

function onAdminBtn() {
  if (adminPin) {
    adminPin = '';
    sessionStorage.removeItem('hg_pin');
    document.body.classList.remove('admin');
    updateAdminBtn();
    toast('Admin mode locked');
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
  toast('Admin mode unlocked', 'ok');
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
      err.textContent = 'Invalid Admin PIN. Try again.';
      err.classList.add('show');
      document.getElementById('pinInput').value = '';
      openModal('pinModal');
      setTimeout(() => document.getElementById('pinInput').focus(), 40);
      toast('Invalid Admin PIN', 'err');
      return false;
    }
    if (!r.ok) {
      toast('Action failed (HTTP ' + r.status + ')', 'err');
      return false;
    }
    if (okMsg) toast(okMsg, 'ok');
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
  document.getElementById('bedTarget').textContent = (dev ? dev.name + ' (' + ip + ')' : ip) + ' — auto-paused daily during window';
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
  await postAdmin('/api/admin/schedule', { ip: bedDeviceIp, start, end }, 'Bedtime set: ' + start + '–' + end);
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
    toast('Shared to LAN Drop', 'ok');
    await refresh();
  } else {
    toast('Failed to share text', 'err');
  }
}

async function sendDropFile(file) {
  if (!file) return;
  const lbl = document.getElementById('dropZoneLabel');
  lbl.textContent = 'Uploading ' + file.name + '...';
  try {
    const r = await fetch('/api/drop/file?name=' + encodeURIComponent(file.name), { method: 'POST', body: file });
    if (r.ok) {
      toast('Uploaded ' + file.name, 'ok');
      await refresh();
    } else {
      toast('Upload failed (max 25 MB)', 'err');
    }
  } catch (e) {
    toast('Upload error', 'err');
  } finally {
    document.getElementById('dropFile').value = '';
    lbl.textContent = 'Drop file here or click to upload (max 25 MB)';
  }
}

async function delDrop(id) {
  await fetch('/api/drop/del/' + encodeURIComponent(id), { method: 'POST' });
  toast('Drop removed');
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
    toast('Copied to clipboard', 'ok');
  } catch (e) {
    toast('Copy failed', 'err');
  }
}

// Drag & Drop + Enter key wiring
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

function renderStats(d) {
  const isp = d.isp;
  const ispUp = isp && isp.status === 'UP';
  const ispPct = isp ? Number(isp.uptime_24h_pct || 0) : 0;
  const ispCls = !isp ? '' : (!ispUp ? 'err' : ispPct < 98 ? 'warn' : 'ok');
  const ispVal = isp ? (isp.status + ' · ' + (isp.latest_rtt_ms !== null && isp.latest_rtt_ms !== undefined ? isp.latest_rtt_ms + ' ms' : '--')) : 'N/A';
  const ispSub = isp ? ('24h uptime ' + ispPct.toFixed(2) + '%') : 'Monitor offline';

  const memTot = Number(d.memory.total_mb || 1);
  const memUsed = Number(d.memory.used_mb || 0);
  const memAvail = Number(d.memory.avail_mb || 0);
  const memPct = Math.min(100, Math.round((memUsed / memTot) * 100));
  const memCls = memPct > 85 ? 'err' : memPct > 70 ? 'warn' : 'ok';

  const temp = d.temp_c;
  const mhz = Math.round(Number(d.cpu_khz || 0) / 1000);
  const tempPct = temp !== null && temp !== undefined ? Math.min(100, Math.max(8, Math.round(((temp - 25) / 65) * 100))) : 0;
  const tempCls = temp === null || temp === undefined ? '' : (temp >= 78 ? 'err' : temp >= 65 ? 'warn' : 'ok');

  const appSt = (d.storage && (d.storage.app || d.storage.root)) || { free_mb: 0, total_mb: 0, used_pct: 0 };
  const appPct = Number(appSt.used_pct || 0);
  const appCls = appPct > 88 ? 'err' : appPct > 75 ? 'warn' : 'cyan';

  document.getElementById('stats').innerHTML = `
    <div class="stat">
      <div class="stat-head"><span class="stat-label">Airtel WAN</span></div>
      <div class="stat-val ${ispCls}">${esc(ispVal)}</div>
      <div class="bar-track"><div class="bar-fill ${ispCls}" style="width:${isp ? ispPct : 0}%"></div></div>
      <div class="stat-sub">${esc(ispSub)}</div>
    </div>
    <div class="stat">
      <div class="stat-head"><span class="stat-label">RAM Free</span></div>
      <div class="stat-val">${memAvail} MiB</div>
      <div class="bar-track"><div class="bar-fill ${memCls}" style="width:${memPct}%"></div></div>
      <div class="stat-sub">${memUsed} / ${memTot} MiB (${memPct}%)</div>
    </div>
    <div class="stat">
      <div class="stat-head"><span class="stat-label">SoC / CPU</span></div>
      <div class="stat-val ${tempCls}">${temp !== null && temp !== undefined ? temp + ' °C' : '--'} &middot; ${mhz} MHz</div>
      <div class="bar-track"><div class="bar-fill ${tempCls}" style="width:${tempPct}%"></div></div>
      <div class="stat-sub">Thermal zone 0 &middot; ${esc(d.arch)}</div>
    </div>
    <div class="stat">
      <div class="stat-head"><span class="stat-label">/tmp/app Free</span></div>
      <div class="stat-val">${appSt.free_mb} MiB</div>
      <div class="bar-track"><div class="bar-fill ${appCls}" style="width:${appPct}%"></div></div>
      <div class="stat-sub">${appPct}% used of ${appSt.total_mb} MiB</div>
    </div>
    <div class="stat">
      <div class="stat-head"><span class="stat-label">Uptime</span></div>
      <div class="stat-val">${fmtDur(d.uptime_sec)}</div>
      <div class="bar-track"><div class="bar-fill ok" style="width:100%"></div></div>
      <div class="stat-sub">Linux ${esc(d.kernel)}</div>
    </div>
  `;
}

function renderAdminBar(d) {
  const curKhz = String(d.cpu_khz || '');
  const freqs = [['500000', '500M'], ['800000', '800M'], ['1200000', '1.2G']];
  document.getElementById('adminBar').innerHTML = `
    <div class="admin-bar-group">
      <span class="admin-tag">
        <svg class="ic" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
        Admin Controls
      </span>
      <button class="switch-btn ${d.leds_off ? 'on' : ''}" onclick="postAdmin('/api/admin/leds',{off:${!d.leds_off}},'LEDs ${!d.leds_off ? 'turned OFF (Night Mode)' : 'turned ON'}')">
        <span>LEDs Night Mode</span>
        <span class="switch-track"><span class="switch-thumb"></span></span>
      </button>
      <button class="switch-btn ${d.guard_enabled ? 'on-warn' : ''}" onclick="postAdmin('/api/admin/guard',{enabled:${!d.guard_enabled}},'New-Device Guard ${!d.guard_enabled ? 'enabled' : 'disabled'}')">
        <span>New-Device Guard</span>
        <span class="switch-track"><span class="switch-thumb"></span></span>
      </button>
    </div>
    <div class="seg-wrap">
      <span class="seg-label">CPU Clock</span>
      <div class="segmented" role="group" aria-label="CPU Frequency">
        ${freqs.map(([khz, lbl]) => `<button class="seg-btn ${curKhz === khz ? 'active' : ''}" onclick="postAdmin('/api/admin/cpu',{khz:'${khz}'},'CPU frequency set to ${lbl}')">${lbl}</button>`).join('')}
      </div>
    </div>
  `;
}

function renderDrops(d) {
  const drops = d.drops || [];
  document.getElementById('dropCount').textContent = drops.length + ' active';
  if (!drops.length) {
    document.getElementById('dropList').innerHTML = '<div class="drop-empty">No active drops. Share a link or file above to grab it on any device on Wi-Fi.</div>';
    return;
  }
  document.getElementById('dropList').innerHTML = drops.map(item => {
    const minsLeft = Math.max(0, 15 - Math.floor((item.age_sec || 0) / 60));
    const content = item.text
      ? `<span class="drop-code" title="${esc(item.text)}">${esc(item.text)}</span>`
      : `<a class="btn sm primary" href="/api/drop/get/${encodeURIComponent(item.id)}">
           <svg class="ic" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
           ${esc(item.name)} <span class="mono">(${fmtBytes(item.size)})</span>
         </a>`;
    return `
      <div class="drop-item">
        <div class="drop-main">${content}</div>
        <div class="drop-meta">
          <span class="sub">${esc(item.sender)}</span>
          <span class="ttl-badge">${minsLeft}m left</span>
          ${item.text ? `<button class="btn sm" onclick="copyDrop('${esc(item.id)}')">Copy</button>` : ''}
          <button class="btn sm ghost" onclick="delDrop('${esc(item.id)}')">Delete</button>
        </div>
      </div>
    `;
  }).join('');
}

function renderBattery(dev) {
  if (dev.battery === null || dev.battery === undefined) {
    return '<span class="batt">AC / N/A</span>';
  }
  const pct = Math.max(0, Math.min(100, Number(dev.battery)));
  const cls = pct <= 20 ? 'low' : pct <= 50 ? 'warn' : 'ok';
  const bolt = dev.charging
    ? '<svg class="ic" style="width:12px;height:12px;" viewBox="0 0 24 24"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>'
    : '';
  return `<span class="batt ${cls}" title="${dev.charging ? 'Charging' : 'Battery'}">
    <span class="batt-icon"><span class="batt-fill" style="width:${pct}%"></span></span>
    ${pct}%${bolt}
  </span>`;
}

function renderDevices(d) {
  const devs = d.devices || [];
  const onlineCount = devs.filter(x => x.online).length;
  document.getElementById('devCount').textContent = onlineCount + ' / ' + devs.length + ' online';

  if (!devs.length) {
    document.getElementById('devices').innerHTML = '<div class="panel"><div class="drop-empty">No LAN devices detected in ARP table yet.</div></div>';
    return;
  }

  document.getElementById('devices').innerHTML = devs.map(dev => {
    const dotCls = dev.paused ? 'paused' : (dev.online ? 'on' : '');
    const metaParts = [dev.ip, dev.mac, dev.platform].filter(Boolean);
    const schedText = dev.schedule ? (dev.schedule.start + '–' + dev.schedule.end) : '';
    const chips = (d.app_catalog || []).map(a => {
      const blocked = (dev.blocked_apps || []).includes(a.id);
      return `<button class="chip ${blocked ? 'blocked' : ''}" onclick="toggleApp('${esc(dev.ip)}','${esc(a.id)}')" title="${blocked ? 'Click to unblock' : 'Click to block'}"><span class="chip-dot"></span>${esc(a.label)}</button>`;
    }).join('');

    return `
      <article class="dev ${dev.paused ? 'paused' : ''}">
        <div class="dev-top">
          <div class="dev-id">
            <div class="dev-name-row">
              <span class="status-dot ${dotCls}"></span>
              <span class="dev-name">${esc(dev.name)}</span>
              ${dev.paused ? '<span class="tag red">Paused</span>' : ''}
              ${!dev.approved ? '<span class="tag amber">Quarantined</span>' : ''}
              ${schedText ? `<span class="tag amber">Bed ${esc(schedText)}</span>` : ''}
            </div>
            <div class="dev-meta">${esc(metaParts.join(' · '))}</div>
          </div>
          ${renderBattery(dev)}
        </div>

        <div class="dev-metrics">
          <div class="dm"><span class="dm-l">Connected</span><span class="dm-v">${fmtDur(dev.connected_sec)}</span></div>
          <div class="dm"><span class="dm-l">Down</span><span class="dm-v">${fmtBytes(dev.rx_bytes)}</span></div>
          <div class="dm"><span class="dm-l">Up</span><span class="dm-v">${fmtBytes(dev.tx_bytes)}</span></div>
        </div>

        <div class="controls">
          <div class="ctrl-row">
            <button class="btn sm ${dev.paused ? 'active' : 'danger'}" onclick="postAdmin('/api/admin/pause',{ip:'${esc(dev.ip)}',paused:${!dev.paused}},'${dev.paused ? 'Resumed' : 'Paused'} ${esc(dev.name)}')">${dev.paused ? 'Resume' : 'Pause Internet'}</button>
            ${!dev.approved && dev.mac ? `<button class="btn sm active" onclick="postAdmin('/api/admin/approve',{mac:'${esc(dev.mac)}',ip:'${esc(dev.ip)}'},'Approved ${esc(dev.name)}')">Approve Device</button>` : ''}
            <button class="btn sm ${schedText ? 'warn' : ''}" onclick="openBedtime('${esc(dev.ip)}')">${schedText ? 'Bedtime ' + esc(schedText) : 'Bedtime'}</button>
            ${dev.mac ? `<button class="btn sm" onclick="postAdmin('/api/admin/wol',{mac:'${esc(dev.mac)}'},'Magic packet sent to ${esc(dev.name)}')">Wake (WoL)</button>` : ''}
          </div>
          <div>
            <div class="apps-label">App Blocker</div>
            <div class="chips">${chips}</div>
          </div>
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
