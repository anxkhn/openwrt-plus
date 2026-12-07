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


HTML_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>HomeGuard v2 — open-aot5222zy</title>
<style>
  :root { color-scheme: dark; --bg:#0d1016; --card:#161b24; --border:#262d3d; --text:#e8edf7; --muted:#8c96ab; --green:#4ade80; --red:#f87171; --amber:#fbbf24; --blue:#60a5fa; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); padding:18px; max-width:1080px; margin-inline:auto; }
  header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px; margin-bottom:14px; }
  h1 { font-size:1.3rem; margin:0; }
  .sub { color:var(--muted); font-size:0.82rem; margin-top:3px; }
  .nav { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:16px; }
  .btn, a.btn { background:#1f2735; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 12px; cursor:pointer; font-size:0.82rem; text-decoration:none; display:inline-block; }
  .btn.active { border-color:var(--green); color:var(--green); }
  .btn.danger { border-color:var(--red); color:var(--red); }
  .stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(155px,1fr)); gap:10px; margin-bottom:16px; }
  .stat { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:11px 13px; }
  .stat .l { font-size:0.7rem; text-transform:uppercase; color:var(--muted); letter-spacing:0.05em; }
  .stat .v { font-size:1.15rem; font-weight:700; margin-top:4px; color:var(--green); }
  .panel { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:14px; margin-bottom:16px; }
  .devices { display:grid; grid-template-columns:repeat(auto-fit,minmax(310px,1fr)); gap:12px; }
  .dev { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:14px; }
  .dev.paused { border-color:var(--red); }
  .dev-top { display:flex; justify-content:space-between; align-items:flex-start; gap:8px; }
  .name { font-weight:600; font-size:1rem; display:flex; align-items:center; gap:7px; }
  .dot { width:9px; height:9px; border-radius:50%; background:var(--muted); display:inline-block; }
  .dot.on { background:var(--green); }
  .meta { color:var(--muted); font-size:0.77rem; margin-top:4px; }
  .batt { font-size:0.8rem; font-weight:600; padding:3px 8px; border-radius:999px; background:#1e2633; border:1px solid var(--border); white-space:nowrap; }
  .batt.ok { color:var(--green); } .batt.warn { color:var(--amber); } .batt.low { color:var(--red); }
  .row { display:flex; flex-wrap:wrap; gap:12px; margin-top:9px; font-size:0.8rem; color:var(--muted); }
  .controls { margin-top:11px; padding-top:10px; border-top:1px solid var(--border); display:none; }
  body.admin .controls { display:block; }
  .admin-bar { display:none; flex-wrap:wrap; gap:8px; margin-bottom:16px; }
  body.admin .admin-bar { display:flex; }
  .chips { display:flex; flex-wrap:wrap; gap:6px; margin-top:8px; }
  .chip { font-size:0.74rem; padding:4px 8px; border-radius:999px; border:1px solid var(--border); background:#11151d; color:var(--muted); cursor:pointer; }
  .chip.blocked { background:#3b161b; border-color:var(--red); color:#fecaca; }
  input, textarea { background:#0d1016; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 10px; font-family:inherit; font-size:0.85rem; }
  .drop-item { display:flex; justify-content:space-between; align-items:center; padding:8px 0; border-bottom:1px solid var(--border); gap:10px; }
</style>
</head>
<body>
  <header>
    <div>
      <h1>HomeGuard v2</h1>
      <div class="sub" id="meta">Loading router OS...</div>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <button class="btn" id="adminBtn" onclick="toggleAdmin()">Admin Login</button>
    </div>
  </header>

  <div class="nav">
    <a class="btn" href="http://192.168.1.1:3000/" target="_blank">AdGuard Pro</a>
    <a class="btn" href="http://192.168.1.1:3923/" target="_blank">Copyparty Cloud</a>
    <a class="btn" href="http://192.168.1.1:8082/" target="_blank">MicroBin</a>
    <a class="btn" href="http://192.168.1.1:8085/" target="_blank">Gotify Alerts</a>
    <a class="btn" href="http://192.168.1.1:8086/" target="_blank">ISP Logger</a>
  </div>

  <div class="stats" id="stats"></div>

  <div class="admin-bar" id="adminBar"></div>

  <div class="panel">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
      <strong>LAN Drop (Instant File &amp; Text Share — auto-clears in 15 min)</strong>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <input id="dropText" placeholder="Paste link or text to share..." style="min-width:220px;" />
        <button class="btn" onclick="sendDropText()">Share Text</button>
        <input type="file" id="dropFile" style="max-width:210px;" onchange="sendDropFile()" />
      </div>
    </div>
    <div id="dropList" class="meta">No active drops yet.</div>
  </div>

  <div class="devices" id="devices"></div>

<script>
let adminPin = sessionStorage.getItem('hg_pin') || '';
if (adminPin) document.body.classList.add('admin');

function fmtBytes(b){ if(b<1024)return b+' B'; if(b<1048576)return (b/1024).toFixed(1)+' KB'; if(b<1073741824)return (b/1048576).toFixed(1)+' MB'; return (b/1073741824).toFixed(2)+' GB'; }
function fmtDur(s){ if(!s)return '0m'; const h=Math.floor(s/3600),m=Math.floor((s%3600)/60); return h?`${h}h ${m}m`:`${m}m`; }
function toggleAdmin(){
  if(adminPin){ adminPin=''; sessionStorage.removeItem('hg_pin'); document.body.classList.remove('admin'); refresh(); return; }
  const p = prompt('Enter HomeGuard Admin PIN:');
  if(!p) return;
  adminPin = p; sessionStorage.setItem('hg_pin', p); document.body.classList.add('admin'); refresh();
}
async function postAdmin(path, body){
  const r = await fetch(path, { method:'POST', headers:{'Content-Type':'application/json','X-Admin-Pin':adminPin}, body:JSON.stringify(body) });
  if(r.status===401){ alert('Invalid Admin PIN'); toggleAdmin(); return; }
  await refresh();
}
async function toggleApp(ip, name, cur, appId){
  const s = new Set(cur); if(s.has(appId)) s.delete(appId); else s.add(appId);
  await postAdmin('/api/admin/apps', { ip, name, apps: Array.from(s) });
}
async function setBedtime(ip){
  const val = prompt('Bedtime window HH:MM-HH:MM (blank to clear), e.g. 22:00-07:00:');
  if(val === null) return;
  if(!val.trim()){ await postAdmin('/api/admin/schedule', { ip, start:'', end:'' }); return; }
  const parts = val.split('-');
  if(parts.length===2) await postAdmin('/api/admin/schedule', { ip, start:parts[0].trim(), end:parts[1].trim() });
}
async function sendDropText(){
  const el = document.getElementById('dropText');
  if(!el.value.trim()) return;
  await fetch('/api/drop/text', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({text:el.value}) });
  el.value=''; await refresh();
}
async function sendDropFile(){
  const inp = document.getElementById('dropFile');
  if(!inp.files.length) return;
  const f = inp.files[0];
  await fetch('/api/drop/file?name=' + encodeURIComponent(f.name), { method:'POST', body: f });
  inp.value=''; await refresh();
}
async function refresh(){
  const d = await (await fetch('/api/status')).json();
  document.getElementById('adminBtn').textContent = adminPin ? 'Admin Active (Logout)' : 'Admin Login';
  document.getElementById('meta').textContent = `${d.hostname} | Linux ${d.kernel} | Alpine ${d.alpine} | ${d.devices.filter(x=>x.online).length} online`;
  const app = d.storage.app || {free_mb:0};
  const ispText = d.isp ? `${d.isp.status} · ${d.isp.latest_rtt_ms ?? '--'} ms (${d.isp.uptime_24h_pct}%)` : 'N/A';
  document.getElementById('stats').innerHTML = [
    ['Airtel WAN', ispText],
    ['RAM Free', `${d.memory.avail_mb} MiB`],
    ['SoC Temp / CPU', `${d.temp_c ?? '--'} C · ${Math.round(Number(d.cpu_khz||0)/1000)} MHz`],
    ['/tmp/app Free', `${app.free_mb} MiB`],
    ['Uptime', fmtDur(d.uptime_sec)],
  ].map(([l,v])=>`<div class="stat"><div class="l">${l}</div><div class="v">${v}</div></div>`).join('');

  document.getElementById('adminBar').innerHTML = `
    <button class="btn ${d.leds_off?'active':''}" onclick="postAdmin('/api/admin/leds',{off:${!d.leds_off}})">LEDs: ${d.leds_off?'OFF (Night)':'ON'}</button>
    <button class="btn ${d.guard_enabled?'danger':''}" onclick="postAdmin('/api/admin/guard',{enabled:${!d.guard_enabled}})">New-Device Guard: ${d.guard_enabled?'ON':'OFF'}</button>
    <button class="btn" onclick="postAdmin('/api/admin/cpu',{khz:'500000'})">CPU 500MHz</button>
    <button class="btn" onclick="postAdmin('/api/admin/cpu',{khz:'800000'})">CPU 800MHz</button>
    <button class="btn" onclick="postAdmin('/api/admin/cpu',{khz:'1200000'})">CPU 1.2GHz</button>
  `;

  document.getElementById('dropList').innerHTML = d.drops.length ? d.drops.map(item => `
    <div class="drop-item">
      <div>${item.text ? `<code>${item.text.replace(/</g,'&lt;')}</code>` : `<a class="btn" href="/api/drop/get/${item.id}">${item.name} (${fmtBytes(item.size)})</a>`} <span class="meta">from ${item.sender} · ${Math.max(0,15-Math.floor(item.age_sec/60))}m left</span></div>
      <button class="btn" onclick="fetch('/api/drop/del/${item.id}',{method:'POST'}).then(refresh)">Delete</button>
    </div>
  `).join('') : '<span class="meta">No active drops. Share a link or file above to grab it on any device on Wi-Fi.</span>';

  document.getElementById('devices').innerHTML = d.devices.map(dev => {
    let batt = '<span class="batt">No Battery</span>';
    if(dev.battery!==null && dev.battery!==undefined){
      const cls = dev.battery<=20?'low':dev.battery<=50?'warn':'ok';
      batt = `<span class="batt ${cls}">${dev.battery}%${dev.charging?' CHG':''}</span>`;
    }
    const chips = d.app_catalog.map(a => {
      const blocked = (dev.blocked_apps||[]).includes(a.id);
      const appsJson = JSON.stringify(dev.blocked_apps||[]).replace(/"/g,'&quot;');
      return `<button class="chip ${blocked?'blocked':''}" onclick="toggleApp('${dev.ip}','${dev.name.replace(/'/g,'')}',${appsJson},'${a.id}')">${blocked?'BLOCKED: ':''}${a.label}</button>`;
    }).join('');
    const schedLabel = dev.schedule ? `Bedtime ${dev.schedule.start}-${dev.schedule.end}` : 'Set Bedtime';
    return `<div class="dev ${dev.paused?'paused':''}">
      <div class="dev-top">
        <div>
          <div class="name"><span class="dot ${dev.online?'on':''}"></span>${dev.name}${dev.paused?' (PAUSED)':''}</div>
          <div class="meta">${dev.ip} ${dev.mac?'· '+dev.mac:''} ${dev.platform?'· '+dev.platform:''}</div>
        </div>
        ${batt}
      </div>
      <div class="row">
        <span>Connected: <b>${fmtDur(dev.connected_sec)}</b></span>
        <span>Down: <b>${fmtBytes(dev.rx_bytes)}</b></span>
        <span>Up: <b>${fmtBytes(dev.tx_bytes)}</b></span>
      </div>
      <div class="controls">
        <div style="display:flex;flex-wrap:wrap;gap:6px;">
          <button class="btn ${dev.paused?'active':'danger'}" onclick="postAdmin('/api/admin/pause',{ip:'${dev.ip}',paused:${!dev.paused}})">${dev.paused?'Resume':'Pause Internet'}</button>
          ${!dev.approved && dev.mac ? `<button class="btn active" onclick="postAdmin('/api/admin/approve',{mac:'${dev.mac}',ip:'${dev.ip}'})">Approve Device</button>` : ''}
          <button class="btn" onclick="setBedtime('${dev.ip}')">${schedLabel}</button>
          ${dev.mac ? `<button class="btn" onclick="postAdmin('/api/admin/wol',{mac:'${dev.mac}'})">Wake (WoL)</button>` : ''}
        </div>
        <div class="chips">${chips}</div>
      </div>
    </div>`;
  }).join('');
}
refresh(); setInterval(refresh, 5000);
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
