#!/usr/bin/env python3
"""HomeGuard + Router Telemetry Web App for open-aot5222zy (port 8080).

Features:
- Live router telemetry (RAM, SoC temp, /tmp/app & USB storage, uptime)
- Auto-discovered LAN devices (/proc/net/arp + host /etc/hosts)
- Per-device connected duration & RX/TX data accounting (iptables HOMEGUARD_ACCT)
- Companion battery/platform heartbeats (POST /api/heartbeat)
- Admin PIN-protected 1-tap Pause Internet (iptables HOMEGUARD_BLOCK)
- Admin PIN-protected 1-tap Per-Device App Blocker via AdGuard Home API
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

AGH_BASE = os.environ.get("AGH_BASE", "http://127.0.0.1:3000")
HOST_HOSTS = os.environ.get("HOST_HOSTS", "/mnt/host-hosts")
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

# In-memory state (zero flash wear)
FIRST_SEEN: dict[str, float] = {}
HEARTBEATS: dict[str, dict] = {}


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
    return subprocess.run(
        [_ipt_bin(), "-w", "5"] + args,
        capture_output=True,
        text=True,
        check=False,
    )


def ensure_iptables_chains() -> None:
    for chain in ("HOMEGUARD_BLOCK", "HOMEGUARD_ACCT"):
        _run_ipt(["-N", chain])
        chk = _run_ipt(["-C", "FORWARD", "-j", chain])
        if chk.returncode != 0:
            _run_ipt(["-I", "FORWARD", "1", "-j", chain])


def _read_hostnames() -> dict[str, str]:
    names: dict[str, str] = {}
    for p in (HOST_HOSTS, "/etc/hosts"):
        text = _read_text(p)
        if not text:
            continue
        for line in text.splitlines():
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

    # Include devices that sent a heartbeat even if ARP entry expired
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


def _sync_accounting_and_read_bytes(ips: list[str]) -> dict[str, dict[str, int]]:
    usage: dict[str, dict[str, int]] = {ip: {"rx_bytes": 0, "tx_bytes": 0} for ip in ips}
    out = _run_ipt(["-L", "HOMEGUARD_ACCT", "-v", "-n", "-x"]).stdout
    tracked_src: set[str] = set()
    tracked_dst: set[str] = set()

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
        if len(parts) >= 5 and parts[0] == "DROP":
            if parts[3] != "0.0.0.0/0":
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


def _agh_request(path: str, payload: dict | None = None) -> dict | list | None:
    url = AGH_BASE.rstrip("/") + path
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8", errors="ignore").strip()
            return json.loads(raw) if raw else {}
    except (urllib.error.URLError, OSError, json.JSONDecodeError):
        return None


def _get_agh_blocked_by_ip() -> dict[str, list[str]]:
    res = _agh_request("/control/clients")
    mapping: dict[str, list[str]] = {}
    if not isinstance(res, dict):
        return mapping
    for c in res.get("clients") or []:
        svcs = c.get("blocked_services") or []
        for ident in c.get("ids") or []:
            mapping[ident] = list(svcs)
    return mapping


def set_device_blocked_apps(ip: str, name: str, apps: list[str]) -> bool:
    valid_ids = {aid for aid, _ in APP_CATALOG}
    clean_apps = [a for a in apps if a in valid_ids]
    clients_resp = _agh_request("/control/clients")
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
        res = _agh_request("/control/clients/update", {"name": existing["name"], "data": client_obj})
    else:
        res = _agh_request("/control/clients/add", client_obj)
    return res is not None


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

    uptime_raw = _read_text("/proc/uptime").split()
    uptime_s = int(float(uptime_raw[0])) if uptime_raw else 0
    loadavg = " ".join(_read_text("/proc/loadavg").split()[:3])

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
    usage = _sync_accounting_and_read_bytes([d["ip"] for d in devices]) if devices else {}
    paused_ips = _read_paused_ips() if devices else set()
    blocked_map = _get_agh_blocked_by_ip() if devices else {}
    now = time.time()

    for d in devices:
        ip = d["ip"]
        hb = HEARTBEATS.get(ip)
        if hb:
            if hb.get("name"):
                d["name"] = hb["name"]
            d["battery"] = hb.get("battery")
            d["charging"] = hb.get("charging", False)
            d["platform"] = hb.get("platform", "")
            d["hb_age_sec"] = int(now - hb.get("ts", now))
        else:
            d["battery"] = None
            d["charging"] = False
            d["platform"] = ""
            d["hb_age_sec"] = None
        d["rx_bytes"] = usage.get(ip, {}).get("rx_bytes", 0)
        d["tx_bytes"] = usage.get(ip, {}).get("tx_bytes", 0)
        d["paused"] = ip in paused_ips
        d["blocked_apps"] = blocked_map.get(ip, [])

    return {
        "hostname": socket.gethostname(),
        "alpine": _read_text("/etc/alpine-release", "unknown"),
        "kernel": os.uname().release,
        "arch": os.uname().machine,
        "loadavg": loadavg,
        "uptime_sec": uptime_s,
        "temp_c": temp_c,
        "memory": {"total_mb": total_mb, "used_mb": used_mb, "avail_mb": avail_mb},
        "storage": storage,
        "devices": devices,
        "app_catalog": [{"id": aid, "label": label} for aid, label in APP_CATALOG],
    }


HTML_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>HomeGuard — open-aot5222zy</title>
<style>
  :root { color-scheme: dark; --bg:#0d1016; --card:#161b24; --border:#262d3d; --text:#e8edf7; --muted:#8c96ab; --green:#4ade80; --red:#f87171; --amber:#fbbf24; --blue:#60a5fa; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:var(--bg); color:var(--text); padding:20px; max-width:1040px; margin-inline:auto; }
  header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; margin-bottom:18px; }
  h1 { font-size:1.3rem; margin:0; }
  .sub { color:var(--muted); font-size:0.82rem; margin-top:4px; }
  .btn { background:#1f2735; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:8px 14px; cursor:pointer; font-size:0.85rem; }
  .btn.active { border-color:var(--green); color:var(--green); }
  .btn.danger { border-color:var(--red); color:var(--red); }
  .stats { display:grid; grid-template-columns:repeat(auto-fit, minmax(170px, 1fr)); gap:10px; margin-bottom:20px; }
  .stat { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px 14px; }
  .stat .l { font-size:0.72rem; text-transform:uppercase; color:var(--muted); letter-spacing:0.05em; }
  .stat .v { font-size:1.25rem; font-weight:700; margin-top:4px; color:var(--green); }
  .devices { display:grid; grid-template-columns:repeat(auto-fit, minmax(300px, 1fr)); gap:12px; }
  .dev { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:14px; }
  .dev.paused { border-color:var(--red); }
  .dev-top { display:flex; justify-content:space-between; align-items:flex-start; gap:8px; }
  .name { font-weight:600; font-size:1rem; display:flex; align-items:center; gap:8px; }
  .dot { width:9px; height:9px; border-radius:50%; background:var(--muted); display:inline-block; }
  .dot.on { background:var(--green); }
  .meta { color:var(--muted); font-size:0.78rem; margin-top:4px; }
  .batt { font-size:0.82rem; font-weight:600; padding:3px 8px; border-radius:999px; background:#1e2633; border:1px solid var(--border); white-space:nowrap; }
  .batt.ok { color:var(--green); }
  .batt.warn { color:var(--amber); }
  .batt.low { color:var(--red); }
  .row { display:flex; gap:14px; margin-top:10px; font-size:0.82rem; color:var(--muted); }
  .controls { margin-top:12px; padding-top:10px; border-top:1px solid var(--border); display:none; }
  body.admin .controls { display:block; }
  .chips { display:flex; flex-wrap:wrap; gap:6px; margin-top:8px; }
  .chip { font-size:0.75rem; padding:4px 9px; border-radius:999px; border:1px solid var(--border); background:#11151d; color:var(--muted); cursor:pointer; }
  .chip.blocked { background:#3b161b; border-color:var(--red); color:#fecaca; }
</style>
</head>
<body>
  <header>
    <div>
      <h1>HomeGuard</h1>
      <div class="sub" id="meta">Loading router telemetry...</div>
    </div>
    <div>
      <button class="btn" id="adminBtn" onclick="toggleAdmin()">Admin Login</button>
    </div>
  </header>

  <div class="stats" id="stats"></div>
  <div class="devices" id="devices"></div>

<script>
let adminPin = sessionStorage.getItem('hg_pin') || '';
if (adminPin) document.body.classList.add('admin');

function fmtBytes(b) {
  if (b < 1024) return b + ' B';
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
  if (b < 1073741824) return (b / 1048576).toFixed(1) + ' MB';
  return (b / 1073741824).toFixed(2) + ' GB';
}
function fmtDur(s) {
  if (!s) return '0m';
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
  return h ? `${h}h ${m}m` : `${m}m`;
}
function toggleAdmin() {
  if (adminPin) {
    adminPin = '';
    sessionStorage.removeItem('hg_pin');
    document.body.classList.remove('admin');
    document.getElementById('adminBtn').textContent = 'Admin Login';
    return;
  }
  const p = prompt('Enter HomeGuard Admin PIN:');
  if (!p) return;
  adminPin = p;
  sessionStorage.setItem('hg_pin', p);
  document.body.classList.add('admin');
  document.getElementById('adminBtn').textContent = 'Admin Active (Logout)';
}
async function postAdmin(path, body) {
  const r = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Admin-Pin': adminPin },
    body: JSON.stringify(body),
  });
  if (r.status === 401) {
    alert('Invalid Admin PIN');
    toggleAdmin();
    return;
  }
  await refresh();
}
async function togglePause(ip, paused) {
  await postAdmin('/api/admin/pause', { ip, paused });
}
async function toggleApp(ip, name, currentApps, appId) {
  const set = new Set(currentApps);
  if (set.has(appId)) set.delete(appId); else set.add(appId);
  await postAdmin('/api/admin/apps', { ip, name, apps: Array.from(set) });
}
async function refresh() {
  const r = await fetch('/api/status');
  const d = await r.json();
  document.getElementById('adminBtn').textContent = adminPin ? 'Admin Active (Logout)' : 'Admin Login';
  document.getElementById('meta').textContent =
    `${d.hostname} | Linux ${d.kernel} | Alpine ${d.alpine} | ${d.devices.filter(x=>x.online).length} devices online`;
  const app = d.storage.app || { free_mb: 0, total_mb: 0 };
  document.getElementById('stats').innerHTML = [
    ['Memory Free', `${d.memory.avail_mb} MiB`],
    ['SoC Temp', d.temp_c !== null ? `${d.temp_c} C` : 'N/A'],
    ['/tmp/app Free', `${app.free_mb} MiB`],
    ['Uptime', fmtDur(d.uptime_sec)],
  ].map(([l, v]) => `<div class="stat"><div class="l">${l}</div><div class="v">${v}</div></div>`).join('');

  document.getElementById('devices').innerHTML = d.devices.map(dev => {
    let battHtml = '<span class="batt">No Battery</span>';
    if (dev.battery !== null && dev.battery !== undefined) {
      const cls = dev.battery <= 20 ? 'low' : dev.battery <= 50 ? 'warn' : 'ok';
      battHtml = `<span class="batt ${cls}">${dev.battery}%${dev.charging ? ' CHG' : ''}</span>`;
    }
    const chips = d.app_catalog.map(a => {
      const blocked = (dev.blocked_apps || []).includes(a.id);
      const appsJson = JSON.stringify(dev.blocked_apps || []).replace(/"/g, '&quot;');
      return `<button class="chip ${blocked ? 'blocked' : ''}" onclick="toggleApp('${dev.ip}','${dev.name.replace(/'/g,"")}',${appsJson},'${a.id}')">${blocked ? 'BLOCKED: ' : ''}${a.label}</button>`;
    }).join('');
    return `<div class="dev ${dev.paused ? 'paused' : ''}">
      <div class="dev-top">
        <div>
          <div class="name"><span class="dot ${dev.online ? 'on' : ''}"></span>${dev.name}${dev.paused ? ' (PAUSED)' : ''}</div>
          <div class="meta">${dev.ip} ${dev.mac ? '· ' + dev.mac : ''} ${dev.platform ? '· ' + dev.platform : ''}</div>
        </div>
        ${battHtml}
      </div>
      <div class="row">
        <span>Connected: <b>${fmtDur(dev.connected_sec)}</b></span>
        <span>Down: <b>${fmtBytes(dev.rx_bytes)}</b></span>
        <span>Up: <b>${fmtBytes(dev.tx_bytes)}</b></span>
      </div>
      <div class="controls">
        <button class="btn ${dev.paused ? 'active' : 'danger'}" onclick="togglePause('${dev.ip}', ${!dev.paused})">
          ${dev.paused ? 'Resume Internet' : 'Pause Internet'}
        </button>
        <div class="chips">${chips}</div>
      </div>
    </div>`;
  }).join('');
}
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
        raw = self.rfile.read(min(length, 16384))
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
            if isinstance(batt, (int, float)):
                batt = max(0, min(100, int(batt)))
            else:
                batt = None
            HEARTBEATS[ip] = {
                "name": str(data.get("name") or "")[:64],
                "platform": str(data.get("platform") or "")[:32],
                "battery": batt,
                "charging": bool(data.get("charging", False)),
                "ts": time.time(),
            }
            self._send_json(200, {"ok": True, "ip": ip})
            return

        if self.path == "/api/admin/pause":
            if not self._check_admin():
                self._send_json(401, {"error": "unauthorized"})
                return
            data = self._read_json()
            ip = str(data.get("ip") or "")
            if ip.count(".") != 3:
                self._send_json(400, {"error": "invalid ip"})
                return
            set_device_paused(ip, bool(data.get("paused", False)))
            self._send_json(200, {"ok": True, "ip": ip, "paused": bool(data.get("paused", False))})
            return

        if self.path == "/api/admin/apps":
            if not self._check_admin():
                self._send_json(401, {"error": "unauthorized"})
                return
            data = self._read_json()
            ip = str(data.get("ip") or "")
            if ip.count(".") != 3:
                self._send_json(400, {"error": "invalid ip"})
                return
            ok = set_device_blocked_apps(ip, str(data.get("name") or ip), list(data.get("apps") or []))
            self._send_json(200 if ok else 502, {"ok": ok, "ip": ip})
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
    ensure_iptables_chains()
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
