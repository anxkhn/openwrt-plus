#!/usr/bin/env python3
"""Lightweight zero-dependency live dashboard for open-aot5222zy (runs on port 8080)."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def _read_text(path: str, default: str = "") -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return default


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
    }


HTML_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>open-aot5222zy Dashboard</title>
<style>
  :root { color-scheme: dark; --bg: #0f1115; --card: #171a21; --border: #262b36; --text: #e6ebf5; --muted: #8b95a7; --accent: #4ade80; }
  body { margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: var(--bg); color: var(--text); padding: 24px; }
  h1 { font-size: 1.25rem; margin: 0 0 4px; }
  .sub { color: var(--muted); font-size: 0.85rem; margin-bottom: 20px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; max-width: 960px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
  .label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }
  .val { font-size: 1.45rem; font-weight: 700; margin-top: 6px; color: var(--accent); }
  .detail { color: var(--muted); font-size: 0.8rem; margin-top: 6px; }
</style>
</head>
<body>
  <h1>open-aot5222zy</h1>
  <div class="sub" id="meta">Loading router telemetry...</div>
  <div class="grid" id="cards"></div>
<script>
async function refresh() {
  const r = await fetch('/api/status');
  const d = await r.json();
  document.getElementById('meta').textContent =
    `${d.hostname} | Linux ${d.kernel} (${d.arch}) | Alpine ${d.alpine} | Load: ${d.loadavg}`;
  const hrs = Math.floor(d.uptime_sec / 3600);
  const mins = Math.floor((d.uptime_sec % 3600) / 60);
  const app = d.storage.app || { free_mb: 0, total_mb: 0, used_pct: 0 };
  const cards = [
    ['Memory Free', `${d.memory.avail_mb} MiB`, `${d.memory.used_mb} / ${d.memory.total_mb} MiB used`],
    ['SoC Temp', d.temp_c !== null ? `${d.temp_c} C` : 'N/A', 'Realtek RTL9607F (2x Cortex-A55)'],
    ['Persistent /tmp/app', `${app.free_mb} MiB free`, `${app.used_pct}% of ${app.total_mb} MiB used`],
    ['Uptime', `${hrs}h ${mins}m`, 'Zero-flash unlocked mode'],
  ];
  document.getElementById('cards').innerHTML = cards.map(([l, v, dt]) =>
    `<div class="card"><div class="label">${l}</div><div class="val">${v}</div><div class="detail">${dt}</div></div>`
  ).join('');
}
refresh();
setInterval(refresh, 5000);
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/api/status":
            body = json.dumps(collect_metrics()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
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

    def log_message(self, fmt: str, *args) -> None:
        return


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8080)
    args = p.parse_args()
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
