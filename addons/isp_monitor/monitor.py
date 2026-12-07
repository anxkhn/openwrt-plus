#!/usr/bin/env python3
"""Lightweight Airtel ISP Uptime, Latency & Packet-Loss Logger (SQLite + HTTP UI on :8086)."""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DB_PATH = os.environ.get("ISP_DB_PATH", "/mnt/isp/isp.db")
GOTIFY_URL = os.environ.get("GOTIFY_URL", "")
GOTIFY_TOKEN = os.environ.get("GOTIFY_TOKEN", "")
TARGETS = ("1.1.1.1", "8.8.8.8")
PING_RE = re.compile(r"time[=<]([0-9.]+)\s*ms")


def init_db(db_path: str) -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS checks (
                ts INTEGER PRIMARY KEY,
                target TEXT NOT NULL,
                up INTEGER NOT NULL,
                rtt_ms REAL
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS outages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_ts INTEGER NOT NULL,
                ended_ts INTEGER
            )"""
        )


def ping_once(host: str) -> tuple[bool, float | None]:
    res = subprocess.run(
        ["ping", "-c", "1", "-W", "2", host],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return False, None
    m = PING_RE.search(res.stdout)
    return True, float(m.group(1)) if m else 0.0


def send_gotify(title: str, message: str, priority: int = 5) -> None:
    if not GOTIFY_URL or not GOTIFY_TOKEN:
        return
    url = f"{GOTIFY_URL.rstrip('/')}/message?token={GOTIFY_TOKEN}"
    data = json.dumps({"title": title, "message": message, "priority": priority}).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=5).read()
    except Exception:
        pass


def monitor_loop(db_path: str, interval: int = 30) -> None:
    init_db(db_path)
    was_up = True
    while True:
        ts = int(time.time())
        up, rtt, used_target = False, None, TARGETS[0]
        for tgt in TARGETS:
            ok, ms = ping_once(tgt)
            if ok:
                up, rtt, used_target = True, ms, tgt
                break

        with sqlite3.connect(db_path) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO checks (ts, target, up, rtt_ms) VALUES (?, ?, ?, ?)",
                (ts, used_target, 1 if up else 0, rtt),
            )
            # Keep last 7 days (~20k rows) to stay tiny on flash
            conn.execute("DELETE FROM checks WHERE ts < ?", (ts - 7 * 86400,))

            if was_up and not up:
                conn.execute("INSERT INTO outages (started_ts, ended_ts) VALUES (?, NULL)", (ts,))
                send_gotify("Airtel Fiber DOWN", f"WAN connectivity lost at {time.ctime(ts)}", priority=8)
            elif not was_up and up:
                conn.execute("UPDATE outages SET ended_ts = ? WHERE ended_ts IS NULL", (ts,))
                send_gotify("Airtel Fiber RECOVERED", f"WAN back online ({rtt:.1f} ms)", priority=5)
            was_up = up

        time.sleep(interval)


def get_summary(db_path: str) -> dict:
    init_db(db_path)
    now = int(time.time())
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        recent = [dict(r) for r in conn.execute("SELECT ts, target, up, rtt_ms FROM checks ORDER BY ts DESC LIMIT 120")]
        row24 = conn.execute(
            "SELECT COUNT(*) AS n, SUM(up) AS ok, AVG(rtt_ms) AS avg_ms, MAX(rtt_ms) AS max_ms FROM checks WHERE ts >= ?",
            (now - 86400,),
        ).fetchone()
        outages = [dict(r) for r in conn.execute("SELECT started_ts, ended_ts FROM outages ORDER BY id DESC LIMIT 20")]

    total = row24["n"] or 0
    ok = row24["ok"] or 0
    uptime_pct = round((ok / total) * 100.0, 2) if total else 100.0
    return {
        "status": "UP" if (not recent or recent[0]["up"] == 1) else "DOWN",
        "latest_rtt_ms": recent[0]["rtt_ms"] if recent else None,
        "uptime_24h_pct": uptime_pct,
        "avg_rtt_24h_ms": round(row24["avg_ms"], 1) if row24["avg_ms"] is not None else None,
        "max_rtt_24h_ms": round(row24["max_ms"], 1) if row24["max_ms"] is not None else None,
        "checks_24h": total,
        "outages": outages,
        "recent": recent[:30],
    }


HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Airtel ISP Uptime & Ping Logger</title>
<style>
  :root{color-scheme:dark;--bg:#0d1016;--card:#161b24;--b:#262d3d;--t:#e8edf7;--m:#8c96ab;--g:#4ade80;--r:#f87171;}
  body{margin:0;padding:20px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--bg);color:var(--t);max-width:860px;margin-inline:auto;}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:16px 0;}
  .card{background:var(--card);border:1px solid var(--b);border-radius:10px;padding:14px;}
  .l{font-size:.75rem;color:var(--m);text-transform:uppercase;}
  .v{font-size:1.35rem;font-weight:700;margin-top:4px;color:var(--g);}
  .v.down{color:var(--r);}
  table{width:100%;border-collapse:collapse;font-size:.82rem;background:var(--card);border:1px solid var(--b);}
  th,td{padding:8px 10px;border-bottom:1px solid var(--b);text-align:left;}
  th{color:var(--m);}
</style></head><body>
  <h2>Airtel ISP Uptime &amp; Ping Logger</h2>
  <div class="grid" id="stats"></div>
  <h3>Recent Checks</h3>
  <table><thead><tr><th>Time</th><th>Target</th><th>Status</th><th>Latency</th></tr></thead><tbody id="rows"></tbody></table>
<script>
async function load(){
  const d = await (await fetch('/api/isp')).json();
  document.getElementById('stats').innerHTML = [
    ['WAN Status', d.status, d.status==='DOWN'?'down':''],
    ['Latest Ping', d.latest_rtt_ms!==null?d.latest_rtt_ms+' ms':'--', ''],
    ['24h Uptime', d.uptime_24h_pct+'%', ''],
    ['24h Avg / Max', (d.avg_rtt_24h_ms??'--')+' / '+(d.max_rtt_24h_ms??'--')+' ms', '']
  ].map(([l,v,c])=>`<div class="card"><div class="l">${l}</div><div class="v ${c}">${v}</div></div>`).join('');
  document.getElementById('rows').innerHTML = d.recent.map(r=>
    `<tr><td>${new Date(r.ts*1000).toLocaleTimeString()}</td><td>${r.target}</td><td>${r.up?'UP':'DOWN'}</td><td>${r.rtt_ms!==null?r.rtt_ms+' ms':'timeout'}</td></tr>`
  ).join('');
}
load(); setInterval(load, 15000);
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/api/isp":
            body = json.dumps(get_summary(DB_PATH)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path in ("/", "/index.html"):
            body = HTML.encode()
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
    p.add_argument("--port", type=int, default=8086)
    p.add_argument("--interval", type=int, default=30)
    args = p.parse_args()
    t = threading.Thread(target=monitor_loop, args=(DB_PATH, args.interval), daemon=True)
    t.start()
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
