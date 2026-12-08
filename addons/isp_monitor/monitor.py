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


HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
<title>Airtel ISP Uptime &amp; Ping Logger</title>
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
    max-width: 960px;
    margin: 0 auto;
    padding: max(28px, env(safe-area-inset-top)) clamp(18px, 4vw, 40px) 96px;
  }
  .mono { font-family: var(--mono); font-variant-numeric: tabular-nums; }
  :focus-visible { outline: 2px solid var(--ink); outline-offset: 2px; border-radius: 3px; }

  .back {
    display: inline-block;
    font-size: 0.82rem;
    color: var(--ink-3);
    text-decoration: none;
    padding: 4px 0;
    transition: color 140ms var(--out);
  }
  @media (hover: hover) and (pointer: fine) { .back:hover { color: var(--ink); } }

  header {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    justify-content: space-between;
    gap: 16px 24px;
    margin-top: 18px;
    padding-bottom: 20px;
    border-bottom: 1px solid var(--ink);
  }
  h1 { margin: 0; font-size: 0.95rem; font-weight: 500; color: var(--ink-2); letter-spacing: 0; }
  .verdict {
    margin-top: 6px;
    font-size: clamp(2.8rem, 9vw, 4.6rem);
    font-weight: 600;
    letter-spacing: -0.045em;
    line-height: 0.95;
  }
  .verdict.down { color: var(--signal); }
  .verdict.idle { color: var(--ink-3); }
  .sub { margin-top: 12px; font-family: var(--mono); font-size: 0.74rem; color: var(--ink-3); }
  .btn {
    min-height: 34px;
    padding: 0 14px;
    background: transparent;
    border: 1px solid var(--rule);
    border-radius: 6px;
    font: inherit;
    font-size: 0.82rem;
    font-weight: 500;
    color: var(--ink);
    cursor: pointer;
    transition: transform 140ms var(--out), border-color 140ms var(--out);
  }
  .btn:active { transform: scale(0.97); }
  @media (hover: hover) and (pointer: fine) { .btn:hover { border-color: var(--ink); } }

  .stats {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    border-bottom: 1px solid var(--rule);
  }
  .stat { padding: 22px 16px 20px 0; min-width: 0; }
  .stat + .stat { padding-left: 16px; border-left: 1px solid var(--rule-soft); }
  .stat-l { font-size: 0.78rem; color: var(--ink-3); }
  .stat-v {
    margin-top: 8px;
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    font-size: 1.55rem;
    letter-spacing: -0.03em;
    line-height: 1.1;
    white-space: nowrap;
  }
  .stat-v small { font-size: 0.72rem; color: var(--ink-3); letter-spacing: 0; margin-left: 3px; }
  .stat-v.warn { color: var(--caution); }
  .stat-v.err { color: var(--signal); }
  .stat-s { margin-top: 8px; font-family: var(--mono); font-size: 0.7rem; color: var(--ink-3); }
  @media (max-width: 720px) {
    .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .stat, .stat + .stat { padding: 18px 14px 16px 0; border-left: 0; border-bottom: 1px solid var(--rule-soft); }
    .stat:nth-child(even) { padding-left: 14px; border-left: 1px solid var(--rule-soft); }
    .stat:nth-last-child(-n+2) { border-bottom: 0; }
  }

  .sect-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 6px 16px;
    margin: 44px 0 14px;
  }
  .sect-head h2 { margin: 0; font-size: 1.05rem; font-weight: 600; letter-spacing: -0.015em; }
  .note { font-family: var(--mono); font-size: 0.72rem; color: var(--ink-3); }

  .chart svg { display: block; width: 100%; height: auto; overflow: visible; }
  .chart text { font-family: var(--mono); font-size: 10px; fill: var(--ink-3); }
  .chart .grid { stroke: var(--rule-soft); stroke-width: 1; shape-rendering: crispEdges; }
  .chart .axis { stroke: var(--rule); stroke-width: 1; shape-rendering: crispEdges; }
  .chart .line { fill: none; stroke: var(--ink); stroke-width: 1.5; stroke-linejoin: round; stroke-linecap: round; vector-effect: non-scaling-stroke; }
  .chart .pt { fill: var(--ink); }
  .chart .lost { stroke: var(--signal); stroke-width: 1.5; vector-effect: non-scaling-stroke; }
  .chart .lost-pt { fill: var(--signal); }
  .chart-foot { display: flex; justify-content: space-between; margin-top: 8px; font-family: var(--mono); font-size: 0.7rem; color: var(--ink-3); }
  .empty { padding: 18px 0; font-size: 0.86rem; color: var(--ink-3); }

  .outage {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 4px 16px;
    padding: 12px 0;
    border-top: 1px solid var(--rule-soft);
    font-family: var(--mono);
    font-size: 0.8rem;
    font-variant-numeric: tabular-nums;
  }
  .outage:first-child { border-top: 1px solid var(--rule); }
  .outage .when { color: var(--ink); }
  .outage .when i { font-style: normal; color: var(--ink-3); margin: 0 6px; }
  .outage .dur { color: var(--ink-2); }
  .outage .live { color: var(--signal); }

  .table-scroll { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-family: var(--mono); font-variant-numeric: tabular-nums; font-size: 0.8rem; }
  th, td { text-align: left; padding: 10px 16px 10px 0; white-space: nowrap; border-bottom: 1px solid var(--rule-soft); }
  th { font-weight: 400; font-size: 0.74rem; color: var(--ink-3); border-bottom: 1px solid var(--rule); font-family: var(--sans); }
  td.r, th.r { text-align: right; padding-right: 0; }
  td.lost { color: var(--signal); }
  td.slow { color: var(--caution); }
</style>
</head>
<body>
<div class="wrap">
  <a class="back" href="http://192.168.1.1:8080/">Back to HomeGuard</a>
  <header>
    <div>
      <h1>Airtel fiber, WAN link</h1>
      <div class="verdict idle" id="verdict">Checking</div>
      <div class="sub" id="subMeta">Port 8086, refreshed every 15 seconds</div>
    </div>
    <button class="btn" onclick="load()">Refresh</button>
  </header>

  <section class="stats" id="stats" aria-label="ISP key metrics"></section>

  <div class="sect-head">
    <h2>Latency</h2>
    <span class="note" id="chartSummary">--</span>
  </div>
  <section class="chart" aria-label="Latency chart">
    <div id="chartBox"></div>
    <div class="chart-foot">
      <span id="chartStart">--</span>
      <span>Round trip in ms. Red marks are timeouts.</span>
      <span id="chartEnd">--</span>
    </div>
  </section>

  <div class="sect-head">
    <h2>Outages</h2>
    <span class="note" id="outageCount">0 events</span>
  </div>
  <section id="outages" aria-label="Recorded outages"></section>

  <div class="sect-head">
    <h2>Recent checks</h2>
    <span class="note" id="recentCount">0 samples</span>
  </div>
  <section class="table-scroll" aria-label="Recent ping checks">
    <table>
      <thead>
        <tr><th>Time</th><th>Target</th><th>Result</th><th class="r">Latency</th></tr>
      </thead>
      <tbody id="rows"></tbody>
    </table>
  </section>
</div>

<script>
function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function fmtTime(ts) {
  return new Date(ts * 1000).toLocaleTimeString();
}

function fmtDateTime(ts) {
  return new Date(ts * 1000).toLocaleString();
}

function fmtSpan(sec) {
  sec = Math.max(0, Math.round(sec));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h) return h + 'h ' + m + 'm';
  if (m) return m + 'm ' + s + 's';
  return s + 's';
}

function renderChart(recent) {
  const box = document.getElementById('chartBox');
  const summary = document.getElementById('chartSummary');
  const cStart = document.getElementById('chartStart');
  const cEnd = document.getElementById('chartEnd');

  if (!recent || !recent.length) {
    box.innerHTML = '<div class="empty">Waiting for the first ping sample.</div>';
    summary.textContent = '0 samples';
    cStart.textContent = '--';
    cEnd.textContent = '--';
    return;
  }

  const pts = [...recent].reverse();
  cStart.textContent = fmtTime(pts[0].ts);
  cEnd.textContent = fmtTime(pts[pts.length - 1].ts);

  const ok = pts.filter(p => p.up && p.rtt_ms !== null && p.rtt_ms !== undefined).map(p => Number(p.rtt_ms));
  const minR = ok.length ? Math.min(...ok) : 0;
  const maxR = ok.length ? Math.max(...ok) : 10;
  const avgR = ok.length ? ok.reduce((a, b) => a + b, 0) / ok.length : 0;
  summary.textContent = ok.length
    ? 'min ' + minR.toFixed(1) + '  avg ' + avgR.toFixed(1) + '  max ' + maxR.toFixed(1) + ' ms'
    : 'No replies in window';

  const W = 720, H = 200, padL = 34, padR = 4, padT = 8, padB = 8;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const yMin = Math.max(0, Math.floor(minR * 0.85));
  const yMax = Math.max(yMin + 5, Math.ceil(maxR * 1.15));
  const xAt = i => pts.length === 1 ? padL + plotW / 2 : padL + (i / (pts.length - 1)) * plotW;
  const yAt = v => padT + plotH - ((v - yMin) / (yMax - yMin)) * plotH;
  const base = padT + plotH;

  const segs = [];
  let cur = [];
  const marks = [];
  pts.forEach((p, i) => {
    const x = xAt(i);
    if (p.up && p.rtt_ms !== null && p.rtt_ms !== undefined) {
      const y = yAt(Number(p.rtt_ms));
      cur.push(x.toFixed(1) + ' ' + y.toFixed(1));
      marks.push('<circle class="pt" cx="' + x.toFixed(1) + '" cy="' + y.toFixed(1) + '" r="' + (pts.length > 60 ? 1.6 : 2.4) + '"><title>' + fmtTime(p.ts) + '  ' + Number(p.rtt_ms).toFixed(1) + ' ms  ' + esc(p.target) + '</title></circle>');
    } else {
      if (cur.length) { segs.push(cur); cur = []; }
      marks.push('<line class="lost" x1="' + x.toFixed(1) + '" y1="' + padT + '" x2="' + x.toFixed(1) + '" y2="' + base + '"><title>' + fmtTime(p.ts) + '  timeout</title></line>');
      marks.push('<circle class="lost-pt" cx="' + x.toFixed(1) + '" cy="' + base + '" r="3"/>');
    }
  });
  if (cur.length) segs.push(cur);

  const lines = segs.filter(s => s.length > 1).map(s => '<polyline class="line" points="' + s.join(' ') + '"/>').join('');
  const ticks = [[padT, yMax], [padT + plotH / 2, (yMin + yMax) / 2], [base, yMin]].map(([y, v]) =>
    '<line class="grid" x1="' + padL + '" x2="' + (W - padR) + '" y1="' + y.toFixed(1) + '" y2="' + y.toFixed(1) + '"/>' +
    '<text x="' + (padL - 8) + '" y="' + (y + 3.5).toFixed(1) + '" text-anchor="end">' + Math.round(v) + '</text>'
  ).join('');

  box.innerHTML = '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Latency over the most recent checks">' +
    ticks + '<line class="axis" x1="' + padL + '" x2="' + (W - padR) + '" y1="' + base + '" y2="' + base + '"/>' +
    lines + marks.join('') + '</svg>';
}

async function load() {
  try {
    const d = await (await fetch('/api/isp')).json();
    const isUp = d.status !== 'DOWN';
    const v = document.getElementById('verdict');
    v.className = 'verdict ' + (isUp ? '' : 'down');
    v.textContent = isUp ? 'Online' : 'Outage';
    document.getElementById('subMeta').textContent = 'Port 8086, updated ' + new Date().toLocaleTimeString();

    const upPct = Number(d.uptime_24h_pct ?? 100);
    const upCls = upPct < 95 ? 'err' : upPct < 99 ? 'warn' : '';
    const latestTarget = (d.recent && d.recent.length) ? d.recent[0].target : '--';
    const hasRtt = d.latest_rtt_ms !== null && d.latest_rtt_ms !== undefined;

    document.getElementById('stats').innerHTML =
      '<div class="stat"><div class="stat-l">Latest ping</div><div class="stat-v">' + (hasRtt ? Number(d.latest_rtt_ms).toFixed(1) + '<small>ms</small>' : '--') + '</div><div class="stat-s">via ' + esc(latestTarget) + '</div></div>' +
      '<div class="stat"><div class="stat-l">Uptime, 24h</div><div class="stat-v ' + upCls + '">' + upPct.toFixed(2) + '<small>%</small></div><div class="stat-s">' + (d.checks_24h || 0) + ' checks</div></div>' +
      '<div class="stat"><div class="stat-l">Average, 24h</div><div class="stat-v">' + (d.avg_rtt_24h_ms ?? '--') + '<small>ms</small></div><div class="stat-s">ICMP round trip</div></div>' +
      '<div class="stat"><div class="stat-l">Worst, 24h</div><div class="stat-v">' + (d.max_rtt_24h_ms ?? '--') + '<small>ms</small></div><div class="stat-s">single slowest reply</div></div>';

    renderChart(d.recent || []);

    const outages = d.outages || [];
    document.getElementById('outageCount').textContent = outages.length + (outages.length === 1 ? ' event' : ' events');
    if (!outages.length) {
      document.getElementById('outages').innerHTML = '<div class="empty">No outages recorded.</div>';
    } else {
      const nowSec = Math.floor(Date.now() / 1000);
      document.getElementById('outages').innerHTML = outages.map(o => {
        const ongoing = !o.ended_ts;
        const dur = fmtSpan((o.ended_ts || nowSec) - o.started_ts);
        return '<div class="outage"><span class="when">' + fmtDateTime(o.started_ts) + '<i>to</i>' +
          (ongoing ? '<span class="live">still down</span>' : fmtDateTime(o.ended_ts)) +
          '</span><span class="dur">' + dur + '</span></div>';
      }).join('');
    }

    const recent = d.recent || [];
    document.getElementById('recentCount').textContent = recent.length + ' samples';
    document.getElementById('rows').innerHTML = recent.length ? recent.map(r => {
      const rtt = (r.rtt_ms !== null && r.rtt_ms !== undefined) ? Number(r.rtt_ms) : null;
      const cls = !r.up ? 'lost' : (rtt !== null && rtt > 100 ? 'slow' : '');
      return '<tr><td>' + fmtTime(r.ts) + '</td><td>' + esc(r.target) + '</td><td class="' + (r.up ? '' : 'lost') + '">' + (r.up ? 'Reply' : 'Timeout') + '</td><td class="r ' + cls + '">' + (rtt !== null ? rtt.toFixed(1) + ' ms' : '--') + '</td></tr>';
    }).join('') : '<tr><td colspan="4" class="empty">No checks recorded yet.</td></tr>';
  } catch (e) {
    const v = document.getElementById('verdict');
    v.className = 'verdict down';
    v.textContent = 'Unreachable';
    document.getElementById('subMeta').textContent = 'Could not reach the monitor API. Retrying every 15 seconds.';
  }
}

load();
setInterval(load, 15000);
</script>
</body>
</html>"""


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
