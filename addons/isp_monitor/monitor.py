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
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Airtel ISP Uptime &amp; Ping Logger</title>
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
    background-image: radial-gradient(rgba(255, 255, 255, 0.03) 1px, transparent 1px);
    background-size: 24px 24px;
    min-height: 100vh;
  }

  .wrap {
    max-width: 980px;
    margin: 0 auto;
    padding: 20px 18px 60px;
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
    margin-bottom: 18px;
  }

  .head-left {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .back-link {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    width: fit-content;
    font-family: var(--mono);
    font-size: 0.72rem;
    color: var(--text-2);
    text-decoration: none;
    padding: 4px 8px;
    border-radius: 5px;
    background: var(--surface);
    border: 1px solid var(--border);
    transition: background 140ms var(--ease), border-color 140ms var(--ease), color 140ms var(--ease);
  }

  .back-link:hover {
    background: var(--surface-2);
    border-color: var(--border-strong);
    color: var(--text);
  }

  h1 {
    margin: 0;
    font-size: 1.15rem;
    font-weight: 650;
    letter-spacing: -0.02em;
  }

  .sub {
    font-family: var(--mono);
    font-size: 0.73rem;
    color: var(--muted);
    font-variant-numeric: tabular-nums;
  }

  .head-right {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .status-pill {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 6px 12px;
    border-radius: 99px;
    font-family: var(--mono);
    font-size: 0.74rem;
    font-weight: 700;
    letter-spacing: 0.08em;
    border: 1px solid var(--border);
    background: var(--surface-2);
    color: var(--text-2);
  }

  .status-pill.online {
    color: var(--green);
    background: var(--green-bg);
    border-color: var(--green-bd);
  }

  .status-pill.outage {
    color: #fca5a5;
    background: var(--red-bg);
    border-color: var(--red-bd);
  }

  .led {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: currentColor;
  }

  .status-pill.online .led {
    box-shadow: 0 0 0 0 rgba(34, 197, 94, 0.55);
    animation: pulseG 2s infinite;
  }

  .status-pill.outage .led {
    box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.6);
    animation: pulseR 1.4s infinite;
  }

  @keyframes pulseG {
    0% { box-shadow: 0 0 0 0 rgba(34, 197, 94, 0.5); }
    70% { box-shadow: 0 0 0 7px rgba(34, 197, 94, 0); }
    100% { box-shadow: 0 0 0 0 rgba(34, 197, 94, 0); }
  }

  @keyframes pulseR {
    0% { box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.55); }
    70% { box-shadow: 0 0 0 7px rgba(239, 68, 68, 0); }
    100% { box-shadow: 0 0 0 0 rgba(239, 68, 68, 0); }
  }

  .btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: var(--surface-2);
    color: var(--text-2);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 6px 10px;
    font-family: var(--mono);
    font-size: 0.72rem;
    cursor: pointer;
    transition: background 140ms var(--ease), border-color 140ms var(--ease), color 140ms var(--ease), transform 100ms var(--ease);
  }

  .btn:hover {
    background: var(--surface-3);
    border-color: var(--border-strong);
    color: var(--text);
  }

  .btn:active { transform: scale(0.98); }

  /* KPI Grid */
  .grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 10px;
    margin-bottom: 16px;
  }

  @media (max-width: 760px) {
    .grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }

  @media (max-width: 420px) {
    .grid { grid-template-columns: 1fr; }
  }

  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 13px 14px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .kpi-l {
    font-size: 0.66rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
  }

  .kpi-v {
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    font-size: 1.28rem;
    font-weight: 700;
    color: var(--text);
  }

  .kpi-v.ok { color: var(--green); }
  .kpi-v.down { color: var(--red); }
  .kpi-v.warn { color: var(--amber); }

  .kpi-sub {
    font-family: var(--mono);
    font-size: 0.69rem;
    color: var(--muted);
    font-variant-numeric: tabular-nums;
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
    transition: width 300ms var(--ease);
  }

  .bar-fill.warn { background: var(--amber); }
  .bar-fill.down { background: var(--red); }

  /* Panels */
  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 15px 16px;
    margin-bottom: 16px;
  }

  .panel-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 12px;
  }

  .panel-title {
    font-size: 0.74rem;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--text-2);
  }

  .pill {
    font-family: var(--mono);
    font-size: 0.68rem;
    color: var(--text-2);
    background: var(--surface-2);
    border: 1px solid var(--border);
    padding: 2px 7px;
    border-radius: 5px;
    font-variant-numeric: tabular-nums;
  }

  /* Sparkline Chart */
  .chart-box {
    width: 100%;
    background: var(--bg);
    border: 1px solid var(--divider);
    border-radius: var(--radius-sm);
    padding: 10px 10px 6px;
  }

  .chart-box svg {
    width: 100%;
    height: auto;
    display: block;
  }

  .chart-foot {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-top: 6px;
    font-family: var(--mono);
    font-size: 0.68rem;
    color: var(--muted);
  }

  /* Outages */
  .outage-list {
    display: flex;
    flex-direction: column;
  }

  .outage-item {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    padding: 9px 0;
    border-top: 1px solid var(--divider);
    font-family: var(--mono);
    font-size: 0.77rem;
    font-variant-numeric: tabular-nums;
  }

  .outage-item:first-child { border-top: none; padding-top: 2px; }

  .outage-empty {
    display: flex;
    align-items: center;
    gap: 8px;
    color: var(--green);
    font-size: 0.8rem;
    font-family: var(--mono);
    padding: 4px 0;
  }

  .badge {
    font-family: var(--mono);
    font-size: 0.66rem;
    font-weight: 650;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    padding: 2px 7px;
    border-radius: 4px;
    display: inline-block;
  }

  .badge.up { color: var(--green); background: var(--green-bg); border: 1px solid var(--green-bd); }
  .badge.down { color: #fca5a5; background: var(--red-bg); border: 1px solid var(--red-bd); }

  /* Table */
  .table-wrap {
    overflow-x: auto;
    border: 1px solid var(--divider);
    border-radius: var(--radius-sm);
    background: var(--bg);
  }

  table {
    width: 100%;
    border-collapse: collapse;
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    font-size: 0.78rem;
  }

  th, td {
    padding: 9px 12px;
    border-bottom: 1px solid var(--divider);
    text-align: left;
    white-space: nowrap;
  }

  tr:last-child td { border-bottom: none; }

  th {
    font-size: 0.66rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    background: var(--surface-2);
  }

  tbody tr:hover td {
    background: rgba(255, 255, 255, 0.02);
  }

  .rtt-cell {
    display: flex;
    align-items: center;
    gap: 10px;
  }

  .rtt-bar-wrap {
    width: 72px;
    height: 4px;
    background: rgba(255, 255, 255, 0.06);
    border-radius: 99px;
    overflow: hidden;
  }

  .rtt-bar {
    height: 100%;
    border-radius: 99px;
    background: var(--cyan);
  }

  .rtt-bar.warn { background: var(--amber); }
  .rtt-bar.high { background: var(--red); }

  svg.ic {
    width: 13px;
    height: 13px;
    stroke: currentColor;
    fill: none;
    stroke-width: 1.9;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="head-left">
      <a class="back-link" href="http://192.168.1.1:8080/">
        <svg class="ic" viewBox="0 0 24 24"><line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/></svg>
        <span>HomeGuard</span>
      </a>
      <h1>Airtel ISP Uptime &amp; Ping Logger</h1>
      <div class="sub" id="subMeta">WAN Telemetry &middot; :8086 &middot; Polling every 15s</div>
    </div>
    <div class="head-right">
      <div class="status-pill" id="statusBadge"><span class="led"></span><span id="statusText">CHECKING</span></div>
      <button class="btn" onclick="load()" title="Refresh now">Refresh</button>
    </div>
  </header>

  <section class="grid" id="stats" aria-label="ISP Key Metrics"></section>

  <section class="panel" aria-label="Latency Sparkline">
    <div class="panel-head">
      <span class="panel-title">Latency Trend (Recent Checks)</span>
      <span class="pill" id="chartSummary">--</span>
    </div>
    <div class="chart-box" id="chartBox"></div>
    <div class="chart-foot">
      <span id="chartStart">--</span>
      <span>ICMP RTT (ms) &middot; red tick = timeout</span>
      <span id="chartEnd">--</span>
    </div>
  </section>

  <section class="panel" aria-label="Recorded Outages">
    <div class="panel-head">
      <span class="panel-title">Outages Log</span>
      <span class="pill" id="outageCount">0 events</span>
    </div>
    <div class="outage-list" id="outages"></div>
  </section>

  <section class="panel" aria-label="Recent Ping Checks">
    <div class="panel-head">
      <span class="panel-title">Recent Checks</span>
      <span class="pill" id="recentCount">0 samples</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Time</th><th>Target</th><th>Status</th><th>Latency</th></tr>
        </thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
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

function renderSparkline(recent) {
  const box = document.getElementById('chartBox');
  const summary = document.getElementById('chartSummary');
  const cStart = document.getElementById('chartStart');
  const cEnd = document.getElementById('chartEnd');

  if (!recent || !recent.length) {
    box.innerHTML = '<div class="sub" style="padding:26px 8px;text-align:center;">Waiting for ping samples...</div>';
    summary.textContent = '0 samples';
    cStart.textContent = '--';
    cEnd.textContent = '--';
    return;
  }

  const pts = [...recent].reverse();
  cStart.textContent = fmtTime(pts[0].ts);
  cEnd.textContent = fmtTime(pts[pts.length - 1].ts);

  const validRtts = pts.filter(p => p.up && p.rtt_ms !== null && p.rtt_ms !== undefined).map(p => Number(p.rtt_ms));
  const minR = validRtts.length ? Math.min(...validRtts) : 0;
  const maxR = validRtts.length ? Math.max(...validRtts) : 10;
  const avgR = validRtts.length ? (validRtts.reduce((a, b) => a + b, 0) / validRtts.length) : 0;
  summary.textContent = validRtts.length
    ? `min ${minR.toFixed(1)} · avg ${avgR.toFixed(1)} · max ${maxR.toFixed(1)} ms`
    : 'No valid replies';

  const W = 720, H = 170;
  const padL = 44, padR = 14, padT = 14, padB = 18;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const yMin = Math.max(0, Math.floor(minR * 0.85));
  const yMax = Math.max(yMin + 5, Math.ceil(maxR * 1.15));
  const yMid = (yMin + yMax) / 2;

  const xAt = (i) => pts.length === 1 ? padL + plotW / 2 : padL + (i / (pts.length - 1)) * plotW;
  const yAt = (v) => padT + plotH - ((v - yMin) / (yMax - yMin)) * plotH;

  let segments = [];
  let current = [];
  const dots = [];

  pts.forEach((p, i) => {
    const x = xAt(i);
    if (p.up && p.rtt_ms !== null && p.rtt_ms !== undefined) {
      const y = yAt(Number(p.rtt_ms));
      current.push([x, y]);
      dots.push(`<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3" fill="#38bdf8" stroke="#090b0f" stroke-width="1.2"><title>${fmtTime(p.ts)} · ${Number(p.rtt_ms).toFixed(1)} ms (${esc(p.target)})</title></circle>`);
    } else {
      if (current.length) { segments.push(current); current = []; }
      dots.push(`<line x1="${x.toFixed(1)}" y1="${padT}" x2="${x.toFixed(1)}" y2="${padT + plotH}" stroke="rgba(239,68,68,0.4)" stroke-width="1.5" stroke-dasharray="3 3"/>`);
      dots.push(`<circle cx="${x.toFixed(1)}" cy="${(padT + plotH).toFixed(1)}" r="3.5" fill="#ef4444"><title>${fmtTime(p.ts)} · TIMEOUT</title></circle>`);
    }
  });
  if (current.length) segments.push(current);

  const areaPaths = segments.map(seg => {
    if (seg.length < 2) return '';
    const line = seg.map(([x, y], idx) => (idx === 0 ? 'M' : 'L') + x.toFixed(1) + ' ' + y.toFixed(1)).join(' ');
    const baseY = (padT + plotH).toFixed(1);
    return `<path d="${line} L${seg[seg.length - 1][0].toFixed(1)} ${baseY} L${seg[0][0].toFixed(1)} ${baseY} Z" fill="url(#rttGrad)" />`;
  }).join('');

  const linePaths = segments.map(seg => {
    if (seg.length < 2) return '';
    const dAttr = seg.map(([x, y], idx) => (idx === 0 ? 'M' : 'L') + x.toFixed(1) + ' ' + y.toFixed(1)).join(' ');
    return `<path d="${dAttr}" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />`;
  }).join('');

  const gridLines = [
    [padT, yMax.toFixed(0)],
    [padT + plotH / 2, yMid.toFixed(0)],
    [padT + plotH, yMin.toFixed(0)]
  ].map(([y, lbl]) => `
    <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="rgba(255,255,255,0.07)" stroke-width="1" />
    <text x="${padL - 8}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" fill="#667085" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="10">${lbl}</text>
  `).join('');

  box.innerHTML = `
    <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Latency sparkline chart">
      <defs>
        <linearGradient id="rttGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#38bdf8" stop-opacity="0.24" />
          <stop offset="100%" stop-color="#38bdf8" stop-opacity="0.01" />
        </linearGradient>
      </defs>
      ${gridLines}
      ${areaPaths}
      ${linePaths}
      ${dots.join('')}
    </svg>
  `;
}

async function load() {
  try {
    const d = await (await fetch('/api/isp')).json();
    const isUp = d.status !== 'DOWN';
    const badge = document.getElementById('statusBadge');
    badge.className = 'status-pill ' + (isUp ? 'online' : 'outage');
    document.getElementById('statusText').textContent = isUp ? 'ONLINE' : 'OUTAGE';
    document.getElementById('subMeta').textContent = `WAN Telemetry · :8086 · Updated ${new Date().toLocaleTimeString()}`;

    const upPct = Number(d.uptime_24h_pct ?? 100);
    const upCls = upPct < 95 ? 'down' : upPct < 99 ? 'warn' : 'ok';
    const latestTarget = (d.recent && d.recent.length) ? d.recent[0].target : '--';

    document.getElementById('stats').innerHTML = `
      <div class="card">
        <div class="kpi-l">WAN Status</div>
        <div class="kpi-v ${isUp ? 'ok' : 'down'}">${esc(d.status)}</div>
        <div class="kpi-sub">${d.checks_24h || 0} checks / 24h</div>
      </div>
      <div class="card">
        <div class="kpi-l">Latest Ping</div>
        <div class="kpi-v">${d.latest_rtt_ms !== null && d.latest_rtt_ms !== undefined ? Number(d.latest_rtt_ms).toFixed(1) + ' ms' : '--'}</div>
        <div class="kpi-sub">Target ${esc(latestTarget)}</div>
      </div>
      <div class="card">
        <div class="kpi-l">24h Uptime</div>
        <div class="kpi-v ${upCls}">${upPct.toFixed(2)}%</div>
        <div class="bar-track"><div class="bar-fill ${upCls}" style="width:${Math.min(100, Math.max(0, upPct))}%"></div></div>
      </div>
      <div class="card">
        <div class="kpi-l">24h Avg / Max</div>
        <div class="kpi-v">${d.avg_rtt_24h_ms ?? '--'} / ${d.max_rtt_24h_ms ?? '--'} <span style="font-size:.78rem;font-weight:500;color:var(--muted);">ms</span></div>
        <div class="kpi-sub">ICMP round-trip</div>
      </div>
    `;

    renderSparkline(d.recent || []);

    const outages = d.outages || [];
    document.getElementById('outageCount').textContent = outages.length + (outages.length === 1 ? ' event' : ' events');
    if (!outages.length) {
      document.getElementById('outages').innerHTML = '<div class="outage-empty"><svg class="ic" viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg><span>No outages recorded</span></div>';
    } else {
      const nowSec = Math.floor(Date.now() / 1000);
      document.getElementById('outages').innerHTML = outages.map(o => {
        const ongoing = !o.ended_ts;
        const dur = fmtSpan((o.ended_ts || nowSec) - o.started_ts);
        return `
          <div class="outage-item">
            <div>
              <span style="color:var(--text);">${fmtDateTime(o.started_ts)}</span>
              <span style="color:var(--muted);"> &rarr; </span>
              ${ongoing ? '<span class="badge down">Ongoing</span>' : `<span style="color:var(--text-2);">${fmtDateTime(o.ended_ts)}</span>`}
            </div>
            <span class="pill">Duration ${dur}</span>
          </div>
        `;
      }).join('');
    }

    const recent = d.recent || [];
    document.getElementById('recentCount').textContent = recent.length + ' samples';
    const maxRecent = Math.max(20, ...recent.map(r => Number(r.rtt_ms || 0)));
    document.getElementById('rows').innerHTML = recent.length ? recent.map(r => {
      const rtt = (r.rtt_ms !== null && r.rtt_ms !== undefined) ? Number(r.rtt_ms) : null;
      const barW = rtt !== null ? Math.min(100, Math.round((rtt / maxRecent) * 100)) : 0;
      const barCls = rtt !== null ? (rtt > 100 ? 'high' : rtt > 45 ? 'warn' : '') : '';
      return `
        <tr>
          <td>${fmtTime(r.ts)}</td>
          <td style="color:var(--text-2);">${esc(r.target)}</td>
          <td><span class="badge ${r.up ? 'up' : 'down'}">${r.up ? 'UP' : 'DOWN'}</span></td>
          <td>
            ${rtt !== null
              ? `<div class="rtt-cell"><span>${rtt.toFixed(1)} ms</span><div class="rtt-bar-wrap"><div class="rtt-bar ${barCls}" style="width:${barW}%"></div></div></div>`
              : '<span style="color:var(--red);">timeout</span>'}
          </td>
        </tr>
      `;
    }).join('') : '<tr><td colspan="4" style="color:var(--muted);text-align:center;padding:18px;">No checks recorded yet.</td></tr>';
  } catch (e) {
    const badge = document.getElementById('statusBadge');
    badge.className = 'status-pill outage';
    document.getElementById('statusText').textContent = 'UNREACHABLE';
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
