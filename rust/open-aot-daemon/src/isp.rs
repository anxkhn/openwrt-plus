use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::http::{http_json_request, write_error, write_html, write_json, HttpRequest};

pub const ISP_HTML: &str = include_str!("../assets/isp.html");
const TARGETS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];
const MAX_CHECKS: usize = 20_000;
const RETENTION_SECS: u64 = 7 * 86_400;
const MAX_OUTAGES: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IspCheck {
    pub ts: u64,
    pub target: String,
    pub up: u8,
    pub rtt_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IspOutage {
    pub started_ts: u64,
    pub ended_ts: Option<u64>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct IspStore {
    #[serde(default)]
    pub checks: Vec<IspCheck>,
    #[serde(default)]
    pub outages: Vec<IspOutage>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IspSummary {
    pub status: &'static str,
    pub latest_rtt_ms: Option<f64>,
    pub uptime_24h_pct: f64,
    pub avg_rtt_24h_ms: Option<f64>,
    pub max_rtt_24h_ms: Option<f64>,
    pub checks_24h: usize,
    pub outages: Vec<IspOutage>,
    pub recent: Vec<IspCheck>,
}

pub struct IspMonitor {
    state_path: PathBuf,
    gotify_url: String,
    gotify_token: String,
    interval_secs: u64,
    store: Mutex<IspStore>,
}

impl IspMonitor {
    pub fn new(
        state_path: PathBuf,
        gotify_url: String,
        gotify_token: String,
        interval_secs: u64,
    ) -> Arc<Self> {
        let store = load_store(&state_path);
        Arc::new(Self {
            state_path,
            gotify_url,
            gotify_token,
            interval_secs: interval_secs.max(5),
            store: Mutex::new(store),
        })
    }

    pub fn spawn_monitor(self: &Arc<Self>) {
        let this = Arc::clone(self);
        thread::spawn(move || {
            this.monitor_loop();
        });
    }

    fn monitor_loop(&self) {
        let mut was_up = {
            let guard = self.store.lock().unwrap();
            guard.checks.last().map(|c| c.up == 1).unwrap_or(true)
        };

        loop {
            let ts = now_unix();
            let mut up = false;
            let mut rtt = None;
            let mut used_target = TARGETS[0];

            for tgt in TARGETS {
                let (ok, ms) = ping_once(tgt);
                if ok {
                    up = true;
                    rtt = ms;
                    used_target = tgt;
                    break;
                }
            }

            let transition = self.record_check(ts, used_target, up, rtt, was_up);
            match transition {
                Some(Transition::Down) => {
                    let when = current_time_label(ts);
                    self.send_gotify(
                        "Airtel Fiber DOWN",
                        &format!("WAN connectivity lost at {}", when),
                        8,
                    );
                }
                Some(Transition::Recovered(ms)) => {
                    self.send_gotify(
                        "Airtel Fiber RECOVERED",
                        &format!("WAN back online ({:.1} ms)", ms),
                        5,
                    );
                }
                None => {}
            }
            was_up = up;

            thread::sleep(Duration::from_secs(self.interval_secs));
        }
    }

    pub fn record_check(
        &self,
        ts: u64,
        target: &str,
        up: bool,
        rtt_ms: Option<f64>,
        was_up: bool,
    ) -> Option<Transition> {
        let mut guard = self.store.lock().unwrap();

        if let Some(last) = guard.checks.last_mut() {
            if last.ts == ts {
                last.target = target.to_string();
                last.up = if up { 1 } else { 0 };
                last.rtt_ms = rtt_ms;
            } else {
                guard.checks.push(IspCheck {
                    ts,
                    target: target.to_string(),
                    up: if up { 1 } else { 0 },
                    rtt_ms,
                });
            }
        } else {
            guard.checks.push(IspCheck {
                ts,
                target: target.to_string(),
                up: if up { 1 } else { 0 },
                rtt_ms,
            });
        }

        // Retain last 7 days and cap at 20,000 checks
        let cutoff = ts.saturating_sub(RETENTION_SECS);
        if let Some(pos) = guard.checks.iter().position(|c| c.ts >= cutoff) {
            if pos > 0 {
                guard.checks.drain(0..pos);
            }
        } else {
            guard.checks.clear();
        }
        if guard.checks.len() > MAX_CHECKS {
            let excess = guard.checks.len() - MAX_CHECKS;
            guard.checks.drain(0..excess);
        }

        let mut transition = None;
        if was_up && !up {
            guard.outages.push(IspOutage {
                started_ts: ts,
                ended_ts: None,
            });
            if guard.outages.len() > MAX_OUTAGES {
                let excess = guard.outages.len() - MAX_OUTAGES;
                guard.outages.drain(0..excess);
            }
            transition = Some(Transition::Down);
        } else if !was_up && up {
            for o in &mut guard.outages {
                if o.ended_ts.is_none() {
                    o.ended_ts = Some(ts);
                }
            }
            transition = Some(Transition::Recovered(rtt_ms.unwrap_or(0.0)));
        }

        save_store(&self.state_path, &guard);
        transition
    }

    pub fn get_summary(&self) -> IspSummary {
        let now = now_unix();
        let guard = self.store.lock().unwrap();
        summarize_store(&guard, now)
    }

    fn send_gotify(&self, title: &str, message: &str, priority: u8) {
        if self.gotify_url.is_empty() || self.gotify_token.is_empty() {
            return;
        }
        let url = format!(
            "{}/message?token={}",
            self.gotify_url.trim_end_matches('/'),
            self.gotify_token
        );
        let payload = json!({
            "title": title,
            "message": message,
            "priority": priority,
        });
        let _ = http_json_request(&url, Some(&payload), 5);
    }

    pub fn handle_request(&self, req: &HttpRequest, stream: &mut TcpStream) {
        if req.method != "GET" {
            write_error(stream, 405);
            return;
        }
        match req.path.as_str() {
            "/api/isp" => {
                let summary = self.get_summary();
                write_json(stream, 200, &summary);
            }
            "/favicon.svg" | "/favicon.ico" | "/icon.svg" => {
                crate::http::write_response(
                    stream,
                    200,
                    "image/svg+xml; charset=utf-8",
                    &[("Cache-Control", "public, max-age=86400")],
                    crate::dashboard::ICON_SVG.as_bytes(),
                );
            }
            "/" | "/index.html" => {
                write_html(stream, ISP_HTML);
            }
            _ => {
                write_error(stream, 404);
            }
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Transition {
    Down,
    Recovered(f64),
}

pub fn summarize_store(store: &IspStore, now: u64) -> IspSummary {
    let recent: Vec<IspCheck> = store.checks.iter().rev().take(30).cloned().collect();
    let outages: Vec<IspOutage> = store.outages.iter().rev().take(20).cloned().collect();

    let cutoff_24h = now.saturating_sub(86_400);
    let mut total = 0usize;
    let mut ok = 0usize;
    let mut rtt_sum = 0.0f64;
    let mut rtt_count = 0usize;
    let mut rtt_max: Option<f64> = None;

    for c in store.checks.iter().rev() {
        if c.ts < cutoff_24h {
            break;
        }
        total += 1;
        if c.up == 1 {
            ok += 1;
        }
        if let Some(ms) = c.rtt_ms {
            rtt_sum += ms;
            rtt_count += 1;
            rtt_max = Some(match rtt_max {
                Some(m) if m >= ms => m,
                _ => ms,
            });
        }
    }

    let uptime_24h_pct = if total > 0 {
        round2((ok as f64 / total as f64) * 100.0)
    } else {
        100.0
    };
    let avg_rtt_24h_ms = if rtt_count > 0 {
        Some(round1(rtt_sum / rtt_count as f64))
    } else {
        None
    };
    let max_rtt_24h_ms = rtt_max.map(round1);

    let status = if recent.is_empty() || recent[0].up == 1 {
        "UP"
    } else {
        "DOWN"
    };
    let latest_rtt_ms = recent.first().and_then(|c| c.rtt_ms);

    IspSummary {
        status,
        latest_rtt_ms,
        uptime_24h_pct,
        avg_rtt_24h_ms,
        max_rtt_24h_ms,
        checks_24h: total,
        outages,
        recent,
    }
}

pub fn ping_once(host: &str) -> (bool, Option<f64>) {
    let output = Command::new("ping")
        .args(["-c", "1", "-W", "2", host])
        .output();
    match output {
        Ok(res) if res.status.success() => {
            let stdout = String::from_utf8_lossy(&res.stdout);
            let ms = parse_ping_rtt(&stdout).unwrap_or(0.0);
            (true, Some(ms))
        }
        _ => (false, None),
    }
}

/// Parses `time=12.3 ms`, `time<1 ms`, `time=4.56ms` from ping output.
pub fn parse_ping_rtt(stdout: &str) -> Option<f64> {
    let bytes = stdout.as_bytes();
    let mut i = 0;
    while i + 5 < bytes.len() {
        if &bytes[i..i + 4] == b"time" && (bytes[i + 4] == b'=' || bytes[i + 4] == b'<') {
            let start = i + 5;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
                end += 1;
            }
            if end > start {
                let mut j = end;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j + 2 <= bytes.len() && &bytes[j..j + 2] == b"ms" {
                    if let Ok(val) = stdout[start..end].parse::<f64>() {
                        return Some(val);
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn load_store(path: &Path) -> IspStore {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_store(path: &Path, store: &IspStore) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("json.tmp");
    if let Ok(data) = serde_json::to_vec(store) {
        if fs::write(&tmp, &data).is_ok() {
            let _ = fs::rename(&tmp, path);
        }
    }
}

fn current_time_label(ts: u64) -> String {
    Command::new("date")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("epoch {}", ts))
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ping_outputs() {
        let busybox = "64 bytes from 1.1.1.1: seq=0 ttl=57 time=14.321 ms\n";
        assert_eq!(parse_ping_rtt(busybox), Some(14.321));
        let sub_ms = "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time<0.5ms\n";
        assert_eq!(parse_ping_rtt(sub_ms), Some(0.5));
        let fail = "1 packets transmitted, 0 received, 100% packet loss\n";
        assert_eq!(parse_ping_rtt(fail), None);
    }

    #[test]
    fn summarizes_checks_and_outages() {
        let mut store = IspStore::default();
        store.checks.push(IspCheck {
            ts: 1000,
            target: "1.1.1.1".into(),
            up: 1,
            rtt_ms: Some(10.0),
        });
        store.checks.push(IspCheck {
            ts: 1030,
            target: "1.1.1.1".into(),
            up: 0,
            rtt_ms: None,
        });
        store.checks.push(IspCheck {
            ts: 1060,
            target: "8.8.8.8".into(),
            up: 1,
            rtt_ms: Some(20.4),
        });
        store.outages.push(IspOutage {
            started_ts: 1030,
            ended_ts: Some(1060),
        });

        let sum = summarize_store(&store, 1060);
        assert_eq!(sum.status, "UP");
        assert_eq!(sum.latest_rtt_ms, Some(20.4));
        assert_eq!(sum.checks_24h, 3);
        assert_eq!(sum.uptime_24h_pct, 66.67);
        assert_eq!(sum.avg_rtt_24h_ms, Some(15.2));
        assert_eq!(sum.max_rtt_24h_ms, Some(20.4));
        assert_eq!(sum.recent.len(), 3);
        assert_eq!(sum.recent[0].ts, 1060);
        assert_eq!(sum.outages.len(), 1);
    }
}
