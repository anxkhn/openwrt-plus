use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::http::{
    http_json_request, url_decode, url_encode, write_error, write_html, write_json, write_response,
    HttpRequest, MAX_UPLOAD_BYTES,
};
use crate::isp::{IspMonitor, IspSummary};

pub const HOMEGUARD_HTML: &str = include_str!("../assets/homeguard.html");
const DROP_DIR: &str = "/tmp/landrop";
const DROP_TTL_SECS: u64 = 900;

const APP_CATALOG: [(&str, &str); 10] = [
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
];

const OUI_VENDORS: [(&str, &str); 16] = [
    ("C0:C7:DB", "Apple"),
    ("F0:18:98", "Apple"),
    ("3C:06:30", "Apple"),
    ("A4:83:E7", "Apple"),
    ("DC:A6:32", "Raspberry Pi"),
    ("B8:27:EB", "Raspberry Pi"),
    ("E4:5F:01", "Raspberry Pi"),
    ("C8:16:DA", "Realme / OPPO"),
    ("E8:5A:8B", "Xiaomi"),
    ("64:CC:2E", "Xiaomi"),
    ("78:86:2E", "Intel / PC"),
    ("00:1A:2B", "Samsung"),
    ("D0:22:BE", "Samsung"),
    ("FC:65:DE", "Amazon"),
    ("44:65:0D", "Amazon"),
    ("B0:CE:18", "OnePlus"),
];

const DNS_FINGERPRINTS: [(&[&str], &str); 8] = [
    (
        &["icloud.com", "apple.com", "push-apple.com", "mzstatic.com"],
        "Apple device",
    ),
    (
        &["samsungcloud.com", "samsung.com", "samsungqbe.com"],
        "Samsung device",
    ),
    (&["miui.com", "xiaomi.com", "xiaomi.net"], "Xiaomi / Redmi"),
    (
        &["heytapdl.com", "coloros.com", "oppomobile.com", "realme.com"],
        "Realme / OPPO",
    ),
    (
        &["windowsupdate.com", "msftconnecttest.com", "microsoft.com"],
        "Windows PC",
    ),
    (
        &["firetvcaptiveportal.com", "amazonvideo.com", "a2z.com"],
        "Amazon / Fire TV",
    ),
    (&["lgtvcommon.com", "lge.com"], "LG Smart TV"),
    (
        &[
            "connectivitycheck.gstatic.com",
            "googleapis.com",
            "android.clients.google.com",
        ],
        "Android device",
    ),
];

const VALID_CPU_KHZ: [&str; 6] = [
    "500000", "600000", "800000", "1000000", "1100000", "1200000",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Schedule {
    pub start: String,
    pub end: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistentState {
    #[serde(default)]
    pub guard_enabled: bool,
    #[serde(default)]
    pub approved_macs: Vec<String>,
    #[serde(default)]
    pub schedules: HashMap<String, Schedule>,
    #[serde(default)]
    pub aliases: HashMap<String, String>,
    #[serde(default)]
    pub leds_off: bool,
}

#[derive(Debug, Clone)]
struct Heartbeat {
    mac: String,
    name: String,
    platform: String,
    battery: Option<i64>,
    charging: bool,
    ts: f64,
}

#[derive(Debug, Clone)]
struct DropItem {
    id: String,
    name: String,
    sender: String,
    size: usize,
    text: String,
    ts: f64,
    path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
struct DropInfo {
    id: String,
    name: String,
    sender: String,
    size: usize,
    text: String,
    age_sec: u64,
}

#[derive(Debug, Clone, Serialize)]
struct DomainEntry {
    domain: String,
    blocked: bool,
    reason: String,
    time: String,
}

#[derive(Debug, Clone, Default)]
struct WifiStation {
    rx_bytes: u64,
    tx_bytes: u64,
    signal: Option<i32>,
    band: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct StorageInfo {
    total_mb: f64,
    free_mb: f64,
    used_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
struct MemoryInfo {
    total_mb: f64,
    used_mb: f64,
    avail_mb: f64,
}

#[derive(Debug, Clone, Serialize)]
struct DeviceInfo {
    ip: String,
    mac: String,
    name: String,
    online: bool,
    connected_sec: u64,
    battery: Option<i64>,
    charging: bool,
    platform: String,
    vendor: String,
    private_mac: bool,
    rx_bytes: u64,
    tx_bytes: u64,
    signal: Option<i32>,
    band: Option<String>,
    paused: bool,
    blocked_apps: Vec<String>,
    approved: bool,
    schedule: Option<Schedule>,
}

#[derive(Debug, Clone, Serialize)]
struct AppCatalogItem {
    id: &'static str,
    label: &'static str,
}

#[derive(Debug, Serialize)]
struct StatusResponse {
    hostname: String,
    alpine: String,
    kernel: String,
    arch: String,
    uptime_sec: u64,
    temp_c: Option<f64>,
    cpu_khz: String,
    leds_off: bool,
    guard_enabled: bool,
    memory: MemoryInfo,
    storage: HashMap<String, StorageInfo>,
    isp: Option<IspSummary>,
    devices: Vec<DeviceInfo>,
    drops: Vec<DropInfo>,
    app_catalog: Vec<AppCatalogItem>,
}

pub struct DashboardConfig {
    pub admin_pin: String,
    pub agh_base: String,
    pub host_hosts: String,
    pub state_path: PathBuf,
}

pub struct Dashboard {
    cfg: DashboardConfig,
    isp: Arc<IspMonitor>,
    state: Mutex<PersistentState>,
    first_seen: Mutex<HashMap<String, f64>>,
    heartbeats: Mutex<HashMap<String, Heartbeat>>,
    drops: Mutex<HashMap<String, DropItem>>,
    drop_seq: AtomicU64,
}

impl Dashboard {
    pub fn new(cfg: DashboardConfig, isp: Arc<IspMonitor>) -> Arc<Self> {
        let state = load_state(&cfg.state_path);
        Arc::new(Self {
            cfg,
            isp,
            state: Mutex::new(state),
            first_seen: Mutex::new(HashMap::new()),
            heartbeats: Mutex::new(HashMap::new()),
            drops: Mutex::new(HashMap::new()),
            drop_seq: AtomicU64::new(0),
        })
    }

    pub fn init(&self) {
        ensure_iptables_chains();
    }

    pub fn spawn_worker(self: &Arc<Self>) {
        let this = Arc::clone(self);
        thread::spawn(move || {
            this.background_worker();
        });
    }

    fn save_state_locked(&self, state: &PersistentState) {
        if let Some(parent) = self.cfg.state_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = self.cfg.state_path.with_extension("json.tmp");
        if let Ok(data) = serde_json::to_vec_pretty(state) {
            if fs::write(&tmp, &data).is_ok() {
                let _ = fs::rename(&tmp, &self.cfg.state_path);
            }
        }
    }

    fn next_drop_id(&self) -> String {
        let ms = now_millis();
        let prev = self.drop_seq.load(Ordering::Relaxed);
        let id = if ms > prev { ms } else { prev + 1 };
        self.drop_seq.store(id, Ordering::Relaxed);
        id.to_string()
    }

    fn background_worker(&self) {
        let _ = fs::create_dir_all(DROP_DIR);
        let mut last_prune = 0.0f64;

        loop {
            let now = now_secs_f64();
            let now_hm = current_hm();
            let devices = self.read_arp_devices();

            // 1. Enforce bedtime schedules & new-device guard
            let (schedules, guard, approved) = {
                let st = self.state.lock().unwrap();
                let approved_set: HashSet<String> = st.approved_macs.iter().cloned().collect();
                (st.schedules.clone(), st.guard_enabled, approved_set)
            };

            for d in &devices {
                if guard && !d.mac.is_empty() && !approved.contains(&d.mac) {
                    set_device_paused(&d.ip, true);
                    continue;
                }
                if let Some(sched) = schedules.get(&d.ip) {
                    if !sched.start.is_empty()
                        && !sched.end.is_empty()
                        && in_schedule(&now_hm, &sched.start, &sched.end)
                    {
                        set_device_paused(&d.ip, true);
                    }
                }
            }

            // 2. Auto-expire LAN Drop files (>15 min)
            let expired_paths: Vec<PathBuf> = {
                let mut drops = self.drops.lock().unwrap();
                let expired_ids: Vec<String> = drops
                    .iter()
                    .filter(|(_, v)| (now - v.ts) > DROP_TTL_SECS as f64)
                    .map(|(k, _)| k.clone())
                    .collect();
                let mut paths = Vec::new();
                for id in expired_ids {
                    if let Some(item) = drops.remove(&id) {
                        if let Some(p) = item.path {
                            paths.push(p);
                        }
                    }
                }
                paths
            };
            for p in expired_paths {
                let _ = fs::remove_file(p);
            }

            // 3. Auto-prune /var/cache/apk/* every 6 hours
            if (now - last_prune) > 21_600.0 {
                if let Ok(entries) = fs::read_dir("/var/cache/apk") {
                    for entry in entries.flatten() {
                        let _ = fs::remove_file(entry.path());
                    }
                }
                last_prune = now;
            }

            thread::sleep(Duration::from_secs(30));
        }
    }

    fn read_hostnames(&self) -> HashMap<String, String> {
        let mut names = HashMap::new();
        for p in [self.cfg.host_hosts.as_str(), "/etc/hosts"] {
            for line in read_text(p, "").lines() {
                let mut parts = line.split_whitespace();
                if let (Some(ip), Some(name)) = (parts.next(), parts.next()) {
                    if ip.matches('.').count() == 3 && !ip.starts_with("127.") {
                        names.insert(ip.to_string(), name.to_string());
                    }
                }
            }
        }
        names
    }

    fn read_arp_devices(&self) -> Vec<RawDevice> {
        let hostnames = self.read_hostnames();
        let now = now_secs_f64();
        let mut devices = Vec::new();
        let mut seen_ips = HashSet::new();

        {
            let mut first_seen = self.first_seen.lock().unwrap();
            let arp_text = read_text("/proc/net/arp", "");
            for line in arp_text.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 6 {
                    continue;
                }
                let ip = parts[0];
                let flags = parts[2];
                let mac = parts[3];
                let dev = parts[5];
                if dev != "br0" || mac == "00:00:00:00:00:00" {
                    continue;
                }
                seen_ips.insert(ip.to_string());
                let online = flags == "0x2";
                if online {
                    first_seen.entry(ip.to_string()).or_insert(now);
                } else {
                    first_seen.remove(ip);
                }
                let connected_sec = first_seen
                    .get(ip)
                    .map(|t| (now - *t).max(0.0) as u64)
                    .unwrap_or(0);
                devices.push(RawDevice {
                    ip: ip.to_string(),
                    mac: mac.to_ascii_lowercase(),
                    name: hostnames
                        .get(ip)
                        .cloned()
                        .unwrap_or_else(|| ip.to_string()),
                    online,
                    connected_sec,
                });
            }

            let hbs = self.heartbeats.lock().unwrap();
            for (ip, hb) in hbs.iter() {
                if !seen_ips.contains(ip) {
                    let connected_sec = first_seen
                        .get(ip)
                        .map(|t| (now - *t).max(0.0) as u64)
                        .unwrap_or(0);
                    let name = if !hb.name.is_empty() {
                        hb.name.clone()
                    } else {
                        hostnames
                            .get(ip)
                            .cloned()
                            .unwrap_or_else(|| ip.clone())
                    };
                    devices.push(RawDevice {
                        ip: ip.clone(),
                        mac: hb.mac.clone(),
                        name,
                        online: (now - hb.ts) < 300.0,
                        connected_sec,
                    });
                }
            }
        }

        devices.sort_by(|a, b| (!a.online, &a.ip).cmp(&(!b.online, &b.ip)));
        devices
    }

    fn get_device_domains(&self, ip: &str, limit: usize) -> Vec<DomainEntry> {
        let url = format!(
            "{}/control/querylog?search={}&limit=100",
            self.cfg.agh_base.trim_end_matches('/'),
            url_encode(ip)
        );
        let res = match http_json_request(&url, None, 3) {
            Some(Value::Object(map)) => map,
            _ => return Vec::new(),
        };
        let data = match res.get("data").and_then(Value::as_array) {
            Some(arr) => arr,
            None => return Vec::new(),
        };

        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for entry in data {
            if entry.get("client").and_then(Value::as_str) != Some(ip) {
                continue;
            }
            let dom = entry
                .get("question")
                .and_then(|q| q.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if dom.is_empty() || !seen.insert(dom.clone()) {
                continue;
            }
            let reason = entry
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let time = entry
                .get("time")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            out.push(DomainEntry {
                domain: dom,
                blocked: reason.starts_with("Filtered"),
                reason,
                time,
            });
            if out.len() >= limit {
                break;
            }
        }
        out
    }

    fn fingerprint_from_domains(&self, ip: &str) -> String {
        let doms = self.get_device_domains(ip, 30);
        let names: Vec<&str> = doms.iter().map(|d| d.domain.as_str()).collect();
        for (suffixes, label) in DNS_FINGERPRINTS {
            if names.iter().any(|n| {
                suffixes
                    .iter()
                    .any(|s| *n == *s || n.ends_with(&format!(".{}", s)))
            }) {
                return label.to_string();
            }
        }
        String::new()
    }

    fn set_domain_rule(&self, domain: &str, ip: &str, block: bool) -> bool {
        let dom = domain
            .trim()
            .to_ascii_lowercase()
            .trim_start_matches('|')
            .trim_end_matches(&['^', '.'][..])
            .to_string();
        if dom.is_empty() || dom.contains(' ') {
            return false;
        }
        let base = self.cfg.agh_base.trim_end_matches('/');
        let status = http_json_request(&format!("{}/control/filtering/status", base), None, 3);
        let mut rules: Vec<String> = status
            .as_ref()
            .and_then(|v| v.get("user_rules"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();

        let rule = if !ip.is_empty() {
            format!("||{}^$client={}", dom, ip)
        } else {
            format!("||{}^", dom)
        };
        rules.retain(|r| r.trim() != rule);
        if block {
            rules.push(rule);
        }
        let payload = json!({ "rules": rules });
        http_json_request(
            &format!("{}/control/filtering/set_rules", base),
            Some(&payload),
            3,
        )
        .is_some()
    }

    fn get_agh_blocked_by_ip(&self) -> HashMap<String, Vec<String>> {
        let url = format!("{}/control/clients", self.cfg.agh_base.trim_end_matches('/'));
        let mut mapping = HashMap::new();
        if let Some(Value::Object(map)) = http_json_request(&url, None, 3) {
            if let Some(clients) = map.get("clients").and_then(Value::as_array) {
                for c in clients {
                    let svcs: Vec<String> = c
                        .get("blocked_services")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(String::from)
                                .collect()
                        })
                        .unwrap_or_default();
                    if let Some(ids) = c.get("ids").and_then(Value::as_array) {
                        for ident in ids.iter().filter_map(Value::as_str) {
                            mapping.insert(ident.to_string(), svcs.clone());
                        }
                    }
                }
            }
        }
        mapping
    }

    fn set_device_blocked_apps(&self, ip: &str, name: &str, apps: &[String]) -> bool {
        let valid_ids: HashSet<&str> = APP_CATALOG.iter().map(|(id, _)| *id).collect();
        let clean_apps: Vec<&str> = apps
            .iter()
            .map(String::as_str)
            .filter(|a| valid_ids.contains(a))
            .collect();

        let base = self.cfg.agh_base.trim_end_matches('/');
        let clients_resp = http_json_request(&format!("{}/control/clients", base), None, 3);
        let existing = clients_resp
            .as_ref()
            .and_then(|v| v.get("clients"))
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find(|c| {
                    c.get("ids")
                        .and_then(Value::as_array)
                        .map(|ids| ids.iter().any(|x| x.as_str() == Some(ip)))
                        .unwrap_or(false)
                })
            });

        let client_name = existing
            .and_then(|c| c.get("name"))
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| if name.is_empty() { ip.to_string() } else { name.to_string() });

        let client_ids: Value = existing
            .and_then(|c| c.get("ids"))
            .cloned()
            .unwrap_or_else(|| json!([ip]));

        let client_obj = json!({
            "name": client_name,
            "ids": client_ids,
            "use_global_settings": true,
            "filtering_enabled": true,
            "use_global_blocked_services": clean_apps.is_empty(),
            "blocked_services": clean_apps,
            "blocked_services_schedule": { "time_zone": "UTC" }
        });

        if let Some(ex) = existing {
            let ex_name = ex.get("name").and_then(Value::as_str).unwrap_or("");
            let payload = json!({ "name": ex_name, "data": client_obj });
            http_json_request(
                &format!("{}/control/clients/update", base),
                Some(&payload),
                3,
            )
            .is_some()
        } else {
            http_json_request(
                &format!("{}/control/clients/add", base),
                Some(&client_obj),
                3,
            )
            .is_some()
        }
    }

    fn set_leds(&self, off: bool) {
        let val = if off { "0" } else { "1" };
        if let Ok(entries) = fs::read_dir("/sys/class/leds") {
            for entry in entries.flatten() {
                let b = entry.path().join("brightness");
                if b.exists() {
                    let _ = fs::write(b, val);
                }
            }
        }
        let mut st = self.state.lock().unwrap();
        st.leds_off = off;
        self.save_state_locked(&st);
    }

    fn collect_metrics(&self) -> StatusResponse {
        let mut mem: HashMap<String, u64> = HashMap::new();
        for line in read_text("/proc/meminfo", "").lines() {
            if let Some((k, v)) = line.split_once(':') {
                if let Some(num) = v.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                    mem.insert(k.trim().to_string(), num);
                }
            }
        }
        let total_mb = round1(*mem.get("MemTotal").unwrap_or(&0) as f64 / 1024.0);
        let avail_mb = round1(*mem.get("MemAvailable").unwrap_or(&0) as f64 / 1024.0);
        let used_mb = round1((total_mb - avail_mb).max(0.0));

        let temp_raw = read_text("/sys/class/thermal/thermal_zone0/temp", "");
        let temp_c = temp_raw
            .parse::<i64>()
            .ok()
            .map(|t| round1(t as f64 / 1000.0));

        let cpu_khz = read_text(
            "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
            "1200000",
        );

        let uptime_raw = read_text("/proc/uptime", "");
        let uptime_sec = uptime_raw
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<f64>().ok())
            .map(|f| f.max(0.0) as u64)
            .unwrap_or(0);

        let mut storage = HashMap::new();
        for (label, path) in [("app", "/mnt/app"), ("root", "/"), ("usb", "/mnt/usb")] {
            if Path::new(path).exists() {
                if let Some(info) = disk_usage_df(path) {
                    storage.insert(label.to_string(), info);
                }
            }
        }

        let raw_devices = self.read_arp_devices();
        let ips: Vec<String> = raw_devices.iter().map(|d| d.ip.clone()).collect();
        let usage = if ips.is_empty() {
            HashMap::new()
        } else {
            sync_accounting(&ips)
        };
        let wifi_stats = read_wifi_stations();
        let paused_ips = if raw_devices.is_empty() {
            HashSet::new()
        } else {
            read_paused_ips()
        };
        let blocked_map = if raw_devices.is_empty() {
            HashMap::new()
        } else {
            self.get_agh_blocked_by_ip()
        };
        let isp = Some(self.isp.get_summary());
        let now = now_secs_f64();

        let (guard, approved, schedules, aliases, leds_off) = {
            let st = self.state.lock().unwrap();
            (
                st.guard_enabled,
                st.approved_macs.iter().cloned().collect::<HashSet<_>>(),
                st.schedules.clone(),
                st.aliases.clone(),
                st.leds_off,
            )
        };
        let hbs = self.heartbeats.lock().unwrap().clone();

        let mut devices = Vec::with_capacity(raw_devices.len());
        for d in raw_devices {
            let (vendor, is_private) = identify_mac(&d.mac);
            let hb = hbs.get(&d.ip);
            let battery = hb.and_then(|h| h.battery);
            let charging = hb.map(|h| h.charging).unwrap_or(false);
            let platform = hb.map(|h| h.platform.clone()).unwrap_or_default();

            let name = if let Some(alias) = aliases.get(&d.mac).filter(|a| !a.is_empty()) {
                alias.clone()
            } else if let Some(hb_name) = hb.map(|h| &h.name).filter(|n| !n.is_empty()) {
                hb_name.clone()
            } else if d.name.starts_with("Unknown_") || d.name == d.ip {
                let dom_hint = self.fingerprint_from_domains(&d.ip);
                let hint = if !dom_hint.is_empty() {
                    dom_hint
                } else if !vendor.is_empty() && !is_private {
                    vendor.clone()
                } else {
                    String::new()
                };
                if !hint.is_empty() {
                    hint
                } else if is_private {
                    let tail = if d.mac.len() >= 5 {
                        &d.mac[d.mac.len() - 5..]
                    } else {
                        &d.mac
                    };
                    format!("Private MAC ({})", tail)
                } else {
                    d.name
                }
            } else {
                d.name
            };

            let ws = wifi_stats.get(&d.mac);
            let (ipt_rx, ipt_tx) = usage.get(&d.ip).copied().unwrap_or((0, 0));
            let rx_bytes = ws.map(|w| w.rx_bytes).unwrap_or(0).max(ipt_rx);
            let tx_bytes = ws.map(|w| w.tx_bytes).unwrap_or(0).max(ipt_tx);
            let signal = ws.and_then(|w| w.signal);
            let band = ws.and_then(|w| w.band.clone());

            let approved_flag = !guard || approved.contains(&d.mac);
            let paused = paused_ips.contains(&d.ip);
            let blocked_apps = blocked_map.get(&d.ip).cloned().unwrap_or_default();
            let schedule = schedules.get(&d.ip).cloned();

            devices.push(DeviceInfo {
                ip: d.ip,
                mac: d.mac,
                name,
                online: d.online,
                connected_sec: d.connected_sec,
                battery,
                charging,
                platform,
                vendor,
                private_mac: is_private,
                rx_bytes,
                tx_bytes,
                signal,
                band,
                paused,
                blocked_apps,
                approved: approved_flag,
                schedule,
            });
        }

        let mut drop_items: Vec<DropItem> = self.drops.lock().unwrap().values().cloned().collect();
        drop_items.sort_by(|a, b| {
            b.ts.partial_cmp(&a.ts)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let drops: Vec<DropInfo> = drop_items
            .into_iter()
            .map(|v| DropInfo {
                id: v.id,
                name: v.name,
                sender: v.sender,
                size: v.size,
                text: v.text,
                age_sec: (now - v.ts).max(0.0) as u64,
            })
            .collect();

        let app_catalog = APP_CATALOG
            .iter()
            .map(|(id, label)| AppCatalogItem { id, label })
            .collect();

        StatusResponse {
            hostname: read_hostname(),
            alpine: read_text("/etc/alpine-release", "unknown"),
            kernel: read_kernel_release(),
            arch: std::env::consts::ARCH.to_string(),
            uptime_sec,
            temp_c,
            cpu_khz,
            leds_off,
            guard_enabled: guard,
            memory: MemoryInfo {
                total_mb,
                used_mb,
                avail_mb,
            },
            storage,
            isp,
            devices,
            drops,
            app_catalog,
        }
    }

    fn check_admin(&self, req: &HttpRequest) -> bool {
        req.header("x-admin-pin").unwrap_or("") == self.cfg.admin_pin
    }

    pub fn handle_request(&self, req: &HttpRequest, stream: &mut TcpStream) {
        match req.method.as_str() {
            "GET" => self.handle_get(req, stream),
            "POST" => self.handle_post(req, stream),
            _ => write_error(stream, 405),
        }
    }

    fn handle_get(&self, req: &HttpRequest, stream: &mut TcpStream) {
        let p = req.path.as_str();
        if p == "/api/status" {
            let metrics = self.collect_metrics();
            write_json(stream, 200, &metrics);
            return;
        }
        if p == "/api/domains" {
            let ip = req.query_param("ip").unwrap_or_default();
            let domains = if ip.is_empty() {
                Vec::new()
            } else {
                self.get_device_domains(&ip, 25)
            };
            write_json(stream, 200, &json!({ "ip": ip, "domains": domains }));
            return;
        }
        if let Some(raw_id) = p.strip_prefix("/api/drop/get/") {
            let did = url_decode(raw_id);
            let item = self.drops.lock().unwrap().get(&did).cloned();
            let Some(item) = item else {
                write_error(stream, 404);
                return;
            };
            let Some(fpath) = item.path else {
                write_error(stream, 404);
                return;
            };
            match fs::read(&fpath) {
                Ok(data) => {
                    let safe_name = item.name.replace(['"', '\r', '\n'], "_");
                    let disp = format!("attachment; filename=\"{}\"", safe_name);
                    write_response(
                        stream,
                        200,
                        "application/octet-stream",
                        &[("Content-Disposition", disp.as_str())],
                        &data,
                    );
                }
                Err(_) => write_error(stream, 404),
            }
            return;
        }
        if p == "/" || p == "/index.html" {
            write_html(stream, HOMEGUARD_HTML);
            return;
        }
        write_error(stream, 404);
    }

    fn handle_post(&self, req: &HttpRequest, stream: &mut TcpStream) {
        let p = req.path.as_str();

        if p == "/api/heartbeat" {
            let data = req.json_body();
            let ip = data
                .get("ip")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| req.remote_ip.clone());
            let batt = data.get("battery").and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_f64().map(|f| f as i64))
                    .map(|b| b.clamp(0, 100))
            });
            let name = truncate_chars(data.get("name").and_then(Value::as_str).unwrap_or(""), 64);
            let platform = truncate_chars(
                data.get("platform").and_then(Value::as_str).unwrap_or(""),
                32,
            );
            let mac = data
                .get("mac")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let charging = data
                .get("charging")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            self.heartbeats.lock().unwrap().insert(
                ip.clone(),
                Heartbeat {
                    mac,
                    name,
                    platform,
                    battery: batt,
                    charging,
                    ts: now_secs_f64(),
                },
            );
            write_json(stream, 200, &json!({ "ok": true, "ip": ip }));
            return;
        }

        if p == "/api/drop/text" {
            let data = req.json_body();
            let txt = truncate_chars(
                data.get("text").and_then(Value::as_str).unwrap_or("").trim(),
                4096,
            );
            if txt.is_empty() {
                write_json(stream, 400, &json!({ "error": "empty" }));
                return;
            }
            let did = self.next_drop_id();
            let size = txt.len();
            self.drops.lock().unwrap().insert(
                did.clone(),
                DropItem {
                    id: did.clone(),
                    name: "text".to_string(),
                    sender: req.remote_ip.clone(),
                    size,
                    text: txt,
                    ts: now_secs_f64(),
                    path: None,
                },
            );
            write_json(stream, 200, &json!({ "ok": true, "id": did }));
            return;
        }

        if p == "/api/drop/file" {
            let raw_name = req.query_param("name").unwrap_or_else(|| "file.bin".into());
            let fname = sanitize_filename(&raw_name);
            if req.body_too_large || req.content_length == 0 || req.content_length > MAX_UPLOAD_BYTES
            {
                write_json(stream, 413, &json!({ "error": "file must be 1B..25MB" }));
                return;
            }
            let _ = fs::create_dir_all(DROP_DIR);
            let did = self.next_drop_id();
            let fpath = Path::new(DROP_DIR).join(format!("{}_{}", did, fname));
            if fs::write(&fpath, &req.body).is_err() {
                write_json(stream, 500, &json!({ "error": "write failed" }));
                return;
            }
            self.drops.lock().unwrap().insert(
                did.clone(),
                DropItem {
                    id: did.clone(),
                    name: fname,
                    sender: req.remote_ip.clone(),
                    size: req.body.len(),
                    text: String::new(),
                    ts: now_secs_f64(),
                    path: Some(fpath),
                },
            );
            write_json(stream, 200, &json!({ "ok": true, "id": did }));
            return;
        }

        if let Some(raw_id) = p.strip_prefix("/api/drop/del/") {
            let did = url_decode(raw_id);
            let removed = self.drops.lock().unwrap().remove(&did);
            if let Some(item) = removed {
                if let Some(fpath) = item.path {
                    let _ = fs::remove_file(fpath);
                }
            }
            write_json(stream, 200, &json!({ "ok": true }));
            return;
        }

        if p.starts_with("/api/admin/") {
            if !self.check_admin(req) {
                write_json(stream, 401, &json!({ "error": "unauthorized" }));
                return;
            }
            let data = req.json_body();
            match p {
                "/api/admin/pause" => {
                    let ip = data.get("ip").and_then(Value::as_str).unwrap_or("");
                    let paused = data.get("paused").and_then(Value::as_bool).unwrap_or(false);
                    if !ip.is_empty() {
                        set_device_paused(ip, paused);
                    }
                    write_json(stream, 200, &json!({ "ok": true }));
                    return;
                }
                "/api/admin/apps" => {
                    let ip = data.get("ip").and_then(Value::as_str).unwrap_or("");
                    let name = data.get("name").and_then(Value::as_str).unwrap_or("");
                    let apps: Vec<String> = data
                        .get("apps")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(String::from)
                                .collect()
                        })
                        .unwrap_or_default();
                    let ok = self.set_device_blocked_apps(ip, name, &apps);
                    write_json(stream, if ok { 200 } else { 502 }, &json!({ "ok": ok }));
                    return;
                }
                "/api/admin/block-domain" => {
                    let domain = data.get("domain").and_then(Value::as_str).unwrap_or("");
                    let ip = data.get("ip").and_then(Value::as_str).unwrap_or("");
                    let block = data.get("block").and_then(Value::as_bool).unwrap_or(true);
                    let ok = self.set_domain_rule(domain, ip, block);
                    write_json(stream, if ok { 200 } else { 502 }, &json!({ "ok": ok }));
                    return;
                }
                "/api/admin/rename" => {
                    let mac = data
                        .get("mac")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    let alias = truncate_chars(
                        data.get("name").and_then(Value::as_str).unwrap_or("").trim(),
                        48,
                    );
                    if mac.is_empty() {
                        write_json(stream, 400, &json!({ "error": "missing mac" }));
                        return;
                    }
                    let mut st = self.state.lock().unwrap();
                    if alias.is_empty() {
                        st.aliases.remove(&mac);
                    } else {
                        st.aliases.insert(mac, alias);
                    }
                    self.save_state_locked(&st);
                    write_json(stream, 200, &json!({ "ok": true }));
                    return;
                }
                "/api/admin/schedule" => {
                    let ip = data
                        .get("ip")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let start = data
                        .get("start")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let end = data
                        .get("end")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let mut st = self.state.lock().unwrap();
                    if !start.is_empty() && !end.is_empty() {
                        st.schedules.insert(ip, Schedule { start, end });
                    } else {
                        st.schedules.remove(&ip);
                    }
                    self.save_state_locked(&st);
                    write_json(stream, 200, &json!({ "ok": true }));
                    return;
                }
                "/api/admin/guard" => {
                    let enabled = data
                        .get("enabled")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let arp_macs = if enabled {
                        self.read_arp_devices()
                            .into_iter()
                            .filter(|d| !d.mac.is_empty())
                            .map(|d| d.mac)
                            .collect::<Vec<_>>()
                    } else {
                        Vec::new()
                    };
                    let mut st = self.state.lock().unwrap();
                    if enabled && st.approved_macs.is_empty() {
                        st.approved_macs = arp_macs;
                    }
                    st.guard_enabled = enabled;
                    self.save_state_locked(&st);
                    write_json(
                        stream,
                        200,
                        &json!({ "ok": true, "guard_enabled": enabled }),
                    );
                    return;
                }
                "/api/admin/approve" => {
                    let mac = data
                        .get("mac")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let ip = data.get("ip").and_then(Value::as_str).unwrap_or("");
                    {
                        let mut st = self.state.lock().unwrap();
                        if !mac.is_empty() && !st.approved_macs.contains(&mac) {
                            st.approved_macs.push(mac);
                        }
                        self.save_state_locked(&st);
                    }
                    if !ip.is_empty() {
                        set_device_paused(ip, false);
                    }
                    write_json(stream, 200, &json!({ "ok": true }));
                    return;
                }
                "/api/admin/wol" => {
                    let mac = data.get("mac").and_then(Value::as_str).unwrap_or("");
                    let ok = send_wol(mac);
                    write_json(stream, if ok { 200 } else { 400 }, &json!({ "ok": ok }));
                    return;
                }
                "/api/admin/leds" => {
                    let off = data.get("off").and_then(Value::as_bool).unwrap_or(false);
                    self.set_leds(off);
                    write_json(stream, 200, &json!({ "ok": true }));
                    return;
                }
                "/api/admin/cpu" => {
                    let khz = data.get("khz").and_then(Value::as_str).unwrap_or("");
                    let ok = set_cpu_freq(khz);
                    write_json(stream, if ok { 200 } else { 400 }, &json!({ "ok": ok }));
                    return;
                }
                _ => {}
            }
        }

        write_error(stream, 404);
    }
}

struct RawDevice {
    ip: String,
    mac: String,
    name: String,
    online: bool,
    connected_sec: u64,
}

pub fn identify_mac(mac: &str) -> (String, bool) {
    if mac.len() < 8 {
        return (String::new(), false);
    }
    let is_private = mac
        .split(':')
        .next()
        .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        .map(|b| (b & 0x02) != 0)
        .unwrap_or(false);
    if is_private {
        return ("Private MAC".to_string(), true);
    }
    let prefix = mac[..8].to_ascii_uppercase();
    for (oui, vendor) in OUI_VENDORS {
        if prefix == oui {
            return (vendor.to_string(), false);
        }
    }
    (String::new(), false)
}

pub fn in_schedule(now_hm: &str, start: &str, end: &str) -> bool {
    if start == end {
        return false;
    }
    if start < end {
        start <= now_hm && now_hm < end
    } else {
        now_hm >= start || now_hm < end
    }
}

pub fn send_wol(mac: &str) -> bool {
    let clean: String = mac
        .chars()
        .filter(|c| *c != ':' && *c != '-' && !c.is_whitespace())
        .collect();
    if clean.len() != 12 {
        return false;
    }
    let mut mac_bytes = [0u8; 6];
    for i in 0..6 {
        match u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16) {
            Ok(b) => mac_bytes[i] = b,
            Err(_) => return false,
        }
    }
    let mut packet = [0u8; 102];
    for b in &mut packet[..6] {
        *b = 0xFF;
    }
    for i in 0..16 {
        packet[6 + i * 6..12 + i * 6].copy_from_slice(&mac_bytes);
    }
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return false;
    };
    if sock.set_broadcast(true).is_err() {
        return false;
    }
    sock.send_to(&packet, "192.168.1.255:9").is_ok()
}

pub fn set_cpu_freq(khz: &str) -> bool {
    if !VALID_CPU_KHZ.contains(&khz) {
        return false;
    }
    fs::write(
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_setspeed",
        khz,
    )
    .is_ok()
}

fn ipt_bin() -> &'static str {
    for candidate in [
        "/sbin/iptables-legacy",
        "/usr/sbin/iptables-legacy",
        "iptables-legacy",
    ] {
        if candidate.starts_with('/') {
            if Path::new(candidate).exists() {
                return candidate;
            }
        } else if Command::new(candidate).arg("--version").output().is_ok() {
            return candidate;
        }
    }
    "iptables"
}

fn run_ipt(args: &[&str]) -> (bool, String) {
    let mut cmd = Command::new(ipt_bin());
    cmd.args(["-w", "5"]).args(args);
    match cmd.output() {
        Ok(out) => (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ),
        Err(_) => (false, String::new()),
    }
}

fn ensure_iptables_chains() {
    for chain in ["HOMEGUARD_BLOCK", "HOMEGUARD_ACCT"] {
        let _ = run_ipt(&["-N", chain]);
        let (ok, _) = run_ipt(&["-C", "FORWARD", "-j", chain]);
        if !ok {
            let _ = run_ipt(&["-I", "FORWARD", "1", "-j", chain]);
        }
    }
}

fn sync_accounting(ips: &[String]) -> HashMap<String, (u64, u64)> {
    let mut usage: HashMap<String, (u64, u64)> = ips.iter().map(|ip| (ip.clone(), (0, 0))).collect();
    let (_, out) = run_ipt(&["-L", "HOMEGUARD_ACCT", "-v", "-n", "-x"]);
    let mut tracked_src = HashSet::new();
    let mut tracked_dst = HashSet::new();

    for line in out.lines().skip(2) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 9 {
            continue;
        }
        let Ok(nbytes) = parts[1].parse::<u64>() else {
            continue;
        };
        let src = parts[7];
        let dst = parts[8];
        if let Some(entry) = usage.get_mut(src) {
            entry.1 += nbytes; // tx_bytes
            tracked_src.insert(src.to_string());
        }
        if let Some(entry) = usage.get_mut(dst) {
            entry.0 += nbytes; // rx_bytes
            tracked_dst.insert(dst.to_string());
        }
    }

    for ip in ips {
        if !tracked_src.contains(ip) {
            let _ = run_ipt(&["-A", "HOMEGUARD_ACCT", "-s", ip, "-j", "RETURN"]);
        }
        if !tracked_dst.contains(ip) {
            let _ = run_ipt(&["-A", "HOMEGUARD_ACCT", "-d", ip, "-j", "RETURN"]);
        }
    }
    usage
}

fn read_paused_ips() -> HashSet<String> {
    let mut paused = HashSet::new();
    let (_, out) = run_ipt(&["-L", "HOMEGUARD_BLOCK", "-n"]);
    for line in out.lines().skip(2) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 5 && parts[0] == "DROP" && parts[3] != "0.0.0.0/0" {
            paused.insert(parts[3].to_string());
        }
    }
    paused
}

fn set_device_paused(ip: &str, paused: bool) {
    ensure_iptables_chains();
    if paused {
        if !run_ipt(&["-C", "HOMEGUARD_BLOCK", "-s", ip, "-j", "DROP"]).0 {
            let _ = run_ipt(&["-I", "HOMEGUARD_BLOCK", "1", "-s", ip, "-j", "DROP"]);
        }
        if !run_ipt(&["-C", "HOMEGUARD_BLOCK", "-d", ip, "-j", "DROP"]).0 {
            let _ = run_ipt(&["-I", "HOMEGUARD_BLOCK", "1", "-d", ip, "-j", "DROP"]);
        }
    } else {
        while run_ipt(&["-D", "HOMEGUARD_BLOCK", "-s", ip, "-j", "DROP"]).0 {}
        while run_ipt(&["-D", "HOMEGUARD_BLOCK", "-d", ip, "-j", "DROP"]).0 {}
    }
}

fn read_wifi_stations() -> HashMap<String, WifiStation> {
    let mut stats: HashMap<String, WifiStation> = HashMap::new();
    for (iface, band) in [("wlan0", "5G"), ("wlan1", "2.4G")] {
        let Ok(out) = Command::new("iw")
            .args(["dev", iface, "station", "dump"])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_iw_station_dump(&stdout, band, &mut stats);
    }
    stats
}

fn parse_iw_station_dump(stdout: &str, band: &str, stats: &mut HashMap<String, WifiStation>) {
    let mut cur_mac: Option<String> = None;
    for line in stdout.lines() {
        let s = line.trim();
        if let Some(rest) = s.strip_prefix("Station ") {
            let mac = rest.split_whitespace().next().map(|m| m.to_ascii_lowercase());
            cur_mac = mac.clone();
            if let Some(m) = mac {
                stats.entry(m).or_insert_with(|| WifiStation {
                    rx_bytes: 0,
                    tx_bytes: 0,
                    signal: None,
                    band: Some(band.to_string()),
                });
            }
        } else if let Some(ref mac) = cur_mac {
            if let Some(val) = s.strip_prefix("rx bytes:") {
                if let Ok(n) = val.trim().parse::<u64>() {
                    if let Some(st) = stats.get_mut(mac) {
                        // AP rx = client upload
                        st.tx_bytes += n;
                    }
                }
            } else if let Some(val) = s.strip_prefix("tx bytes:") {
                if let Ok(n) = val.trim().parse::<u64>() {
                    if let Some(st) = stats.get_mut(mac) {
                        // AP tx = client download
                        st.rx_bytes += n;
                    }
                }
            } else if let Some(val) = s.strip_prefix("signal:") {
                if let Some(sig) = val
                    .trim()
                    .split_whitespace()
                    .next()
                    .and_then(|x| x.parse::<i32>().ok())
                {
                    if let Some(st) = stats.get_mut(mac) {
                        st.signal = Some(sig);
                    }
                }
            }
        }
    }
}

fn disk_usage_df(path: &str) -> Option<StorageInfo> {
    let out = Command::new("df").args(["-kP", path]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout.lines().nth(1)?;
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let total_kb: f64 = parts[1].parse().ok()?;
    let used_kb: f64 = parts[2].parse().ok()?;
    let avail_kb: f64 = parts[3].parse().ok()?;
    let used_pct = if total_kb > 0.0 {
        round1((used_kb / total_kb) * 100.0)
    } else {
        0.0
    };
    Some(StorageInfo {
        total_mb: round1(total_kb / 1024.0),
        free_mb: round1(avail_kb / 1024.0),
        used_pct,
    })
}

fn read_hostname() -> String {
    let from_proc = read_text("/proc/sys/kernel/hostname", "");
    if !from_proc.is_empty() {
        return from_proc;
    }
    Command::new("hostname")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "open-aot5222zy".to_string())
}

fn read_kernel_release() -> String {
    let from_proc = read_text("/proc/sys/kernel/osrelease", "");
    if !from_proc.is_empty() {
        return from_proc;
    }
    Command::new("uname")
        .arg("-r")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn current_hm() -> String {
    Command::new("date")
        .arg("+%H:%M")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "00:00".to_string())
}

fn load_state(path: &Path) -> PersistentState {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn read_text(path: &str, default: &str) -> String {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| default.to_string())
}

fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if base.is_empty() || base == "." || base == ".." {
        "file.bin".to_string()
    } else {
        base.to_string()
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn now_secs_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_identification() {
        assert_eq!(identify_mac("c0:c7:db:11:22:33"), ("Apple".into(), false));
        assert_eq!(
            identify_mac("d2:11:22:33:44:55"),
            ("Private MAC".into(), true)
        );
        assert_eq!(identify_mac("00:11:22:33:44:55"), ("".into(), false));
    }

    #[test]
    fn schedule_window_check() {
        assert!(in_schedule("23:30", "22:00", "07:00"));
        assert!(in_schedule("02:15", "22:00", "07:00"));
        assert!(!in_schedule("12:00", "22:00", "07:00"));
        assert!(in_schedule("14:00", "13:00", "15:00"));
        assert!(!in_schedule("15:00", "13:00", "15:00"));
        assert!(!in_schedule("10:00", "10:00", "10:00"));
    }

    #[test]
    fn parses_iw_station_dump() {
        let dump = "\
Station aa:bb:cc:dd:ee:ff (on wlan0)
\tinactive time:\t120 ms
\trx bytes:\t1000
\ttx bytes:\t5000
\tsignal:  \t-52 [-55, -56] dBm
";
        let mut stats = HashMap::new();
        parse_iw_station_dump(dump, "5G", &mut stats);
        let st = stats.get("aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(st.tx_bytes, 1000);
        assert_eq!(st.rx_bytes, 5000);
        assert_eq!(st.signal, Some(-52));
        assert_eq!(st.band.as_deref(), Some("5G"));
    }

    #[test]
    fn filename_sanitization() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("photo.jpg"), "photo.jpg");
        assert_eq!(sanitize_filename(".."), "file.bin");
        assert_eq!(sanitize_filename(""), "file.bin");
    }
}
