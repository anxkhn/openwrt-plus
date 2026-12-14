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
    http_json_request, stream_body_to_file, url_decode, url_encode, write_error,
    write_file_response, write_html, write_json, write_response, HttpRequest, MAX_UPLOAD_BYTES,
    MAX_VAULT_UPLOAD_BYTES,
};
use crate::isp::{IspMonitor, IspSummary};

pub const HOMEGUARD_HTML: &str = include_str!("../assets/homeguard.html");
pub const PHONE_HTML: &str = include_str!("../assets/phone.html");
pub const DROP_HTML: &str = include_str!("../assets/drop.html");
pub const ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64"><rect width="64" height="64" rx="16" fill="#0b1120"/><rect x="2" y="2" width="60" height="60" rx="14" fill="none" stroke="rgba(96,165,250,0.35)" stroke-width="2"/><circle cx="24" cy="34" r="11" fill="none" stroke="#f8fafc" stroke-width="4.5"/><path d="M44 20v16M36 28h16" stroke="#60a5fa" stroke-width="4.5" stroke-linecap="round"/></svg>"##;
const MANIFEST_JSON: &str = r##"{"name":"OpenWrt+","short_name":"OpenWrt+","start_url":"/","display":"standalone","background_color":"#0b1120","theme_color":"#0b1120","icons":[{"src":"/favicon.svg","sizes":"any","type":"image/svg+xml","purpose":"any maskable"}]}"##;
const SW_JS: &str = "self.addEventListener('install', () => self.skipWaiting()); self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim())); self.addEventListener('fetch', () => {});";
const DROP_DIR: &str = "/tmp/landrop";
const DROP_TTL_SECS: u64 = 900;
const P2P_PEER_TTL_SECS: f64 = 10.0;
const P2P_MAX_QUEUE: usize = 128;
const DEFAULT_VAULT_FALLBACK: &str = "/tmp/vault";
const LINPHONE_XML_PATH: &str = "/mnt/app/cloud/linphone.xml";
const LINPHONE_QR_PATH: &str = "/mnt/app/cloud/linphone-qr.svg";
const PROVISIONING_URL: &str = "http://192.168.1.1:8080/linphone.xml";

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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceLink {
    pub name: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServicesFile {
    services: Vec<ServiceLink>,
}

#[derive(Debug, Clone, Serialize)]
struct VoipSipSettings {
    username: &'static str,
    password: &'static str,
    server: &'static str,
    port: u16,
    transport: &'static str,
}

#[derive(Debug, Clone, Serialize)]
struct VoipStatus {
    asterisk_running: bool,
    ims_registered: bool,
    ims_status: String,
    ims_detail: String,
    connected_phones: usize,
    contacts: Vec<String>,
    provisioning_url: &'static str,
    sip: VoipSipSettings,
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
    services: Vec<ServiceLink>,
}

#[derive(Debug, Clone)]
struct P2pPeer {
    id: String,
    name: String,
    device: String,
    ip: String,
    last_seen: f64,
}

#[derive(Debug, Clone, Serialize)]
struct P2pPeerInfo {
    id: String,
    name: String,
    device: String,
    ip: String,
}

#[derive(Debug, Clone, Serialize)]
struct P2pSignalMsg {
    from: String,
    payload: Value,
}

#[derive(Debug, Default)]
struct P2pState {
    peers: HashMap<String, P2pPeer>,
    queues: HashMap<String, Vec<P2pSignalMsg>>,
}

impl P2pState {
    fn prune(&mut self, now: f64) {
        let expired: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, p)| (now - p.last_seen) > P2P_PEER_TTL_SECS)
            .map(|(k, _)| k.clone())
            .collect();
        for id in expired {
            self.peers.remove(&id);
            self.queues.remove(&id);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct VaultFileInfo {
    name: String,
    size: u64,
    modified: u64,
}

pub struct DashboardConfig {
    pub admin_pin: String,
    pub agh_base: String,
    pub host_hosts: String,
    pub state_path: PathBuf,
    pub services_path: PathBuf,
    pub vault_dir: PathBuf,
}

pub struct Dashboard {
    cfg: DashboardConfig,
    isp: Arc<IspMonitor>,
    state: Mutex<PersistentState>,
    services: Mutex<Vec<ServiceLink>>,
    first_seen: Mutex<HashMap<String, f64>>,
    heartbeats: Mutex<HashMap<String, Heartbeat>>,
    drops: Mutex<HashMap<String, DropItem>>,
    p2p: Mutex<P2pState>,
    drop_seq: AtomicU64,
}

impl Dashboard {
    pub fn new(cfg: DashboardConfig, isp: Arc<IspMonitor>) -> Arc<Self> {
        let state = load_state(&cfg.state_path);
        let services = load_services(&cfg.services_path);
        Arc::new(Self {
            cfg,
            isp,
            state: Mutex::new(state),
            services: Mutex::new(services),
            first_seen: Mutex::new(HashMap::new()),
            heartbeats: Mutex::new(HashMap::new()),
            drops: Mutex::new(HashMap::new()),
            p2p: Mutex::new(P2pState::default()),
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

            // 2b. Prune expired WebRTC P2P peers (>10s)
            {
                let mut p2p = self.p2p.lock().unwrap();
                p2p.prune(now);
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
        let dom = normalize_domain(domain);
        if dom.is_empty() {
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

        let (block_rule, allow_rule) = if !ip.is_empty() {
            (
                format!("||{}^$client={}", dom, ip),
                format!("@@||{}^$client={}", dom, ip),
            )
        } else {
            (format!("||{}^", dom), format!("@@||{}^", dom))
        };
        rules.retain(|r| {
            let t = r.trim();
            t != block_rule && t != allow_rule
        });
        if block {
            rules.push(block_rule);
        } else {
            rules.push(allow_rule);
        }
        let payload = json!({ "rules": rules });
        http_json_request(
            &format!("{}/control/filtering/set_rules", base),
            Some(&payload),
            3,
        )
        .is_some()
    }

    fn remove_user_rule(&self, rule: &str) -> bool {
        let target = rule.trim();
        if target.is_empty() {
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
        rules.retain(|r| r.trim() != target);
        let payload = json!({ "rules": rules });
        http_json_request(
            &format!("{}/control/filtering/set_rules", base),
            Some(&payload),
            3,
        )
        .is_some()
    }

    fn get_blocked_overview(&self, search: &str) -> Value {
        let base = self.cfg.agh_base.trim_end_matches('/');
        let mut qurl = format!("{}/control/querylog?response_status=filtered&limit=250", base);
        let q = search.trim();
        if !q.is_empty() {
            qurl.push_str("&search=");
            qurl.push_str(&url_encode(q));
        }

        let mut order: Vec<(String, String)> = Vec::new();
        let mut counts: HashMap<(String, String), (u64, String, String, String)> = HashMap::new();
        if let Some(Value::Object(map)) = http_json_request(&qurl, None, 4) {
            if let Some(data) = map.get("data").and_then(Value::as_array) {
                for entry in data {
                    let reason = entry
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if !reason.starts_with("Filtered") {
                        continue;
                    }
                    let dom = entry
                        .get("question")
                        .and_then(|q| q.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    if dom.is_empty() {
                        continue;
                    }
                    let client = entry
                        .get("client")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let time = entry
                        .get("time")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let rule = entry
                        .get("rules")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(|r| r.get("text"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let key = (dom, client);
                    if let Some(slot) = counts.get_mut(&key) {
                        slot.0 += 1;
                    } else {
                        order.push(key.clone());
                        counts.insert(key, (1, time, reason, rule));
                    }
                }
            }
        }

        let blocked: Vec<Value> = order
            .into_iter()
            .take(120)
            .filter_map(|key| {
                let (count, time, reason, rule) = counts.remove(&key)?;
                Some(json!({
                    "domain": key.0,
                    "client": key.1,
                    "count": count,
                    "time": time,
                    "reason": reason,
                    "rule": rule,
                }))
            })
            .collect();

        let status = http_json_request(&format!("{}/control/filtering/status", base), None, 3);
        let mut allowed_rules = Vec::new();
        let mut blocked_rules = Vec::new();
        if let Some(arr) = status
            .as_ref()
            .and_then(|v| v.get("user_rules"))
            .and_then(Value::as_array)
        {
            for item in arr {
                if let Some(r) = item.as_str().map(str::trim).filter(|s| !s.is_empty() && !s.starts_with('!')) {
                    if r.starts_with("@@") {
                        allowed_rules.push(r.to_string());
                    } else {
                        blocked_rules.push(r.to_string());
                    }
                }
            }
        }

        json!({
            "blocked": blocked,
            "allowed_rules": allowed_rules,
            "blocked_rules": blocked_rules,
        })
    }

    fn check_domain_status(&self, input: &str) -> Value {
        let dom = normalize_domain(input);
        if dom.is_empty() {
            return json!({ "error": "invalid domain" });
        }
        let base = self.cfg.agh_base.trim_end_matches('/');
        let url = format!("{}/control/filtering/check_host?name={}", base, url_encode(&dom));
        if let Some(res) = http_json_request(&url, None, 3) {
            let reason = res
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let rules: Vec<String> = res
                .get("rules")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|r| r.get("text").and_then(Value::as_str))
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let service = res
                .get("service_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            return json!({
                "domain": dom,
                "blocked": reason.starts_with("Filtered"),
                "whitelisted": reason == "NotFilteredWhiteList",
                "reason": reason,
                "rules": rules,
                "service": service,
            });
        }
        json!({ "domain": dom, "error": "AdGuard Home unreachable" })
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

        let mut merged_ids: Vec<String> = Vec::new();
        let mut push_id = |id: &str| {
            let trimmed = id.trim();
            if !trimmed.is_empty() && !merged_ids.iter().any(|x| x.eq_ignore_ascii_case(trimmed)) {
                merged_ids.push(trimmed.to_string());
            }
        };
        if let Some(arr) = existing.and_then(|c| c.get("ids")).and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    push_id(s);
                }
            }
        }
        push_id(ip);

        // Attach MAC and all matching IPv6 neighbor addresses so IPv6 DNS cannot bypass per-device blocks.
        if let Ok(arp) = fs::read_to_string("/proc/net/arp") {
            let mac = arp.lines().skip(1).find_map(|line| {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 && cols[0] == ip && cols[3] != "00:00:00:00:00:00" {
                    Some(cols[3].to_ascii_lowercase())
                } else {
                    None
                }
            });
            if let Some(mac) = mac {
                push_id(&mac);
                if let Ok(out) = Command::new("ip").args(["-6", "neigh", "show"]).output() {
                    let txt = String::from_utf8_lossy(&out.stdout);
                    for line in txt.lines() {
                        let cols: Vec<&str> = line.split_whitespace().collect();
                        if cols.len() >= 5 {
                            if let Some(pos) = cols.iter().position(|&c| c == "lladdr") {
                                if let Some(ll) = cols.get(pos + 1) {
                                    if ll.eq_ignore_ascii_case(&mac) {
                                        push_id(cols[0]);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let client_ids: Value = json!(merged_ids);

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

        let services = self.services.lock().unwrap().clone();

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
            services,
        }
    }

    fn resolve_vault_dir(&self) -> PathBuf {
        if self.cfg.vault_dir.is_dir() || fs::create_dir_all(&self.cfg.vault_dir).is_ok() {
            return self.cfg.vault_dir.clone();
        }
        let fallback = PathBuf::from(DEFAULT_VAULT_FALLBACK);
        let _ = fs::create_dir_all(&fallback);
        fallback
    }

    fn list_vault_files(&self) -> (PathBuf, Vec<VaultFileInfo>) {
        let dir = self.resolve_vault_dir();
        let mut files = Vec::new();
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    continue;
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                let modified = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                files.push(VaultFileInfo {
                    name,
                    size: meta.len(),
                    modified,
                });
            }
        }
        files.sort_by(|a, b| b.modified.cmp(&a.modified).then_with(|| a.name.cmp(&b.name)));
        (dir, files)
    }

    fn check_admin(&self, req: &HttpRequest) -> bool {
        req.header("x-admin-pin").unwrap_or("") == self.cfg.admin_pin
    }

    pub fn handle_request(&self, req: &mut HttpRequest, stream: &mut TcpStream) {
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
        if p == "/api/services" {
            let services = self.services.lock().unwrap().clone();
            write_json(stream, 200, &json!({ "services": services }));
            return;
        }
        if p == "/api/voip" {
            let status = collect_voip_status();
            write_json(stream, 200, &status);
            return;
        }
        if p == "/api/dns/blocked" {
            let search = req.query_param("search").unwrap_or_default();
            let overview = self.get_blocked_overview(&search);
            write_json(stream, 200, &overview);
            return;
        }
        if p == "/api/dns/check" {
            let domain = req.query_param("domain").unwrap_or_default();
            let info = self.check_domain_status(&domain);
            write_json(stream, 200, &info);
            return;
        }
        if p == "/phone" || p == "/phone/" {
            write_html(stream, PHONE_HTML);
            return;
        }
        if p == "/drop" || p == "/drop/" {
            write_html(stream, DROP_HTML);
            return;
        }
        if p == "/api/vault/list" {
            let (dir, files) = self.list_vault_files();
            write_json(
                stream,
                200,
                &json!({ "files": files, "dir": dir.to_string_lossy() }),
            );
            return;
        }
        if let Some(raw_name) = p.strip_prefix("/api/vault/get/") {
            let decoded = url_decode(raw_name);
            let Some(fname) = sanitize_vault_filename_strict(&decoded) else {
                write_error(stream, 400);
                return;
            };
            let fpath = self.resolve_vault_dir().join(&fname);
            if !fpath.is_file() {
                write_error(stream, 404);
                return;
            }
            let safe_name = fname.replace(['"', '\r', '\n'], "_");
            let disp = format!("attachment; filename=\"{}\"", safe_name);
            if write_file_response(
                stream,
                "application/octet-stream",
                &[("Content-Disposition", disp.as_str())],
                &fpath,
            )
            .is_err()
            {
                write_error(stream, 500);
            }
            return;
        }
        if p == "/linphone.xml" {
            let xml = load_or_generate_linphone_xml();
            write_response(
                stream,
                200,
                "application/xml; charset=utf-8",
                &[],
                xml.as_bytes(),
            );
            return;
        }
        if p == "/linphone-qr.svg" {
            let svg = load_or_generate_linphone_qr();
            write_response(
                stream,
                200,
                "image/svg+xml; charset=utf-8",
                &[],
                svg.as_bytes(),
            );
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
        if p == "/favicon.svg" || p == "/favicon.ico" || p == "/icon.svg" {
            write_response(
                stream,
                200,
                "image/svg+xml; charset=utf-8",
                &[("Cache-Control", "public, max-age=86400")],
                ICON_SVG.as_bytes(),
            );
            return;
        }
        if p == "/manifest.webmanifest" {
            write_response(
                stream,
                200,
                "application/manifest+json; charset=utf-8",
                &[("Cache-Control", "public, max-age=3600")],
                MANIFEST_JSON.as_bytes(),
            );
            return;
        }
        if p == "/sw.js" {
            write_response(
                stream,
                200,
                "application/javascript; charset=utf-8",
                &[("Cache-Control", "no-cache")],
                SW_JS.as_bytes(),
            );
            return;
        }
        if p == "/" || p == "/index.html" {
            write_html(stream, HOMEGUARD_HTML);
            return;
        }
        write_error(stream, 404);
    }

    fn handle_post(&self, req: &mut HttpRequest, stream: &mut TcpStream) {
        let p = req.path.clone();
        let p = p.as_str();

        if p == "/api/p2p/join" {
            let data = req.json_body();
            let id = truncate_chars(
                data.get("id").and_then(Value::as_str).unwrap_or("").trim(),
                64,
            );
            if id.is_empty() {
                write_json(stream, 400, &json!({ "error": "missing id" }));
                return;
            }
            let name = truncate_chars(
                data.get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("LAN Device")
                    .trim(),
                64,
            );
            let name = if name.is_empty() {
                "LAN Device".to_string()
            } else {
                name
            };
            let device = truncate_chars(
                data.get("device")
                    .and_then(Value::as_str)
                    .unwrap_or("desktop")
                    .trim(),
                24,
            );
            let now = now_secs_f64();

            let (peers, messages) = {
                let mut p2p = self.p2p.lock().unwrap();
                p2p.prune(now);
                p2p.peers.insert(
                    id.clone(),
                    P2pPeer {
                        id: id.clone(),
                        name,
                        device,
                        ip: req.remote_ip.clone(),
                        last_seen: now,
                    },
                );
                let mut peers: Vec<P2pPeerInfo> = p2p
                    .peers
                    .values()
                    .filter(|peer| peer.id != id)
                    .map(|peer| P2pPeerInfo {
                        id: peer.id.clone(),
                        name: peer.name.clone(),
                        device: peer.device.clone(),
                        ip: peer.ip.clone(),
                    })
                    .collect();
                peers.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
                let messages = p2p.queues.remove(&id).unwrap_or_default();
                (peers, messages)
            };

            write_json(
                stream,
                200,
                &json!({ "peers": peers, "messages": messages }),
            );
            return;
        }

        if p == "/api/p2p/signal" {
            let data = req.json_body();
            let from = truncate_chars(
                data.get("from").and_then(Value::as_str).unwrap_or("").trim(),
                64,
            );
            let to = truncate_chars(
                data.get("to").and_then(Value::as_str).unwrap_or("").trim(),
                64,
            );
            let Some(payload) = data.get("payload").filter(|v| !v.is_null()).cloned() else {
                write_json(stream, 400, &json!({ "error": "missing payload" }));
                return;
            };
            if from.is_empty() || to.is_empty() {
                write_json(stream, 400, &json!({ "error": "missing from or to" }));
                return;
            }
            let now = now_secs_f64();
            let queued = {
                let mut p2p = self.p2p.lock().unwrap();
                p2p.prune(now);
                if !p2p.peers.contains_key(&to) {
                    false
                } else {
                    let q = p2p.queues.entry(to).or_default();
                    if q.len() >= P2P_MAX_QUEUE {
                        q.remove(0);
                    }
                    q.push(P2pSignalMsg { from, payload });
                    true
                }
            };
            if queued {
                write_json(stream, 200, &json!({ "ok": true }));
            } else {
                write_json(stream, 404, &json!({ "error": "peer not found" }));
            }
            return;
        }

        if p == "/api/vault/upload" {
            let raw_name = req.query_param("name").unwrap_or_else(|| "file.bin".into());
            let fname = sanitize_vault_filename(&raw_name);
            if req.body_too_large
                || req.content_length == 0
                || req.content_length > MAX_VAULT_UPLOAD_BYTES
            {
                write_json(stream, 413, &json!({ "error": "file must be 1B..50MB" }));
                return;
            }
            let vault_dir = self.resolve_vault_dir();
            let seq = self.next_drop_id();
            let tmp_path = vault_dir.join(format!(".upload_{}.tmp", seq));
            let final_path = vault_dir.join(&fname);

            let write_res = if let Some(mut reader) = req.body_reader.take() {
                stream_body_to_file(&mut reader, req.content_length, &tmp_path)
            } else {
                fs::write(&tmp_path, &req.body).map(|_| req.body.len())
            };

            let Ok(written) = write_res else {
                let _ = fs::remove_file(&tmp_path);
                write_json(stream, 500, &json!({ "error": "upload failed" }));
                return;
            };
            if fs::rename(&tmp_path, &final_path).is_err() {
                let _ = fs::remove_file(&tmp_path);
                write_json(stream, 500, &json!({ "error": "save failed" }));
                return;
            }
            write_json(
                stream,
                200,
                &json!({ "ok": true, "name": fname, "size": written }),
            );
            return;
        }

        if let Some(raw_name) = p.strip_prefix("/api/vault/del/") {
            let decoded = url_decode(raw_name);
            let Some(fname) = sanitize_vault_filename_strict(&decoded) else {
                write_json(stream, 400, &json!({ "error": "invalid filename" }));
                return;
            };
            let fpath = self.resolve_vault_dir().join(&fname);
            let deleted = fpath.is_file() && fs::remove_file(&fpath).is_ok();
            write_json(stream, 200, &json!({ "ok": true, "deleted": deleted }));
            return;
        }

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

        if p.starts_with("/api/admin/") || p == "/reboot" {
            if !self.check_admin(req) {
                write_json(stream, 401, &json!({ "error": "unauthorized" }));
                return;
            }
            let data = req.json_body();
            match p {
                "/api/admin/pause" => {
                    let ip = data.get("ip").and_then(Value::as_str).unwrap_or("");
                    let Some(paused) = data.get("paused").and_then(Value::as_bool) else {
                        write_json(stream, 400, &json!({ "error": "missing pause state" }));
                        return;
                    };
                    if ip.parse::<std::net::Ipv4Addr>().is_err() {
                        write_json(stream, 400, &json!({ "error": "invalid IPv4 address" }));
                        return;
                    }
                    if let Some(mac) = data
                        .get("mac")
                        .and_then(Value::as_str)
                        .filter(|mac| !mac.is_empty())
                    {
                        let devices = self.read_arp_devices();
                        let current = devices.iter().find(|d| d.ip == ip);
                        if current.map_or(paused, |d| d.mac != mac) {
                            write_json(stream, 409, &json!({ "error": "device address changed" }));
                            return;
                        }
                    }
                    set_device_paused(ip, paused);
                    let (listed, rules) = run_ipt(&["-S", "HOMEGUARD_BLOCK"]);
                    let ok = listed
                        && ["-s", "-d"].iter().all(|side| {
                            let rule = format!("-A HOMEGUARD_BLOCK {side} {ip}/32 -j DROP");
                            rules.lines().any(|line| line == rule) == paused
                        });
                    write_json(stream, if ok { 200 } else { 502 }, &json!({ "ok": ok }));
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
                "/api/admin/remove-rule" => {
                    let rule = data.get("rule").and_then(Value::as_str).unwrap_or("");
                    let ok = self.remove_user_rule(rule);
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
                "/api/admin/reboot" | "/reboot" => {
                    static REBOOT_PENDING: std::sync::atomic::AtomicBool =
                        std::sync::atomic::AtomicBool::new(false);
                    if REBOOT_PENDING
                        .compare_exchange(
                            false,
                            true,
                            std::sync::atomic::Ordering::SeqCst,
                            std::sync::atomic::Ordering::SeqCst,
                        )
                        .is_err()
                    {
                        write_json(
                            stream,
                            409,
                            &json!({ "ok": false, "message": "Reboot already in progress" }),
                        );
                        return;
                    }
                    write_json(
                        stream,
                        200,
                        &json!({ "ok": true, "message": "Router rebooting (~90s)..." }),
                    );
                    let _ = std::io::Write::flush(stream);
                    thread::spawn(|| {
                        thread::sleep(Duration::from_millis(1500));
                        let _ = Command::new("/bin/sh")
                            .args(["-c", "sync; /sbin/reboot || /sbin/reboot -f"])
                            .status();
                        thread::sleep(Duration::from_secs(6));
                        let _ = Command::new("/sbin/reboot").arg("-f").status();
                    });
                    return;
                }
                "/api/admin/blocklists-sync" => {
                    static SYNC_RUNNING: std::sync::atomic::AtomicBool =
                        std::sync::atomic::AtomicBool::new(false);
                    if SYNC_RUNNING
                        .compare_exchange(
                            false,
                            true,
                            std::sync::atomic::Ordering::SeqCst,
                            std::sync::atomic::Ordering::SeqCst,
                        )
                        .is_err()
                    {
                        write_json(
                            stream,
                            409,
                            &json!({ "ok": false, "message": "Blocklist sync already running" }),
                        );
                        return;
                    }
                    let script = if Path::new("/mnt/bin/blocklist-sync.sh").exists() {
                        "/mnt/bin/blocklist-sync.sh"
                    } else {
                        "/tmp/app/bin/blocklist-sync.sh"
                    };
                    let out = Command::new("/bin/sh").arg(script).output();
                    SYNC_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
                    match out {
                        Ok(res) if res.status.success() => {
                            let stdout = String::from_utf8_lossy(&res.stdout);
                            let summary = stdout
                                .lines()
                                .rev()
                                .find(|l| !l.trim().is_empty())
                                .unwrap_or("Blocklists updated")
                                .trim()
                                .to_string();
                            write_json(stream, 200, &json!({ "ok": true, "message": summary }));
                        }
                        Ok(res) => {
                            let err = String::from_utf8_lossy(&res.stderr).trim().to_string();
                            write_json(
                                stream,
                                500,
                                &json!({ "ok": false, "message": if err.is_empty() { "Blocklist sync failed".to_string() } else { err } }),
                            );
                        }
                        Err(e) => {
                            write_json(
                                stream,
                                500,
                                &json!({ "ok": false, "message": format!("Failed to launch sync: {e}") }),
                            );
                        }
                    }
                    return;
                }
                "/api/admin/services" => {
                    let Some(arr) = data.get("services").and_then(Value::as_array) else {
                        write_json(stream, 400, &json!({ "error": "missing services array" }));
                        return;
                    };
                    let mut parsed = Vec::with_capacity(arr.len());
                    for item in arr {
                        let name = item
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let url = item
                            .get("url")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        parsed.push(ServiceLink { name, url });
                    }
                    let clean = sanitize_services(parsed);
                    let saved = {
                        let mut guard = self.services.lock().unwrap();
                        *guard = clean.clone();
                        save_services(&self.cfg.services_path, &guard)
                    };
                    write_json(
                        stream,
                        if saved { 200 } else { 500 },
                        &json!({ "ok": saved, "services": clean }),
                    );
                    return;
                }
                _ => {}
            }
        }

        write_error(stream, 404);
    }
}

fn normalize_domain(input: &str) -> String {
    let mut s = input.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("@@") {
        s = rest.to_string();
    }
    if let Some(idx) = s.find("://") {
        s = s[idx + 3..].to_string();
    }
    s = s.trim_start_matches('|').to_string();
    if let Some(idx) = s.find(['/', '?', '#', '$', '^']) {
        s = s[..idx].to_string();
    }
    if let Some(idx) = s.find(':') {
        s = s[..idx].to_string();
    }
    let dom = s.trim_matches('.').to_string();
    if dom.is_empty()
        || dom.len() > 253
        || !dom.contains('.')
        || !dom
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return String::new();
    }
    dom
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

pub fn default_services() -> Vec<ServiceLink> {
    vec![
        ServiceLink {
            name: "AdGuard".into(),
            url: "http://192.168.1.1:3000/".into(),
        },
        ServiceLink {
            name: "Cloud".into(),
            url: "http://192.168.1.1:3923/".into(),
        },
        ServiceLink {
            name: "MicroBin".into(),
            url: "http://192.168.1.1:8082/".into(),
        },
        ServiceLink {
            name: "Gotify".into(),
            url: "http://192.168.1.1:8085/".into(),
        },
        ServiceLink {
            name: "ISP logger".into(),
            url: "http://192.168.1.1:8086/".into(),
        },
        ServiceLink {
            name: "Phone".into(),
            url: "/phone".into(),
        },
        ServiceLink {
            name: "Drop".into(),
            url: "/drop".into(),
        },
    ]
}

fn sanitize_services(items: Vec<ServiceLink>) -> Vec<ServiceLink> {
    items
        .into_iter()
        .filter_map(|s| {
            let name = truncate_chars(s.name.trim(), 48);
            let url = truncate_chars(s.url.trim(), 256);
            if name.is_empty() {
                return None;
            }
            if url.starts_with('/') || url.starts_with("http://") || url.starts_with("https://") {
                Some(ServiceLink { name, url })
            } else {
                None
            }
        })
        .collect()
}

pub fn load_services(path: &Path) -> Vec<ServiceLink> {
    let Ok(raw) = fs::read_to_string(path) else {
        return default_services();
    };
    if let Ok(wrapped) = serde_json::from_str::<ServicesFile>(&raw) {
        return sanitize_services(wrapped.services);
    }
    if let Ok(list) = serde_json::from_str::<Vec<ServiceLink>>(&raw) {
        return sanitize_services(list);
    }
    default_services()
}

pub fn save_services(path: &Path, services: &[ServiceLink]) -> bool {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("json.tmp");
    let wrapped = ServicesFile {
        services: services.to_vec(),
    };
    if let Ok(data) = serde_json::to_vec_pretty(&wrapped) {
        if fs::write(&tmp, &data).is_ok() {
            return fs::rename(&tmp, path).is_ok();
        }
    }
    false
}

pub fn generate_linphone_xml() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<config xmlns="http://www.linphone.org/xsds/lpconfig.xsd" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://www.linphone.org/xsds/lpconfig.xsd lpconfig.xsd">
  <section name="sip">
    <entry name="default_proxy" overwrite="true">0</entry>
    <entry name="use_ipv6" overwrite="true">0</entry>
    <entry name="media_encryption" overwrite="true">none</entry>
    <entry name="media_encryption_mandatory" overwrite="true">0</entry>
    <entry name="keepalive_period" overwrite="true">30000</entry>
  </section>
  <section name="app">
    <entry name="background_mode" overwrite="true">1</entry>
  </section>
  <section name="proxy_0">
    <entry name="reg_proxy" overwrite="true">&lt;sip:192.168.1.1:5068;transport=udp&gt;</entry>
    <entry name="reg_identity" overwrite="true">sip:phone@192.168.1.1</entry>
    <entry name="reg_expires" overwrite="true">300</entry>
    <entry name="reg_sendregister" overwrite="true">1</entry>
    <entry name="publish" overwrite="true">0</entry>
    <entry name="push_notification_allowed" overwrite="true">0</entry>
    <entry name="nat_policy_ref" overwrite="true"></entry>
  </section>
  <section name="auth_info_0">
    <entry name="username" overwrite="true">phone</entry>
    <entry name="userid" overwrite="true">phone</entry>
    <entry name="passwd" overwrite="true">HomePhone2026</entry>
    <entry name="realm" overwrite="true">asterisk</entry>
    <entry name="domain" overwrite="true">192.168.1.1</entry>
  </section>
</config>
"#
    .to_string()
}

fn load_or_generate_linphone_xml() -> String {
    if let Ok(xml) = fs::read_to_string(LINPHONE_XML_PATH) {
        if !xml.trim().is_empty() {
            return xml;
        }
    }
    generate_linphone_xml()
}

fn load_or_generate_linphone_qr() -> String {
    if let Ok(svg) = fs::read_to_string(LINPHONE_QR_PATH) {
        if !svg.trim().is_empty() {
            return svg;
        }
    }
    if let Ok(out) = Command::new("qrencode")
        .args(["-t", "SVG", "-m", "2", "-s", "6", PROVISIONING_URL])
        .output()
    {
        if out.status.success() && !out.stdout.is_empty() {
            return String::from_utf8_lossy(&out.stdout).into_owned();
        }
    }
    r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 200" role="img" aria-label="QR code unavailable">
  <rect width="200" height="200" fill="#ffffff"/>
  <rect x="8" y="8" width="184" height="184" fill="none" stroke="#0f172a" stroke-width="2" stroke-dasharray="6 4"/>
  <text x="100" y="94" text-anchor="middle" font-family="ui-monospace, monospace" font-size="11" fill="#0f172a">QR unavailable</text>
  <text x="100" y="114" text-anchor="middle" font-family="ui-sans-serif, sans-serif" font-size="10" fill="#64748b">Use Copy URL button</text>
</svg>
"##
    .to_string()
}

fn run_asterisk_rx(cmd: &str) -> Option<String> {
    let out = Command::new("asterisk").args(["-rx", cmd]).output().ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() || stdout.contains("Unable to connect to remote asterisk") {
        return None;
    }
    Some(stdout)
}

fn parse_pjsip_registrations(stdout: &str) -> (bool, String, String) {
    for line in stdout.lines() {
        let t = line.trim();
        if t.is_empty()
            || t.starts_with('<')
            || t.starts_with('=')
            || t.starts_with("Objects found")
        {
            continue;
        }
        let parts: Vec<&str> = t.split_whitespace().collect();
        if parts.len() >= 3 && parts[0].contains('/') {
            let status = parts[2];
            let registered = status.eq_ignore_ascii_case("Registered");
            let detail = if parts.len() > 3 {
                format!("{} {}", parts[0], parts[3..].join(" "))
            } else {
                parts[0].to_string()
            };
            return (registered, status.to_string(), detail);
        }
    }
    (
        false,
        "Unregistered".to_string(),
        "No PJSIP registrations found".to_string(),
    )
}

fn parse_pjsip_contacts(stdout: &str) -> Vec<String> {
    let mut contacts = Vec::new();
    for line in stdout.lines() {
        let t = line.trim();
        if !t.starts_with("Contact:") || t.contains("<Aor") {
            continue;
        }
        let parts: Vec<&str> = t.split_whitespace().collect();
        if parts.len() >= 4 {
            let uri = parts[1];
            let status = parts[3];
            if !status.eq_ignore_ascii_case("Unavail") {
                contacts.push(uri.to_string());
            }
        }
    }
    contacts
}

fn collect_voip_status() -> VoipStatus {
    let reg_out = run_asterisk_rx("pjsip show registrations");
    let contacts_out = run_asterisk_rx("pjsip show contacts");
    let asterisk_running = reg_out.is_some() || contacts_out.is_some();

    let (ims_registered, ims_status, ims_detail) = match reg_out {
        Some(ref s) => parse_pjsip_registrations(s),
        None => (
            false,
            "Offline".to_string(),
            "Asterisk is not running".to_string(),
        ),
    };
    let contacts = match contacts_out {
        Some(ref s) => parse_pjsip_contacts(s),
        None => Vec::new(),
    };

    VoipStatus {
        asterisk_running,
        ims_registered,
        ims_status,
        ims_detail,
        connected_phones: contacts.len(),
        contacts,
        provisioning_url: PROVISIONING_URL,
        sip: VoipSipSettings {
            username: "phone",
            password: "HomePhone2026",
            server: "192.168.1.1",
            port: 5060,
            transport: "UDP",
        },
    }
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

fn sanitize_vault_filename(raw: &str) -> String {
    let base = sanitize_filename(raw);
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\')
        .take(180)
        .collect();
    let trimmed = cleaned.trim_start_matches('.').trim();
    if trimmed.is_empty() {
        "file.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sanitize_vault_filename_strict(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains('\0')
        || raw.starts_with('.')
        || raw == ".."
    {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 180 {
        return None;
    }
    Some(trimmed.to_string())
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

    #[test]
    fn services_persistence_and_fallback() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "open_aot_svc_test_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&tmp_dir);
        let path = tmp_dir.join("services.json");
        let _ = fs::remove_file(&path);

        // Missing file falls back to defaults including Phone -> /phone
        let defs = load_services(&path);
        assert!(defs.len() >= 6);
        assert!(defs.iter().any(|s| s.name == "Phone" && s.url == "/phone"));

        // Save custom services and reload
        let custom = vec![
            ServiceLink {
                name: "AdGuard".into(),
                url: "http://192.168.1.1:3000/".into(),
            },
            ServiceLink {
                name: "Phone".into(),
                url: "/phone".into(),
            },
            ServiceLink {
                name: "Bad".into(),
                url: "javascript:alert(1)".into(),
            },
        ];
        let clean = sanitize_services(custom);
        assert_eq!(clean.len(), 2);
        assert!(save_services(&path, &clean));
        assert_eq!(load_services(&path), clean);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn parses_asterisk_pjsip_outputs() {
        let reg_ok = "\
 <Registration/ServerURI..............................>  <Auth..........>  <Status.......>
==========================================================================================

 airtel-reg/sip:ims.airtel.in                            airtel-auth       Registered        (exp. 3421s)

Objects found: 1
";
        let (ok, status, detail) = parse_pjsip_registrations(reg_ok);
        assert!(ok);
        assert_eq!(status, "Registered");
        assert!(detail.contains("airtel-reg/sip:ims.airtel.in"));

        let contacts_out = "\
  Contact:  <Aor/ContactUri..............................> <Hash....> <Status> <RTT(ms)..>
==========================================================================================

  Contact:  phone/sip:phone@192.168.1.42:5060;transport=ud 3a4b5c6d7e Avail         12.345
  Contact:  phone/sip:phone@192.168.1.43:5060;transport=ud 9988776655 Unavail        nan

Objects found: 2
";
        let contacts = parse_pjsip_contacts(contacts_out);
        assert_eq!(contacts.len(), 1);
        assert!(contacts[0].starts_with("phone/sip:phone@192.168.1.42"));
    }

    #[test]
    fn vault_filename_sanitization() {
        assert_eq!(sanitize_vault_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_vault_filename(".hidden.txt"), "hidden.txt");
        assert_eq!(sanitize_vault_filename("..."), "file.bin");
        assert_eq!(sanitize_vault_filename("report 2026.pdf"), "report 2026.pdf");
        assert_eq!(sanitize_vault_filename_strict("../secret"), None);
        assert_eq!(sanitize_vault_filename_strict(".upload_1.tmp"), None);
        assert_eq!(
            sanitize_vault_filename_strict("notes.txt"),
            Some("notes.txt".to_string())
        );
    }

    #[test]
    fn p2p_state_prunes_expired_peers() {
        let mut state = P2pState::default();
        state.peers.insert(
            "old".into(),
            P2pPeer {
                id: "old".into(),
                name: "OldMac".into(),
                device: "desktop".into(),
                ip: "192.168.1.10".into(),
                last_seen: 100.0,
            },
        );
        state.queues.insert(
            "old".into(),
            vec![P2pSignalMsg {
                from: "fresh".into(),
                payload: json!({"type": "offer"}),
            }],
        );
        state.peers.insert(
            "fresh".into(),
            P2pPeer {
                id: "fresh".into(),
                name: "iPhone".into(),
                device: "mobile".into(),
                ip: "192.168.1.11".into(),
                last_seen: 108.0,
            },
        );
        state.prune(112.0);
        assert!(!state.peers.contains_key("old"));
        assert!(!state.queues.contains_key("old"));
        assert!(state.peers.contains_key("fresh"));
    }
}
