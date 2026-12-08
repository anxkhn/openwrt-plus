mod dashboard;
mod http;
mod isp;

use std::env;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use dashboard::{Dashboard, DashboardConfig};
use http::read_request;
use isp::IspMonitor;

struct Args {
    host: String,
    dashboard_port: u16,
    isp_port: u16,
    admin_pin: String,
    isp_interval: u64,
    isp_state: PathBuf,
    homeguard_state: PathBuf,
    services_file: PathBuf,
    agh_base: String,
    host_hosts: String,
    gotify_url: String,
    gotify_token: String,
}

fn parse_args() -> Args {
    let mut args = Args {
        host: "0.0.0.0".to_string(),
        dashboard_port: 8080,
        isp_port: 8086,
        admin_pin: env::var("HOMEGUARD_PIN").unwrap_or_else(|_| "1234".to_string()),
        isp_interval: 30,
        isp_state: PathBuf::from(
            env::var("ISP_STATE_PATH").unwrap_or_else(|_| "/mnt/isp/isp_state.json".to_string()),
        ),
        homeguard_state: PathBuf::from(
            env::var("HOMEGUARD_STATE")
                .unwrap_or_else(|_| "/mnt/dashboard/state.json".to_string()),
        ),
        services_file: PathBuf::from(
            env::var("HOMEGUARD_SERVICES")
                .unwrap_or_else(|_| "/mnt/dashboard/services.json".to_string()),
        ),
        agh_base: env::var("AGH_BASE").unwrap_or_else(|_| "http://127.0.0.1:3000".to_string()),
        host_hosts: env::var("HOST_HOSTS").unwrap_or_else(|_| "/mnt/host-hosts".to_string()),
        gotify_url: env::var("GOTIFY_URL").unwrap_or_default(),
        gotify_token: env::var("GOTIFY_TOKEN").unwrap_or_default(),
    };

    let mut it = env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--host" => {
                if let Some(v) = it.next() {
                    args.host = v;
                }
            }
            "--dashboard-port" | "--port" => {
                if let Some(v) = it.next().and_then(|s| s.parse().ok()) {
                    args.dashboard_port = v;
                }
            }
            "--isp-port" => {
                if let Some(v) = it.next().and_then(|s| s.parse().ok()) {
                    args.isp_port = v;
                }
            }
            "--admin-pin" => {
                if let Some(v) = it.next() {
                    args.admin_pin = v;
                }
            }
            "--isp-interval" => {
                if let Some(v) = it.next().and_then(|s| s.parse().ok()) {
                    args.isp_interval = v;
                }
            }
            "--isp-state" => {
                if let Some(v) = it.next() {
                    args.isp_state = PathBuf::from(v);
                }
            }
            "--homeguard-state" => {
                if let Some(v) = it.next() {
                    args.homeguard_state = PathBuf::from(v);
                }
            }
            "--services-file" => {
                if let Some(v) = it.next() {
                    args.services_file = PathBuf::from(v);
                }
            }
            "--agh-base" => {
                if let Some(v) = it.next() {
                    args.agh_base = v;
                }
            }
            "--host-hosts" => {
                if let Some(v) = it.next() {
                    args.host_hosts = v;
                }
            }
            "--gotify-url" => {
                if let Some(v) = it.next() {
                    args.gotify_url = v;
                }
            }
            "--gotify-token" => {
                if let Some(v) = it.next() {
                    args.gotify_token = v;
                }
            }
            "-h" | "--help" => {
                println!(
                    "open-aot-daemon\n\
                     --host <addr>             Bind address (default 0.0.0.0)\n\
                     --dashboard-port <port>   HomeGuard v2 port (default 8080)\n\
                     --isp-port <port>         ISP logger port (default 8086)\n\
                     --admin-pin <pin>         Admin PIN (default env HOMEGUARD_PIN or 1234)\n\
                     --isp-interval <secs>     ISP ping interval in seconds (default 30)\n\
                     --isp-state <path>        ISP JSON state path (default /mnt/isp/isp_state.json)\n\
                     --homeguard-state <path>  HomeGuard state path (default /mnt/dashboard/state.json)\n\
                     --services-file <path>    Service dock JSON path (default /mnt/dashboard/services.json)\n\
                     --agh-base <url>          AdGuard Home base URL (default http://127.0.0.1:3000)\n\
                     --host-hosts <path>       Host /etc/hosts path (default /mnt/host-hosts)\n\
                     --gotify-url <url>        Optional Gotify server URL\n\
                     --gotify-token <token>    Optional Gotify app token"
                );
                std::process::exit(0);
            }
            _ => {}
        }
    }
    args
}

fn serve_isp(listener: TcpListener, monitor: Arc<IspMonitor>) {
    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        let Ok(peer) = stream.peer_addr() else {
            continue;
        };
        let mon = Arc::clone(&monitor);
        thread::spawn(move || {
            if let Ok(Some(req)) = read_request(&mut stream, peer) {
                mon.handle_request(&req, &mut stream);
            }
        });
    }
}

fn serve_dashboard(listener: TcpListener, dash: Arc<Dashboard>) {
    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        let Ok(peer) = stream.peer_addr() else {
            continue;
        };
        let d = Arc::clone(&dash);
        thread::spawn(move || {
            if let Ok(Some(req)) = read_request(&mut stream, peer) {
                d.handle_request(&req, &mut stream);
            }
        });
    }
}

fn main() {
    let args = parse_args();

    let isp_monitor = IspMonitor::new(
        args.isp_state,
        args.gotify_url,
        args.gotify_token,
        args.isp_interval,
    );
    isp_monitor.spawn_monitor();

    let dash = Dashboard::new(
        DashboardConfig {
            admin_pin: args.admin_pin,
            agh_base: args.agh_base,
            host_hosts: args.host_hosts,
            state_path: args.homeguard_state,
            services_path: args.services_file,
        },
        Arc::clone(&isp_monitor),
    );
    dash.init();
    dash.spawn_worker();

    let isp_addr = format!("{}:{}", args.host, args.isp_port);
    let isp_listener = TcpListener::bind(&isp_addr)
        .unwrap_or_else(|e| panic!("failed to bind ISP listener on {}: {}", isp_addr, e));
    let isp_mon_clone = Arc::clone(&isp_monitor);
    thread::spawn(move || serve_isp(isp_listener, isp_mon_clone));

    let dash_addr = format!("{}:{}", args.host, args.dashboard_port);
    let dash_listener = TcpListener::bind(&dash_addr)
        .unwrap_or_else(|e| panic!("failed to bind HomeGuard listener on {}: {}", dash_addr, e));

    serve_dashboard(dash_listener, dash);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    fn raw_http(port: u16, req: &str) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        let status = text
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    }

    #[test]
    fn end_to_end_http_parity() {
        let tmp_dir = std::env::temp_dir().join(format!("open_aot_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);

        let isp_mon = IspMonitor::new(
            tmp_dir.join("isp_state.json"),
            String::new(),
            String::new(),
            60,
        );
        isp_mon.record_check(1_700_000_000, "1.1.1.1", true, Some(12.5), true);

        let services_file = tmp_dir.join("services.json");
        let dash = Dashboard::new(
            DashboardConfig {
                admin_pin: "4321".into(),
                agh_base: "http://127.0.0.1:1".into(),
                host_hosts: tmp_dir.join("hosts").to_string_lossy().into_owned(),
                state_path: tmp_dir.join("state.json"),
                services_path: services_file.clone(),
            },
            Arc::clone(&isp_mon),
        );

        let isp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let isp_port = isp_listener.local_addr().unwrap().port();
        let isp_clone = Arc::clone(&isp_mon);
        thread::spawn(move || serve_isp(isp_listener, isp_clone));

        let dash_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dash_port = dash_listener.local_addr().unwrap().port();
        let dash_clone = Arc::clone(&dash);
        thread::spawn(move || serve_dashboard(dash_listener, dash_clone));

        // 1. ISP HTML & API
        let (st, html) = raw_http(isp_port, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(st, 200);
        assert!(html.contains("Airtel ISP Uptime"));

        let (st, body) = raw_http(isp_port, "GET /api/isp HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(st, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["status"], "UP");
        assert_eq!(v["latest_rtt_ms"], 12.5);
        assert!(v["recent"].is_array());
        assert!(v["outages"].is_array());

        // 2. HomeGuard HTML & Status
        let (st, html) = raw_http(dash_port, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(st, 200);
        assert!(html.contains("HomeGuard"));

        let (st, body) = raw_http(
            dash_port,
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(st, 200);
        let status_json: serde_json::Value = serde_json::from_str(&body).unwrap();
        for key in [
            "hostname",
            "alpine",
            "kernel",
            "arch",
            "uptime_sec",
            "cpu_khz",
            "leds_off",
            "guard_enabled",
            "memory",
            "storage",
            "isp",
            "devices",
            "drops",
            "app_catalog",
            "services",
        ] {
            assert!(status_json.get(key).is_some(), "missing key {}", key);
        }
        assert_eq!(status_json["app_catalog"].as_array().unwrap().len(), 10);
        assert_eq!(status_json["services"].as_array().unwrap().len(), 6);

        // 3. Heartbeat & LAN Drop (text + file + download + delete)
        let hb_body = r#"{"ip":"192.168.1.99","name":"TestPhone","battery":85,"charging":true,"platform":"iOS"}"#;
        let (st, _) = raw_http(
            dash_port,
            &format!(
                "POST /api/heartbeat HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                hb_body.len(),
                hb_body
            ),
        );
        assert_eq!(st, 200);

        let txt_body = r#"{"text":"hello lan drop"}"#;
        let (st, body) = raw_http(
            dash_port,
            &format!(
                "POST /api/drop/text HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                txt_body.len(),
                txt_body
            ),
        );
        assert_eq!(st, 200);
        let drop_resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        let text_id = drop_resp["id"].as_str().unwrap().to_string();

        let file_bytes = "file-payload-123";
        let (st, body) = raw_http(
            dash_port,
            &format!(
                "POST /api/drop/file?name=note.txt HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
                file_bytes.len(),
                file_bytes
            ),
        );
        assert_eq!(st, 200);
        let file_resp: serde_json::Value = serde_json::from_str(&body).unwrap();
        let file_id = file_resp["id"].as_str().unwrap().to_string();

        let (st, dl) = raw_http(
            dash_port,
            &format!(
                "GET /api/drop/get/{} HTTP/1.1\r\nHost: localhost\r\n\r\n",
                file_id
            ),
        );
        assert_eq!(st, 200);
        assert_eq!(dl, file_bytes);

        let (st, _) = raw_http(
            dash_port,
            &format!(
                "POST /api/drop/del/{} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
                file_id
            ),
        );
        assert_eq!(st, 200);

        let (st, _) = raw_http(
            dash_port,
            &format!(
                "POST /api/drop/del/{} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
                text_id
            ),
        );
        assert_eq!(st, 200);

        // 4. Admin PIN enforcement + rename + schedule
        let rename_body = r#"{"mac":"aa:bb:cc:dd:ee:ff","name":"Living Room TV"}"#;
        let (st, _) = raw_http(
            dash_port,
            &format!(
                "POST /api/admin/rename HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
                rename_body.len(),
                rename_body
            ),
        );
        assert_eq!(st, 401);

        let (st, _) = raw_http(
            dash_port,
            &format!(
                "POST /api/admin/rename HTTP/1.1\r\nHost: localhost\r\nX-Admin-Pin: 4321\r\nContent-Length: {}\r\n\r\n{}",
                rename_body.len(),
                rename_body
            ),
        );
        assert_eq!(st, 200);

        let sched_body = r#"{"ip":"192.168.1.99","start":"22:00","end":"07:00"}"#;
        let (st, _) = raw_http(
            dash_port,
            &format!(
                "POST /api/admin/schedule HTTP/1.1\r\nHost: localhost\r\nX-Admin-Pin: 4321\r\nContent-Length: {}\r\n\r\n{}",
                sched_body.len(),
                sched_body
            ),
        );
        assert_eq!(st, 200);

        // 5. Configurable Service Dock API + persistence
        let (st, svc_body) = raw_http(
            dash_port,
            "GET /api/services HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(st, 200);
        let svc_json: serde_json::Value = serde_json::from_str(&svc_body).unwrap();
        assert_eq!(svc_json["services"].as_array().unwrap().len(), 6);

        let new_svcs = r#"{"services":[{"name":"AdGuard","url":"http://192.168.1.1:3000/"},{"name":"Phone","url":"/phone"}]}"#;
        let (st, _) = raw_http(
            dash_port,
            &format!(
                "POST /api/admin/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
                new_svcs.len(),
                new_svcs
            ),
        );
        assert_eq!(st, 401);

        let (st, saved_body) = raw_http(
            dash_port,
            &format!(
                "POST /api/admin/services HTTP/1.1\r\nHost: localhost\r\nX-Admin-Pin: 4321\r\nContent-Length: {}\r\n\r\n{}",
                new_svcs.len(),
                new_svcs
            ),
        );
        assert_eq!(st, 200);
        let saved_json: serde_json::Value = serde_json::from_str(&saved_body).unwrap();
        assert_eq!(saved_json["services"].as_array().unwrap().len(), 2);
        assert!(services_file.exists());
        let reloaded = dashboard::load_services(&services_file);
        assert_eq!(reloaded.len(), 2);
        assert_eq!(reloaded[1].url, "/phone");

        // 6. Phone page, Linphone XML, QR SVG, and VoIP API
        let (st, phone_html) = raw_http(
            dash_port,
            "GET /phone HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(st, 200);
        assert!(phone_html.contains("Landline on Your Phone"));
        assert!(phone_html.contains("/linphone-qr.svg"));
        assert!(phone_html.contains("hg_theme"));

        let (st, xml_body) = raw_http(
            dash_port,
            "GET /linphone.xml HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(st, 200);
        assert!(xml_body.contains("192.168.1.1:5068"));
        assert!(xml_body.contains("HomePhone2026"));

        let (st, qr_body) = raw_http(
            dash_port,
            "GET /linphone-qr.svg HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(st, 200);
        assert!(qr_body.contains("<svg"));

        let (st, voip_body) = raw_http(
            dash_port,
            "GET /api/voip HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(st, 200);
        let voip_json: serde_json::Value = serde_json::from_str(&voip_body).unwrap();
        assert!(voip_json.get("ims_registered").is_some());
        assert!(voip_json.get("connected_phones").is_some());
        assert_eq!(voip_json["sip"]["username"], "phone");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
