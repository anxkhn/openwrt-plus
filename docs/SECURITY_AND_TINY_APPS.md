# Tiny-Footprint Security & Self-Hosted Apps for AArch64 Routers

Target platform: **Airtel Zyxel AOT5222ZY** (`RTL9607F`, 2x ARM Cortex-A55 @ 1.2 GHz, `aarch64`, Linux `5.10.138`, 512 MiB RAM with ~180–200 MiB free, ~146 MiB free on persistent `/tmp/app` UBIFS + optional USB 3.0 drive, Alpine Linux `3.25` `aarch64` chroot, no Docker, no kernel `CONFIG_TUN` unless userspace).

Static `CGO_ENABLED=0` Go binaries and `aarch64-unknown-linux-musl` Rust binaries run directly inside both Alpine Linux (`/tmp/app/alpine`) and the host OpenWrt `22.03` environment without extra runtime libraries.

> **Go memory tip:** Every Go service below benefits from setting `GOMEMLIMIT=24MiB` (or `16MiB`) and `GOGC=50` in its startup command or OpenRC service file. This keeps the Go garbage collector from holding unused heap on a 512 MiB device.

---

## 1. Network Security & Hardening (Router-Level, <30 MiB RAM)

### 1.1 Intrusion, Honeypot & LAN Anomaly Detection

| Tool | Repo | Lang | Typical RAM | Binary / Installed Size | Alpine 3.25 `apk` / `aarch64` Static Binary | Role & Router Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **WatchYourLAN** | [aceberg/WatchYourLAN](https://github.com/aceberg/WatchYourLAN) | Go | ~12–20 MiB | 11.6 MiB tar.gz | Official `linux_arm64.tar.gz` release (`2.1.4`); no Alpine apk | Periodic ARP/LAN scanner (`arp-scan` backend) that tracks known MACs and fires alerts on new or unknown devices via webhook, Gotify, ntfy, or Telegram. Pair with `apk add arp-scan` (1.5 MiB). |
| **reaction** | [ppom/reaction](https://framagit.org/ppom/reaction) | Rust | ~4–10 MiB | 4.8 MiB inst | `edge/testing` (`reaction`, `2.5.1-r0`); upstream releases are amd64-only | Modern Rust replacement for `fail2ban`. Watches log files or `stdin` with regexes and runs `iptables`/`nftables` ban commands. Far smaller and faster than Python `fail2ban`. |
| **sshesame** | [jaksi/sshesame](https://github.com/jaksi/sshesame) | Go | ~8–15 MiB | 11.4 MiB static | Official `sshesame-linux-arm64` static binary (`v0.0.39`); no Alpine apk | Low-interaction SSH honeypot. Accepts login attempts, logs credentials and commands, and replaces heavy Python honeypots like OpenCanary for SSH. |
| **endlessh-go** | [shizunge/endlessh-go](https://github.com/shizunge/endlessh-go) | Go | ~8–14 MiB | ~9 MiB (self-built) | No prebuilt release asset; cross-compile with `GOARCH=arm64` | Go port of the `endlessh` SSH tarpit with built-in Prometheus metrics. If you do not need metrics, Alpine `v3.25/community` ships the original C `endlessh` (`0.1 MiB` installed, ~1 MiB RAM). |
| **HellPot** | [yunginnanet/HellPot](https://github.com/yunginnanet/HellPot) | Go | ~6–12 MiB | 6.0 MiB static | Official `HellPot-*-linux-arm64` static binary (`v0.5.4+build2`) | HTTP bot tarpit that traps credential/path scanners in an endless slow response stream. Pairs well with `sshesame` as a lightweight alternative to OpenCanary. |

**Why skip CrowdSec and OpenCanary on this router:**
- **CrowdSec** ([crowdsecurity/crowdsec](https://github.com/crowdsecurity/crowdsec), Go): Alpine `edge/testing` ships `crowdsec` (`1.8.2-r0`), but it installs to **224.8 MiB** on disk (exceeding the 146 MiB `/tmp/app` partition) and routinely consumes **100–250 MiB RAM** when running parsers, scenarios, and the local API. Use **reaction** + `iptables`/`nftables` instead.
- **OpenCanary** (Python): Requires a full Python runtime, Twisted, and Scapy (~40–70 MiB RAM + >60 MiB disk). Combining **sshesame** + **HellPot** + **WatchYourLAN** covers SSH deception, HTTP scanner trapping, and LAN MAC alerting in ~25–35 MiB RAM total.

---

### 1.2 Encrypted DNS, Reverse Proxy, Tunnels & Port Knocking

| Tool | Repo | Lang | Typical RAM | Binary / Installed Size | Alpine 3.25 `apk` / `aarch64` Static Binary | Role & Router Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **dnscrypt-proxy** | [DNSCrypt/dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy) | Go | ~12–20 MiB | 12.9 MiB inst / 4.4 MiB tar.gz | `v3.25/community` (`dnscrypt-proxy`, `2.1.21-r0`) + official `linux_arm64` tar.gz | Encrypted DNS forwarder supporting DoH, ODoH, DNSCrypt, and anonymized relays. Works well as a hardened upstream behind AdGuard Home or standalone. |
| **hickory-dns** | [hickory-dns/hickory-dns](https://github.com/hickory-dns/hickory-dns) | Rust | ~6–12 MiB | 5.2 MiB inst | `v3.25/community` (`hickory-dns`, `0.26.4-r0`) | Memory-safe Rust DNS server and resolver supporting DNSSEC, DoT, DoH, and DoQ. Ultra-small footprint if you want a pure Rust local resolver without a web UI. |
| **Caddy** | [caddyserver/caddy](https://github.com/caddyserver/caddy) | Go | ~18–28 MiB | 56.7 MiB inst / 15.6 MiB tar.gz | `v3.25/community` (`caddy`, `2.11.9-r0`) + official `linux_arm64` tar.gz | Reverse proxy with automatic HTTPS (Let's Encrypt / internal CA) for exposing router web apps cleanly over LAN or Tailscale. Set `GOMEMLIMIT=28MiB`. |
| **cloudflared** | [cloudflare/cloudflared](https://github.com/cloudflare/cloudflared) | Go | ~20–30 MiB | 27.8 MiB inst / 36.1 MiB static | `edge/testing` (`cloudflared`, `2026.10.0-r1`) + official `cloudflared-linux-arm64` | Outbound-only Cloudflare Tunnel client. Requires no open WAN ports and no `CONFIG_TUN`. Good for zero-trust access to internal dashboards behind CGNAT. |
| **rathole** | [rathole-org/rathole](https://github.com/rathole-org/rathole) | Rust | ~3–8 MiB | 3.1 MiB inst / 1.0 MiB zip | `edge/testing` (`rathole`, `0.5.0-r0`) + official `aarch64-unknown-linux-musl.zip` | High-throughput reverse NAT tunnel (like `frp` in Rust). Uses Noise/TLS encryption, runs purely in userspace, and fits easily in 3 MiB of flash. |
| **bore** | [ekzhang/bore](https://github.com/ekzhang/bore) | Rust | ~2–5 MiB | 1.0 MiB inst / 1.0 MiB tar.gz | `edge/testing` (`bore`, `0.6.0-r0`) + official `aarch64-unknown-linux-musl.tar.gz` | Minimalist TCP tunnel to a self-hosted VPS relay. Single 1 MiB binary with zero config overhead when you just need quick SSH or HTTP forwarding. |
| **gost** | [go-gost/gost](https://github.com/go-gost/gost) | Go | ~15–25 MiB | 37.5 MiB inst / 15.3 MiB tar.gz | `v3.25/community` (`gost`, `3.2.6-r7`) + official `linux_arm64.tar.gz` (`v3.3.3`) | Swiss-army tunnel and proxy (HTTP, SOCKS5, TLS, WebSocket, QUIC, port forwarding, chaining). Userspace only; no `CONFIG_TUN` required. |
| **knock-rs** | [TimothyYe/knock-rs](https://github.com/TimothyYe/knock-rs) | Rust | ~2–4 MiB | 1.2 MiB tar.gz | Official `aarch64-unknown-linux-musl.tar.gz` (`v0.1.3`) | Rust port-knocking client/server. If you prefer an Alpine package, `v3.25/main` has C `knock` (`0.1 MiB`) and `v3.25/community` has `fwknop` (`0.1 MiB`, Single Packet Authorization). |
| **tinyproxy** *(C bonus)* | [tinyproxy/tinyproxy](https://github.com/tinyproxy/tinyproxy) | C | ~2–4 MiB | 0.1 MiB inst | `v3.25/main` (`tinyproxy`, `1.11.3-r0`) | Not Rust/Go, but worth knowing: 100 KiB HTTP/HTTPS forward proxy when `gost` or `caddy` is overkill. |

---

### 1.3 Native Router-Level Hardening (0 MiB Extra RAM)

The AOT5222ZY runs OpenWrt `22.03` with `iptables` / `ip6tables` in the host kernel. Persist these rules by placing them in `/etc/rc.local` (backed by the persistent `ubi0:ubi_Config` overlay) or a hook script invoked on boot.

#### 1. Force All LAN DNS Through AdGuard Home (Port 53 Hijack + DoT/DoH Block)
IoT devices (TVs, smart plugs, Chromecast) frequently hardcode `8.8.8.8` or `1.1.1.1` to bypass DHCP-assigned DNS. Redirect all LAN TCP/UDP port 53 traffic to the router's local DNS (`192.168.1.1:53`) and block outbound DoT (`853`) so devices cannot slip past AdGuard Home:

```sh
LAN_IF="br0"          # verify with `ip link` (commonly br0 or br-lan)
ROUTER_IP="192.168.1.1"

# Redirect all LAN IPv4 DNS (UDP/TCP 53) not already destined for the router
iptables -t nat -A PREROUTING -i "$LAN_IF" ! -s "$ROUTER_IP" ! -d "$ROUTER_IP" -p udp --dport 53 -j DNAT --to-destination "${ROUTER_IP}:53"
iptables -t nat -A PREROUTING -i "$LAN_IF" ! -s "$ROUTER_IP" ! -d "$ROUTER_IP" -p tcp --dport 53 -j DNAT --to-destination "${ROUTER_IP}:53"

# Masquerade redirected replies so clients see responses from the IP they queried
iptables -t nat -A POSTROUTING -o "$LAN_IF" -d "$ROUTER_IP" -p udp --dport 53 -j MASQUERADE
iptables -t nat -A POSTROUTING -o "$LAN_IF" -d "$ROUTER_IP" -p tcp --dport 53 -j MASQUERADE

# Block outbound DNS-over-TLS (port 853) from LAN clients
iptables -A FORWARD -i "$LAN_IF" -p tcp --dport 853 -j REJECT --reject-with tcp-reset
iptables -A FORWARD -i "$LAN_IF" -p udp --dport 853 -j REJECT

# Block IPv6 DNS bypasses (or redirect if using ip6tables NAT)
ip6tables -A FORWARD -i "$LAN_IF" -p udp --dport 53 -j REJECT
ip6tables -A FORWARD -i "$LAN_IF" -p tcp --dport 53 -j REJECT
ip6tables -A FORWARD -i "$LAN_IF" -p tcp --dport 853 -j REJECT --reject-with tcp-reset
```

To also block devices from using public DoH endpoints (`443`), enable a DoH-domain blocklist inside AdGuard Home (such as `oisd` or `hagezi/dns-blocklists` DoH/VPN/Proxy bypass list) and optionally block known bootstrap IPs (`8.8.8.8`, `8.8.4.4`, `1.1.1.1`, `1.0.0.1`, `9.9.9.9`) on TCP/UDP 443 in `FORWARD`.

#### 2. SSH Brute-Force Rate-Limiting & Access Scope
Keep SSH bound to LAN (`br0`) and Tailscale only; never expose router SSH directly to WAN (`ppp111` / `nas0_100`). Add a kernel-level connection rate limit for defense in depth:

```sh
# Allow max 4 new SSH connections per source IP per 60 seconds
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -m recent --set --name SSH_LIMIT
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 60 --hitcount 5 --name SSH_LIMIT -j DROP
```

If `xt_recent` is not compiled into your kernel build, use `hashlimit` instead:
```sh
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -m hashlimit \
  --hashlimit-above 4/min --hashlimit-burst 4 --hashlimit-mode srcip --hashlimit-name ssh_rl -j DROP
```

#### 3. IPv6, UPnP, WPS & SIP-ALG Hardening
- **IPv6 inbound firewall:** Verify `ip6tables -L FORWARD -v` defaults to `DROP` for unsolicited WAN-to-LAN traffic while allowing `RELATED,ESTABLISHED` and required ICMPv6 types (`1, 2, 3, 4, 128, 129`). Because IPv6 has no NAT, a permissive `FORWARD` chain exposes every LAN device directly to the internet.
- **Disable UPnP / NAT-PMP:** Disable UPnP in the unlocked Zyxel Web UI (`Network Setting -> Home Networking -> UPnP`) or stop `miniupnpd` so compromised LAN devices cannot silently open WAN ports.
- **Disable WPS:** Turn off WPS on both 2.4 GHz and 5 GHz radios in the Zyxel Wi-Fi settings; WPS PIN brute-force attacks remain an unnecessary attack surface.
- **Disable SIP-ALG:** In the Zyxel Web UI (`Network Setting -> NAT -> ALG`), disable SIP-ALG (and H.323/PPTP ALG if unused), or unload `nf_nat_sip` / `nf_conntrack_sip` if loaded as modules. SIP-ALG frequently corrupts modern VoIP/WebRTC headers and exposes NAT pinholes.

---

## 2. Ultra-Small Rust & Go Utility Backends (<25 MiB RAM)

### 2.1 Monitoring & Alerting

| Tool | Repo | Lang | Typical RAM | Binary / Installed Size | Alpine 3.25 `apk` / `aarch64` Static Binary | Role & Router Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Beszel Agent** | [henrygd/beszel](https://github.com/henrygd/beszel) | Go | ~8–15 MiB | 10.7 MiB inst / 3.9 MiB tar.gz | `v3.25/community` (`beszel-agent`, `0.21.2-r1`) + official `beszel-agent_linux_arm64.tar.gz` | Ultra-lightweight CPU, RAM, disk, temperature, and network telemetry agent. The full **Beszel Hub** (`beszel`, 33.5 MiB inst, ~18–28 MiB RAM) is also in `v3.25/community` and runs directly on the router if you want a self-contained monitoring UI. |
| **Gatus** | [TwiN/gatus](https://github.com/TwiN/gatus) | Go | ~15–22 MiB | ~18 MiB (self-built) | No prebuilt arm64 GitHub asset or Alpine apk; cross-compile with `CGO_ENABLED=0 GOARCH=arm64 go build` | Automated HTTP/TCP/ICMP/DNS health dashboard with SQLite storage and Slack/Discord/ntfy/Gotify alerts. Great for monitoring your ISP link and LAN services from the router. |
| **ntfy** | [binwiederhier/ntfy](https://github.com/binwiederhier/ntfy) | Go | ~15–25 MiB | 69.6 MiB inst / 30.0 MiB tar.gz | `v3.25/community` (`ntfy`, `2.38.2-r0`) + official `ntfy_*_linux_arm64.tar.gz` | HTTP pub-sub push notifications (`curl -d "alert" router/topic`) with Android/iOS apps. Binary is large for internal UBIFS; store on USB 3.0 if `/tmp/app` is tight. |
| **Gotify** | [gotify/server](https://github.com/gotify/server) | Go | ~12–20 MiB | 41.5 MiB inst / 14.5 MiB zip | `v3.25/community` (`gotify`, `3.1.1-r1`) + official `gotify-linux-arm64.zip` (`v3.2.0`) | Simple self-hosted WebSocket push notification server with a clean web UI and SQLite backend. Smaller on disk than `ntfy` and ideal as an alert sink for WatchYourLAN and router scripts. |
| **node_exporter** | [prometheus/node_exporter](https://github.com/prometheus/node_exporter) | Go | ~10–16 MiB | 17.5 MiB inst / 11.5 MiB tar.gz | `v3.25/community` (`prometheus-node-exporter`, `1.13.1-r0`) + official `linux-arm64.tar.gz` | Standard Prometheus hardware/OS metrics exporter. Disable unused collectors (`--no-collector.zfs --no-collector.btrfs`) to keep CPU/RAM near ~10 MiB. |

---

### 2.2 Personal Productivity, File Sharing & Dev Tools

| Tool | Repo | Lang | Typical RAM | Binary / Installed Size | Alpine 3.25 `apk` / `aarch64` Static Binary | Role & Router Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Vaultwarden** | [dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden) | Rust | ~12–22 MiB | 19.0 MiB inst (server only) | `v3.25/community` (`vaultwarden`, `1.37.5-r0`) | Bitwarden-compatible password manager backed by SQLite. **Storage warning:** `vaultwarden-web-vault` is **162.0 MiB installed** and will overflow `/tmp/app`. Run headless (`WEB_VAULT_ENABLED=false`) for browser/mobile clients, or place `web-vault` on a USB 3.0 drive. |
| **Atuin Server** | [atuinsh/atuin](https://github.com/atuinsh/atuin) | Rust | ~10–18 MiB | 6.0 MiB inst / 7.6 MiB tar.gz | `v3.25/community` (`atuin-server`, `18.23.0-r0`) + official `atuin-server-aarch64-unknown-linux-musl.tar.gz` (`v18.26.0`) | Encrypted shell history sync server. Recent `atuin-server` versions include native **SQLite** support, removing the old PostgreSQL requirement and making it viable on a 512 MiB router. |
| **dufs** | [sigoden/dufs](https://github.com/sigoden/dufs) | Rust | ~4–10 MiB | 3.3 MiB inst / 1.8 MiB tar.gz | `v3.25/community` (`dufs`, `0.47.0-r0`) + official `aarch64-unknown-linux-musl.tar.gz` | Fast static file server with drag-and-drop upload, search, auth, zip downloads, and WebDAV. Best ultra-lightweight PairDrop/local file-sharing replacement for a USB 3.0 drive. |
| **miniserve** | [svenstaro/miniserve](https://github.com/svenstaro/miniserve) | Rust | ~5–10 MiB | 6.5 MiB inst / 2.1 MiB static | `v3.25/community` (`miniserve`, `0.35.0-r0`) + official `aarch64-unknown-linux-musl` binary | Single-binary HTTP file share with QR codes, upload support, and basic auth. Ideal for quick phone-to-laptop LAN drops without Node.js/WebRTC overhead. |
| **FileBrowser Quantum** | [gtsteffaniak/filebrowser](https://github.com/gtsteffaniak/filebrowser) | Go | ~15–25 MiB | 26.2 MiB static | Official `linux-arm64-filebrowser` (`v2.1.0-stable`) | Active fork of the now-archived `filebrowser/filebrowser`. Full web file manager for USB 3.0 storage. Put the binary on USB if internal flash is tight. |
| **rustypaste** | [orhun/rustypaste](https://github.com/orhun/rustypaste) | Rust | ~4–10 MiB | 5.5 MiB inst | `v3.25/community` (`rustypaste`, `0.18.2-r0`) | Minimalist CLI/HTTP file upload and pastebin server with expiring links and token auth. |
| **MicroBin** | [szabodanika/microbin](https://github.com/szabodanika/microbin) | Rust | ~8–15 MiB | 6.3 MiB tar.gz | Official `aarch64-unknown-linux-musl.tar.gz` (`v2.1.0`) | Self-hosted pastebin, file uploader, QR generator, and URL shortener with an embedded web UI and optional SQLite storage. |
| **Wakapi** | [muety/wakapi](https://github.com/muety/wakapi) | Go | ~18–25 MiB | 13.8 MiB zip | Official `wakapi_linux_arm64.zip` (`2.19.0`) | WakaTime-compatible coding time tracker. Runs on SQLite with a single binary and low idle RAM. |
| **Shiori** | [go-shiori/shiori](https://github.com/go-shiori/shiori) | Go | ~15–22 MiB | 12.0 MiB tar.gz | Official `shiori_Linux_aarch64_1.8.0.tar.gz` | Bookmark manager with offline readable article archiving and SQLite backend (a much lighter Go alternative to Python/Django `linkding`). |
| **PocketBase** *(archived)* | [pocketbase/pocketbase](https://github.com/pocketbase/pocketbase) | Go | ~15–22 MiB | 11.3 MiB zip | Official `pocketbase_0.40.6_linux_arm64.zip` | Embedded SQLite + realtime subscriptions + auth + admin UI in one binary. Note: upstream repo is archived at `v0.40.6`, though the binary remains self-contained and stable for personal tools. |
| **Soft Serve** *(archived)* / **cgit** | [charmbracelet/soft-serve](https://github.com/charmbracelet/soft-serve) | Go | ~18–25 MiB | 9.9 MiB tar.gz | Official `soft-serve_0.12.4_Linux_arm64.tar.gz` | SSH-first TUI Git server (upstream archived at `v0.12.4`). For an actively maintained Alpine Git web UI that fits in flash, use `cgit` (`v3.25/main`, `2.5 MiB` inst) or static generator `stagit` (`v3.25/community`, `0.1 MiB` inst). |

**Why skip Gitea / Forgejo on internal flash:**
- **Gitea** (`v3.25/community`, **144.9 MiB** installed) and **Forgejo** (`v3.25/community`, **106.2 MiB** installed) consume almost all of `/tmp/app` by themselves and typically use **80–150+ MiB RAM** at idle, leaving little headroom on a 512 MiB router. Only consider Forgejo if you mount a USB 3.0 drive with swap enabled.

---

## 3. Practical RAM & Storage Budget

With OpenWrt + Wi-Fi 6 + GPON running, you have roughly **180–200 MiB RAM free** and **146 MiB free** on `/tmp/app` (unless expanded via USB 3.0).

### Sample ~65–85 MiB Router Stack (Fits Comfortably Alongside AdGuard Home + Tailscale)
1. **Native `iptables` DNS hijack + SSH rate-limit + UPnP/WPS/SIP-ALG off**: `0 MiB RAM`, `0 MiB disk`
2. **reaction** (`edge/testing`, Rust): `~6 MiB RAM`, `4.8 MiB disk`
3. **beszel-agent** (`v3.25/community`, Go): `~10 MiB RAM`, `10.7 MiB disk`
4. **dufs** (`v3.25/community`, Rust): `~6 MiB RAM`, `3.3 MiB disk`
5. **vaultwarden** headless (`v3.25/community`, Rust): `~15 MiB RAM`, `19.0 MiB disk`
6. **atuin-server** SQLite (`v3.25/community`, Rust): `~12 MiB RAM`, `6.0 MiB disk`
7. **Gotify** or **WatchYourLAN** (Go, with `GOMEMLIMIT=20MiB`): `~16 MiB RAM`, `~15–41 MiB disk`

**Total:** ~65 MiB RAM and ~58–85 MiB disk, leaving >110 MiB RAM free for page cache, AdGuard Home, and Tailscale.

### Installing `edge/testing` Packages Safely in Alpine 3.25
Pin individual packages from `edge/testing` using a tagged repository so you do not upgrade your entire Alpine 3.25 system to `edge`:

```sh
echo "@testing https://dl-cdn.alpinelinux.org/alpine/edge/testing" >> /etc/apk/repositories
apk update
apk add reaction@testing rathole@testing bore@testing
```
