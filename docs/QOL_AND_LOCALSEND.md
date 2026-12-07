# LAN File-Sharing (Web LocalSend / AirDrop Alternatives) & High-Impact Router QoL Tools

Target hardware and runtime (see [HARDWARE.md](./HARDWARE.md), [LIGHTWEIGHT_APPS.md](./LIGHTWEIGHT_APPS.md), and [SECURITY_AND_TINY_APPS.md](./SECURITY_AND_TINY_APPS.md)):

- **Platform:** Airtel Zyxel AOT5222ZY (`RTL9607F`, 2x Cortex-A55 @ 1.20 GHz, `aarch64`), 512 MiB RAM (~180-230 MiB free at idle), 180 MiB internal UBIFS (`/tmp/app`, ~146 MiB free) + optional USB 3.0 storage.
- **Userspace:** OpenWrt 22.03 host + Alpine Linux 3.25 `aarch64` chroot (musl, OpenRC, **no Docker**).
- **Goal:** Self-hosted LAN file sharing under **30 MiB RAM** that works from any browser (macOS, Windows, iOS, Android, and Android TV), plus the highest-impact community QoL tools for a 512 MiB ARM64 router.

---

## 1. Web-Based LocalSend / AirDrop Alternatives (<30 MiB RAM, No Docker)

### The Android TV and LAN HTTPS Constraint

True browser-to-browser P2P tools (PairDrop, Snapdrop, LocalSend Web) rely on **WebRTC DataChannels**, which modern browsers restrict to **HTTPS secure contexts** on non-localhost LAN URLs. Android TV browsers (TV Bro, Downloader, JioPages, sideloaded Chrome) also handle WebRTC, drag-and-drop, and self-signed TLS certificates poorly.

Because of that, pick your tool based on which clients matter most:

- **Universal browser drop (works on macOS, Windows, iOS, Android, and Android TV over plain LAN HTTP):** Run a tiny Rust/Go HTTP drop server (`dufs`, `miniserve`, `MicroBin`, or `Gokapi`) backed by `/tmp` (for small transfers) or USB 3.0 (for large files).
- **True zero-disk P2P AirDrop UX (phones + laptops, HTTPS required):** Self-host **LocalSend Web** (static HTML/JS) paired with the official **LocalSend Rust signaling server** (~6-10 MiB RAM total).

### Recommended Tools (<30 MiB RAM)

| Tool | Repo | Lang | Idle RAM | Binary / Size (`arm64`) | Android TV Browser | Install (Alpine 3.25 / Static) | Best Use Case |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **dufs** | [sigoden/dufs](https://github.com/sigoden/dufs) | Rust | ~4-8 MiB | 3.3 MiB (`apk`) / 1.8 MiB tar.gz | Excellent (plain HTTP) | `apk add dufs` (`v3.25/community`) | **Best overall LAN drop.** Upload, download, search, zip folders, basic auth, and WebDAV at `http://router:5000`. |
| **miniserve** | [svenstaro/miniserve](https://github.com/svenstaro/miniserve) | Rust | ~4-8 MiB | 6.5 MiB (`apk`) / 2.1 MiB static | Excellent (plain HTTP + QR) | `apk add miniserve` (`v3.25/community`) | Fastest phone/TV drop with built-in QR codes (`--qrcode`) and upload directory (`-u`). |
| **MicroBin** | [szabodanika/microbin](https://github.com/szabodanika/microbin) | Rust | ~8-15 MiB | 6.3 MiB `musl` tar.gz | Excellent (short URL + QR) | Official `aarch64-unknown-linux-musl` tarball | Best for sending **text, URLs, APKs, and files** to Android TV using short readable codes and QR links. |
| **Gokapi** | [Forceu/Gokapi](https://github.com/Forceu/Gokapi) | Go | ~15-25 MiB | 14.7 MiB `linux-arm64.zip` | Good (plain HTTP links) | Official `gokapi-*_linux-arm64.zip` (SQLite, no Redis) | Self-hosted Firefox Send replacement with expiring links, download limits, and password protection. Set `GOMEMLIMIT=24MiB`. |
| **LocalSend Web + Rust Signaling** | [localsend/web](https://github.com/localsend/web) + [localsend/localsend](https://github.com/localsend/localsend) (`server/`) | Rust (`axum`) + Static Nuxt | ~6-10 MiB | ~5 MiB Rust bin + static `dist/` | Poor (needs HTTPS + WebRTC) | Build `dist/` on a PC (`SIGNALING_URL=... pnpm run generate`), serve via `nginx`/`darkhttpd`, cross-compile `server/` for `aarch64-unknown-linux-musl`. | **Only true AirDrop/LocalSend P2P option under 30 MiB RAM.** Interoperates with native LocalSend apps and browsers without Node.js. |
| **goshs** | [goshs-labs/goshs](https://github.com/goshs-labs/goshs) | Go | ~10-18 MiB | Single `linux_arm64.tar.gz` | Good (plain HTTP) | Official `goshs_*_linux_arm64.tar.gz` | Single-binary HTTP/WebDAV drop with clipboard sharing, upload UI, and built-in TLS. |

### Popular Alternatives Audited (Why Most Miss the <30 MiB Target)

| Tool | Repo | Stack | Idle RAM | Verdict on 512 MiB Router (No Docker) |
| :--- | :--- | :--- | :--- | :--- |
| **PairDrop** | [schlagmichdoch/PairDrop](https://github.com/schlagmichdoch/PairDrop) | Node.js (`express` + `ws`, 5 deps) | ~35-55 MiB | **Borderline / over 30 MiB.** Best active Snapdrop fork and runs directly via `node server/index.js` without Docker or a DB, but Node.js runtime + `node_modules` uses ~70-85 MiB disk and >35 MiB RSS. Still needs LAN HTTPS for WebRTC and is flaky on Android TV browsers. |
| **Snapdrop** | [SnapDrop/snapdrop](https://github.com/SnapDrop/snapdrop) | Node.js | ~35-55 MiB | **Skip.** Effectively unmaintained since Feb 2025; superseded by PairDrop with the same Node.js footprint. |
| **FilePizza** | [kern/filepizza](https://github.com/kern/filepizza) | TypeScript / Vite SSR (Node.js) | ~70-120+ MiB | **Skip.** v2 is a full Node.js SSR app (optionally paired with Redis + Coturn). |
| **Send** | [timvisee/send](https://github.com/timvisee/send) | Node.js + Redis | ~80-150+ MiB | **Skip.** Requires both Node.js and Redis; use **Gokapi** for the same expiring-link workflow in one Go binary. |
| **Pingvin Share** | [stonith404/pingvin-share](https://github.com/stonith404/pingvin-share) | Next.js + NestJS | ~120-250 MiB | **Skip.** Upstream repository is **archived** (read-only) and runs two Node.js servers. |
| **chibisafe** | [chibisafe/chibisafe](https://github.com/chibisafe/chibisafe) | TypeScript / Node.js monorepo | ~100-200+ MiB | **Skip.** Too heavy in RAM and disk for a router. |
| **croc** / **sendme** / **qrcp** | [schollz/croc](https://github.com/schollz/croc), [n0-computer/sendme](https://github.com/n0-computer/sendme), [claudiodangelis/qrcp](https://github.com/claudiodangelis/qrcp) | Go / Rust CLI | 0 MiB idle | **CLI-only (not always-on web apps).** Great for ad-hoc terminal transfers (`croc` ships `linux_arm64`, though its `croc-web` build is `amd64`-only; `qrcp` is a one-shot QR HTTP server per command). |

### Practical Recommendation for This Router

1. Run **`dufs`** (`apk add dufs`) on port `5000` pointing at a shared USB 3.0 folder (or `/tmp/drop` for ephemeral RAM-backed transfers):
   ```sh
   dufs /mnt/usb/drop --bind 0.0.0.0 --port 5000 --allow-upload --allow-delete --allow-search --allow-archive
   ```
   Every device on the LAN (including Android TV) opens `http://192.168.1.1:5000` (or `http://drop.lan:5000` via AdGuard Home DNS rewrite) with zero client installs and ~5 MiB RAM.
2. Add **`MicroBin`** if you regularly push text snippets, stream URLs, or APK download links to Android TV via short codes.
3. Only build **`localsend/web` + `localsend/server`** (or run Node.js `PairDrop`) if you specifically want browser-to-browser WebRTC transfers that never touch router storage, and you already have local HTTPS via Caddy or Tailscale.

---

## 2. Top 8 High-Impact QoL Self-Hosted Tools for OpenWrt / 512 MiB ARM64 Routers

These are the highest-value daily-driver services community members run on 512 MiB ARM64 routers. All run natively without Docker.

| # | Tool | Repo | Lang | Typical RAM | Disk / Binary Size | Install (Alpine 3.25 / OpenWrt) | Why People Love It & Router Tuning |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **AdGuard Home** | [AdguardTeam/AdGuardHome](https://github.com/AdguardTeam/AdGuardHome) | Go | ~30-50 MiB | 11.2 MiB `linux_arm64` tar.gz / 33 MiB `apk` | `apk add adguardhome` or static `linux_arm64` binary | Network-wide ad/tracker blocking, encrypted DNS (DoH/DoT/DoQ), per-device parental controls, and local DNS rewrites (`drop.lan`, `home.lan`). Keep 1-2 curated blocklists (such as OISD or HaGeZi Normal) and set `GOMEMLIMIT=48MiB`. |
| 2 | **SmartDNS** | [pymumu/smartdns](https://github.com/pymumu/smartdns) | C | ~5-12 MiB | 5.1 MiB static `smartdns-aarch64` / 8.8 MiB `.ipk` | Official `smartdns-aarch64` binary or OpenWrt `.ipk` | Queries multiple DNS upstreams in parallel and returns the fastest-pinging IP (supports DoH/DoT/DoQ). Use standalone for minimal RAM or as a fast upstream behind AdGuard Home. |
| 3 | **Tailscale** | [tailscale/tailscale](https://github.com/tailscale/tailscale) | Go | ~25-45 MiB | ~28 MiB static `arm64` | `apk add tailscale` or static `arm64` tarball | Zero-config WireGuard mesh VPN and subnet router (`--advertise-routes=192.168.1.0/24`) that punches through ISP CGNAT. **AOT5222ZY note:** If the stock kernel lacks `CONFIG_TUN`, run `tailscaled --tun=userspace-networking --socks5-server=localhost:1055` and set `GOMEMLIMIT=48MiB`. |
| 4 | **Glance** | [glanceapp/glance](https://github.com/glanceapp/glance) | Go | ~15-25 MiB | 5.6 MiB `linux-arm64.tar.gz` | Official `glance-linux-arm64.tar.gz` or `glance@testing` | Clean, single-binary YAML startpage with LAN service bookmarks, RSS feeds, weather, and AdGuard/system widgets. Replaces `gethomepage/homepage` (Next.js/Node.js, ~80-150+ MiB RAM, too heavy here). |
| 5 | **Gotify** or **ntfy** | [gotify/server](https://github.com/gotify/server) / [binwiederhier/ntfy](https://github.com/binwiederhier/ntfy) | Go | ~12-25 MiB | Gotify: 14.5 MiB zip; ntfy: 30 MiB tar.gz (70 MiB `apk`) | `apk add gotify` or `apk add ntfy` (put `ntfy` on USB if `/tmp/app` is tight) | Self-hosted push alerts to your phone (`curl -d "WAN reconnected" ...`) for router reboots, unknown LAN MACs (WatchYourLAN), finished downloads, or backup failures. Pick **Gotify** for smaller flash footprint, **ntfy** for iOS/UnifiedPush support. |
| 6 | **aria2 + AriaNg** | [aria2/aria2](https://github.com/aria2/aria2) + [mayswind/AriaNg](https://github.com/mayswind/AriaNg) | C++ + Static HTML | ~6-15 MiB | `aria2` ~4 MiB `apk` + AriaNg `0.7 MiB` AllInOne zip | `apk add aria2` + serve `AriaNg` single HTML file via `nginx`/`darkhttpd` | Headless multi-connection HTTP/FTP/BitTorrent/Metalink downloader straight to USB 3.0. Queue large ISOs or media from your phone browser and let the router finish overnight at ~5 W. |
| 7 | **MiniDLNA** (ReadyMedia) | Alpine `community` (`minidlna`) | C | ~5-12 MiB | ~1.5 MiB (`apk`) | `apk add minidlna` | Zero-transcoding DLNA/UPnP media server for USB 3.0 drives. Android TV (VLC, Kodi, Nova Video Player) and smart TVs discover and stream 4K MKVs over LAN with almost no router CPU load. |
| 8 | **Mosquitto** + **WoL** (`etherwake` / **UpSnap**) | [eclipse-mosquitto/mosquitto](https://github.com/eclipse-mosquitto/mosquitto), [seriousm4x/UpSnap](https://github.com/seriousm4x/UpSnap) | C / Go | Mosquitto: ~3-8 MiB; `etherwake`: 0 MiB; UpSnap: ~15-22 MiB | Mosquitto: ~1 MiB `apk`; UpSnap: 9.5 MiB `linux_arm64.zip` | `apk add mosquitto etherwake` (or official `UpSnap` static zip) | **Mosquitto** is the standard local MQTT broker for ESPHome/Tasmota/smart-home devices. **Wake-on-LAN** (`etherwake` CLI or **UpSnap** single-binary web UI) lets you wake sleeping home PCs or a NAS remotely over Tailscale. |

*(Optional swap-in: if you prefer a dedicated BitTorrent UI over `aria2`, **`transmission-daemon`** (`apk add transmission-daemon`, C++, ~10-25 MiB RAM) runs well against USB 3.0 with `cache-size-mb: 4` and `peer-limit-global: 60`.)*

---

## 3. Sample Combined QoL + File-Drop Budget (Fits 200 MiB Free RAM)

Running all of these simultaneously leaves ~80-100 MiB free for OpenWrt Wi-Fi 6, GPON offload, and kernel page cache:

| Service | Role | Est. Idle RAM |
| :--- | :--- | :--- |
| **AdGuard Home** (`GOMEMLIMIT=48MiB`) | DNS ad-blocking + `.lan` rewrites | ~35 MiB |
| **Tailscale** (`--tun=userspace-networking`, `GOMEMLIMIT=48MiB`) | Remote access through CGNAT | ~30 MiB |
| **Glance** (`GOMEMLIMIT=24MiB`) | LAN dashboard & feeds | ~18 MiB |
| **Gotify** (`GOMEMLIMIT=20MiB`) | Push notifications | ~14 MiB |
| **dufs** | Universal LAN file drop (incl. Android TV) | ~6 MiB |
| **aria2** + static **AriaNg** (via `darkhttpd`/`nginx`) | USB 3.0 download manager | ~10 MiB |
| **MiniDLNA** + **Mosquitto** | Android TV streaming + MQTT broker | ~10 MiB |
| **Total** | | **~123 MiB** (~80-100 MiB headroom) |
