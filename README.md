<p align="center">
  <img src="assets/banner.svg" alt="open-aot5222zy — Full control over your router" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/devices-AOT5222ZY%20%7C%20AOT5221ZY-0f172a?style=flat-square" alt="Supported Devices" />
  <img src="https://img.shields.io/badge/SoC-Realtek%20RTL9607F%20aarch64-2563eb?style=flat-square" alt="SoC" />
  <img src="https://img.shields.io/badge/Rust%20daemon-728%20KiB%20RAM-e11d48?style=flat-square" alt="Rust Daemon RAM" />
  <img src="https://img.shields.io/badge/OS-Alpine%203.25%20(Zero--Flash)-16a34a?style=flat-square" alt="Alpine OS" />
  <img src="https://img.shields.io/badge/license-MIT-475569?style=flat-square" alt="MIT License" />
</p>

# open-aot5222zy — Full control over your router

Open-source unlock, encrypted config editor, backup/restore, ISP debloat, parental control, mobile VoIP landline PBX, and Alpine Linux compute toolkit for legally owned **Airtel Zyxel AOT5222ZY** (`PX5311-R1`) and **AOT5221ZY** (`PX5311-R0`) GPON Wi-Fi 6 routers.

Keep your Airtel fiber internet, Wi-Fi 6, and GPON working untouched while turning your router's **dual-core ARM Cortex-A55 @ 1.2 GHz, 512 MiB RAM, 180 MiB persistent UBIFS partition, and USB 3.0 port** into an open, ultra-low-RAM Linux home server and VoIP PBX. No NAND flashing, no brick risk, and no e-waste.

> [!NOTE]
> **Why zero-flash?** Reverse-engineering the `AOT5222ZY` flash layout proved that `mtd0` enforces TF-A RSA-2048 Secure Boot + AES-256 encrypted U-Boot/zboot + `dm-crypt` & `dm-verity` on `/`, and upstream OpenWrt (`v25.12.6`) has no drivers for `rtl9607f`. Running **Alpine Linux 3.25 `aarch64`** on the writable 180 MiB UBIFS `/tmp/app` partition + our **709 KiB static Rust daemon (`728 KiB` RAM)** gives you full Linux freedom while keeping Realtek's hardware GPON, Wi-Fi 6, and 3x 800 MHz Packet Engines running at full line rate.

---

## Screenshots

### HomeGuard v2 — Router Control Center, Parental Control, Dynamic Service Dock & LAN Drop (`:8080`)
<p align="center">
  <img src="assets/homeguard-v2.png" alt="HomeGuard v2 — Router Control Center, Parental Control and LAN Drop" width="100%" />
</p>

### Landline on Your Phone — 1-Scan Linphone QR Setup & Live Airtel VoIP PBX (`:8080/phone`)
<p align="center">
  <img src="assets/phone-setup.png" alt="Landline on Your Phone — 1-Scan Linphone QR Setup" width="100%" />
</p>

### Airtel ISP Uptime & Latency Logger (`:8086`)
<p align="center">
  <img src="assets/isp-logger.png" alt="Airtel ISP Uptime and Latency Logger" width="100%" />
</p>

---

## System Architecture

```mermaid
flowchart TB
    subgraph WAN["Airtel Fiber Optical WAN (SC/APC)"]
        GPON["GPON VLAN 100 · ppp111 (Internet)"]
        IMS["VoIP VLAN 660 · nas0_660 (mu.ims.airtel.in)"]
    end

    subgraph ROUTER["Airtel Zyxel AOT5222ZY · Realtek RTL9607F · 2x Cortex-A55 · 512 MiB RAM"]
        subgraph STOCK["Stock Linux 5.10.138 (Untouched Secure Boot)"]
            HW["Realtek ca_ne / fc_mgr (3x 800 MHz Packet Engines) + Wi-Fi 6 (wlan0/wlan1)"]
            ETC["Writable /etc UBIFS Overlay (rc.local, dnsmasq, Airtel sinkhole)"]
        end

        subgraph ALPINE["Persistent /tmp/app (180 MiB UBIFS + USB 3.0) · Alpine Linux 3.25 aarch64"]
            RUST["open-aot-daemon (Rust · 728 KiB RAM)\n:8080 HomeGuard v2 · /phone · LAN Drop\n:8086 ISP Uptime & Ping Logger"]
            AGH["AdGuard Home (Go · GOMEMLIMIT=36M)\n:3000 UI · :5353 DNS (220k HaGeZi Pro + Cloudflare DoH)"]
            AST["Asterisk 22 PBX (20 MiB RAM)\n:5068 TCP/UDP LAN SIP · Multi-Device Ring + Busy Lock"]
            DUFS["dufs (Rust · 3 MiB) :3923 Local Cloud & WebDAV"]
            MB["MicroBin (Rust · 7 MiB) :8082 LAN Pastebin"]
            GOT["Gotify (Go · 19 MiB) :8085 Push Alerts"]
        end
    end

    subgraph LAN["Home Wi-Fi 6 & Gigabit LAN (br0 · 192.168.1.0/24)"]
        PHONES["iPhone & Android (Linphone 1-Scan QR + Battery Heartbeat)"]
        COMPUTERS["macOS, Windows & Android TV (Browser Dashboard + LAN Drop)"]
    end

    GPON --> HW
    IMS --> AST
    HW --> LAN
    LAN -->|"Transparent Port 53 Redirect"| AGH
    LAN -->|"HTTP :8080 / :8086 / :3923 / :8082"| RUST
    LAN -->|"SIP :5068 TCP/UDP"| AST
    RUST -->|"Querylog & Per-Client App Blocking"| AGH
    RUST -->|"Hardware Wi-Fi Bytes & Signal (iw)"| HW
```

---

## Key Features

### 1. Rust-First Performance (`rust/open-aot-daemon/`)
Our custom Rust fork replaces two Python 3 servers (`54.5 MiB` combined) with **one 709 KiB static `aarch64-unknown-linux-musl` binary** using **`728 KiB` of RAM** (**75x less memory**):
- **HomeGuard v2 (`:8080`)**: Real Wi-Fi 6 per-device Download/Upload bytes and signal (`dBm`) via `iw` (works even with Realtek `fc_mgr` hardware offload), Private MAC detection + OUI vendor lookup + passive DNS OS fingerprinting, battery % badges, 1-tap **Pause Internet**, 1-tap **Per-Device App Blocker** (`YouTube`, `Instagram`, `TikTok`, `Snapchat`, `Facebook`, `Roblox`, `Netflix`, `Reddit`, `Discord`, `X`), live **Recent Domains** viewer with 1-tap domain blocking, **Bedtime Schedules**, **New-Device Guard** (auto-quarantine unknown MACs), **Wake-on-LAN**, **LED Night Mode**, **CPU Clock selector**, and **Web LAN Drop** (RAM-backed, auto-purges in 15 min).
- **Dynamic Service Dock (`services.json`)**: Add, edit, or remove LAN service shortcuts straight from the Admin UI — **no recompiling the Rust binary** whenever you add a new service.
- **Light & Dark Mode Toggle**: Instant theme switch persisted in `localStorage` across HomeGuard, `/phone`, and the ISP Logger.
- **ISP Uptime & Latency Logger (`:8086`)**: 24/7 ping/outage monitor with a pure-SVG latency chart and optional Gotify alerts.

### 2. Mobile Calling — Airtel Landline on Your Phone (`/phone`)
Make and receive real HD calls using your Airtel Fiber landline number directly from your **iPhone, Android, macOS, or Windows** device — no physical RJ-11 handset required:
- **Asterisk 22 PBX** registers directly to Airtel IMS (`mu.ims.airtel.in`) over the router's VoIP VLAN (`nas0_660`) and listens on **LAN port `5068` (TCP + UDP)** to cleanly bypass Zyxel's kernel SIP ALG on port `5060`.
- **1-Scan QR Code Setup**: Open `http://192.168.1.1:8080/phone`, open **Linphone** on your phone -> **Fetch Remote Configuration** -> **QR Code** -> scan once and start calling.
- **Multi-Device & Busy-Line Protection**: Single-device clean registration (`max_contacts=1`, `remove_existing=yes`) or multi-device ring; outgoing calls automatically normalize 10-digit Indian numbers (`98XXXXXXXX` -> `098XXXXXXXX`) and return `Busy` if the trunk is in use.
- **P1 Real-Time QoS & Zero-Drop Stack (Auto-Applied on Boot)**:
  - **Real-time CPU & OOM Immunity**: Asterisk runs at `SCHED_FIFO 10` (`nice -15`) with `oom_score_adj=-1000` so calls are never preempted or OOM-killed.
  - **Wi-Fi 6 WMM `AC_VO` Hardware Priority**: `pjsip.conf` (`tos_audio=ef`, `cos_audio=5`, `tos=cs3`, `cos=3`) + `iptables -t mangle VOIP_P1` mark RTP (`10000:10200`) as DSCP `46` (`EF`) and SIP (`5068`) as DSCP `24` (`CS3`).
  - **Zero Transcoding & Keep-Alives**: Locked to `alaw,ulaw` (G.711) on both legs (`strictrtp=no`, `rtp_keepalive=15`, `rtp_timeout=60`, `auth_rejection_permanent=no`) + tuned Linux UDP socket buffers (`rmem_default`/`wmem_default=256 KiB`).
  - **Mobile Client Checklist** (also shown directly on `http://192.168.1.1:8080/phone`): TCP `5068`, Battery `Unrestricted`, IPv6 `Off`, ICE/STUN `Off`, codecs `PCMA`/`PCMU` only.

> [!TIP]
> Prefer another SIP app (Zoiper, MicroSIP, Groundwire)? Use the manual credentials displayed on `http://192.168.1.1:8080/phone` (`192.168.1.1:5068`, TCP/UDP, STUN off). See [docs/VOIP_CALLING.md](docs/VOIP_CALLING.md) for full IMS technical details.

### 3. Encrypted Zyxel TR-069 Config Payload Tools
Full support for the original Zyxel AES-256-CBC (`Salted__`, MD5 EVP) `romfile.cfg` workflow — download, decrypt to editable TR-069 XML, modify any of the 4,000+ router parameters offline, re-encrypt, and upload:

```bash
./open-aot cfg-download -o romfile.cfg
./open-aot cfg-decrypt -i romfile.cfg -o config.xml
./open-aot cfg-encrypt -i config.xml -o modified.cfg
./open-aot cfg-upload -i modified.cfg
```

---

## Hardware Verified on AOT5222ZY (`PX5311-R1`)

| Component | Verified Specification |
| :--- | :--- |
| **SoC / CPU** | Realtek `RTL9607F` (Cortina Taurus) · 2x ARM Cortex-A55 @ 1.20 GHz + 3x 800 MHz Packet Engines |
| **RAM / Flash** | 512 MiB DDR (`465 MiB` usable, **`156+ MiB` free** with full Rust stack + Asterisk + AdGuard) · 512 MiB Micron SPI-NAND |
| **Wi-Fi 6** | 5 GHz Realtek `10EC:C852` (80 MHz) + 2.4 GHz Realtek `10EC:0192` (PCIe Gen2 x1, multi-VAP) |
| **Ports** | 1x GPON SC/APC · 4x GbE LAN · **1x USB 3.0 Host** (`ext4`/`exFAT`/`FAT32`/`swap`) · 1x RJ-11 FXS · 2x internal UART |

---

## Quick Start

```bash
git clone https://github.com/anxkhn/open-aot5222zy.git
cd open-aot5222zy

# 1. Save router credentials to gitignored .env
./open-aot init

# 2. Take a full read-only backup FIRST (config + /etc + /config + MTD calibration)
./open-aot backup --full-mtd

# 3. Enable superadmin (UserLevel=0) & LAN SSH (reboots router once)
./open-aot unlock-ssh

# 4. Unlock hidden Zyxel Web UI pages permanently across reboots
./open-aot unlock-ui

# 5. Debloat Airtel remote management (TR-069, Nokia Corteca TR-369, MQTT)
./open-aot debloat

# 6. Install persistent Alpine Linux 3.25 aarch64 OS on /tmp/app/alpine
./open-aot install-os

# 7. Launch AdGuard Pro, HomeGuard, Cloud, MicroBin, and Gotify
./open-aot addon adguard install && ./open-aot addon adguard start
./open-aot addon dashboard install
./open-aot addon microbin install
./open-aot addon gotify install
```

<details>
<summary><b>Complete CLI & Addon Reference</b></summary>

### Core Commands
| Command | Description |
| :--- | :--- |
| `./open-aot init` | Save router IP, username, password, and SSH port to local `.env` (gitignored) |
| `./open-aot backup [--full-mtd]` | Read-only backup of `romfile.cfg`, decrypted XML, `/etc`, `/config`, `kernel_config.gz`, and optional MTD dumps |
| `./open-aot unlock-ssh` | Back up config, patch `UserLevel=0` + LAN SSH, re-encrypt, and restore |
| `./open-aot unlock-ui` | Set `X_5067F0_DebugVersionFlag=1` via `ccctest` and persist in `/etc/rc.local` |
| `./open-aot debloat [--disable-cwmp]` | Sinkhole Airtel TR-069, Nokia Corteca TR-369, and MQTT domains in `/etc/dnsmasq.conf` |
| `./open-aot install-os` / `update` / `prune` | Install, upgrade (`apk upgrade`), or prune caches on Alpine Linux 3.25 |
| `./open-aot toggles` / `toggle <name> <val>` | Inspect or toggle `debug-ui`, `airtel-sinkhole`, `cwmp`, `telnet-lan`, `ftp-lan`, `cpu-freq` |
| `./open-aot voip-bridge` | Enable 0-MiB `br0 <-> nas0_660` VoIP VLAN routing & DNS rewrite |
| `./open-aot ssh` / `pi` | Interactive SSH shell on OpenWrt host or Alpine Linux |
| `./open-aot restore [--wipe-app] [--config file.cfg]` | Clean rollback of hooks/addons and optional encrypted backup restore |

### Building the Rust Daemon (`rust/open-aot-daemon`)
```bash
cd rust/open-aot-daemon
rustup target add aarch64-unknown-linux-musl
cargo test
cargo build --release --target aarch64-unknown-linux-musl
# Output: target/aarch64-unknown-linux-musl/release/open-aot-daemon (~709 KiB static ELF)
```

</details>

---

## Companion Battery Reporters (`companions/`)

Zero-bloat reporters that post `{"name", "platform", "battery", "charging"}` to `http://192.168.1.1:8080/api/heartbeat`:
- **macOS**: `companions/macos/heartbeat.sh` (`pmset -g batt`)
- **Windows**: `companions/windows/heartbeat.ps1` (`Win32_Battery`)
- **iOS / iPadOS**: 3-action Apple Shortcuts automation (see [companions/README.md](companions/README.md))
- **Android / Android TV**: MacroDroid / Tasker / Termux HTTP POST

---

## Deep-Dive Documentation

- [docs/HARDWARE.md](docs/HARDWARE.md) — SoC, clocks, Wi-Fi 6 PCIe radios, USB 3.0, and complete MTD/UBI partition map
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — TF-A RSA-2048 Secure Boot, `dm-crypt`/`dm-verity`, kernel 5.10.138 module loading, and Airtel TR-069/TR-369 analysis
- [docs/VOIP_CALLING.md](docs/VOIP_CALLING.md) — Airtel IMS/VoIP VLAN (`nas0_660`) & Asterisk 22 / Linphone setup
- [docs/LIGHTWEIGHT_APPS.md](docs/LIGHTWEIGHT_APPS.md) — Verified low-RAM Immich alternatives & tiny Rust/Go apps for Alpine 3.25 `aarch64`
- [docs/SECURITY_AND_TINY_APPS.md](docs/SECURITY_AND_TINY_APPS.md) — Router security hardening & tiny Rust/Go security/monitoring binaries
- [docs/QOL_AND_LOCALSEND.md](docs/QOL_AND_LOCALSEND.md) — Web LocalSend alternatives & top OpenWrt/ARM64 QoL tools

---

## Credits & Upstream Projects

- **[ankurpandeyvns](https://gist.github.com/ankurpandeyvns/0f72eb73f5724f83b9ceebe079162505)** — Original Zyxel TR-069 AES-256-CBC backup/restore script and XML configuration analysis.
- **[sanidhyy/unlock-airtel-router](https://github.com/sanidhyy/unlock-airtel-router)** — AOT5221ZY / AOT5222ZY SSH unlock workflow and persistent `X_5067F0_DebugVersionFlag` UI unlock via `ccctest`.
- **[SiddharthDotNet/aot5221zy-unlock-cli](https://github.com/SiddharthDotNet/aot5221zy-unlock-cli)** & **[REGEN-HALOGEN/Airtel-Fiber-Zyxel-AOT5221ZY-router-Reverse-Engineering](https://github.com/REGEN-HALOGEN/Airtel-Fiber-Zyxel-AOT5221ZY-router-Reverse-Engineering)** — Community documentation of the Zyxel `PX5311` / `ccc_be` / RDM internals.
- **[darsaliq00/doorman](https://github.com/darsaliq00/doorman)** — Design inspiration for HomeGuard v2's bedtime schedules, new-device quarantine, Wake-on-LAN, LED night mode, and ISP connection monitoring.
- **Integrated & Referenced Open-Source Projects**: [Alpine Linux](https://alpinelinux.org/), [OpenWrt](https://openwrt.org/), [Asterisk](https://www.asterisk.org/), [Linphone](https://www.linphone.org/), [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome), [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists), [badmojr/1Hosts](https://github.com/badmojr/1Hosts), [sigoden/dufs](https://github.com/sigoden/dufs), [9001/copyparty](https://github.com/9001/copyparty), [szabodanika/microbin](https://github.com/szabodanika/microbin), [Gotify](https://github.com/gotify/server), and [Tailscale](https://github.com/tailscale/tailscale).

> [!WARNING]
> Use this toolkit only on hardware you legally own or have explicit permission to administer. Never commit `.env`, `backups/`, decrypted `.xml` configs, or raw `pon_info`/`mrd` dumps to a public repository. Licensed under the [MIT License](LICENSE).
