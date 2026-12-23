<p align="center">
  <img src="assets/banner.svg" alt="OpenWrt+ — Turn your locked ISP router into a 24/7 home server" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/devices-AOT5222ZY%20%7C%20AOT5221ZY-0f172a?style=flat-square" alt="Supported Devices" />
  <img src="https://img.shields.io/badge/core%20daemon-792%20KiB%20RAM-2563eb?style=flat-square" alt="Core Daemon RAM" />
  <img src="https://img.shields.io/badge/free%20RAM-200%2B%20MB-16a34a?style=flat-square" alt="Free RAM" />
  <img src="https://img.shields.io/badge/flash%20risk-zero-e11d48?style=flat-square" alt="Zero Flash" />
  <img src="https://img.shields.io/badge/license-MIT-475569?style=flat-square" alt="MIT License" />
</p>

# OpenWrt+

> **Live website & interactive demo:** [labs.anaskhan.me/openwrt-plus](https://labs.anaskhan.me/openwrt-plus/) · **Launch video (1080p):** [cdn.anaskhan.me/debut/gallery/openwrt-plus.mp4](https://cdn.anaskhan.me/debut/gallery/openwrt-plus.mp4)

Turn a locked ISP fiber router into a 24/7 mini Raspberry Pi and home hub with over 200 MB of free RAM, plug-in services, peer-to-peer file sharing, device controls, smart DNS blocking, and landline calling on your phone. No NAND flashing, no brick risk, and your fiber internet and Wi-Fi 6 stay untouched.

> [!NOTE]
> Built and verified on legally owned **Airtel Zyxel AOT5222ZY** (`PX5311-R1`) and **AOT5221ZY** (`PX5311-R0`) GPON Wi-Fi 6 routers. Everything runs cleanly inside Alpine Linux 3.25 on the writable 180 MB UBIFS app partition alongside a single static Rust daemon using under 1 MB of RAM.

---

## Set Up With Any AI Agent (1-Paste Prompt)

Copy and paste this prompt into OpenCode, Claude Code, Codex, or Cursor while connected to your router Wi-Fi:

```text
Clone https://github.com/anxkhn/openwrt-plus, read AGENTS.md, ask me which features I want (unlock + debloat, HomeGuard dashboard, P2P file drop, smart DNS blocking, or landline calling on my phone), and set up my router safely with a full read-only backup first.
```

---

## Screenshots

### OpenWrt+ Dashboard (`:8080`)
Live connected devices, real Wi-Fi 6 hardware traffic, battery percentages, 1-tap app blocking (YouTube, Instagram, TikTok, and more), bedtime schedules, New-Device Guard, Light/Dark mode, and a configurable service dock.
<p align="center">
  <img src="assets/homeguard-v2.png" alt="OpenWrt+ Dashboard" width="100%" />
</p>

### Peer-to-Peer File Drop & Persistent Vault (`:8080/drop`)
Transfer files directly between laptops, phones, and TVs over local WebRTC with zero router bandwidth, or upload files into the persistent vault to grab later from any device.
<p align="center">
  <img src="assets/drop.png" alt="OpenWrt+ Peer-to-Peer File Drop and Persistent Vault" width="100%" />
</p>

### OpenWrt+ Mobile Companion App (Android APK)
Native Google Phone Material You companion app ([`anxkhn/openwrt-plus-mobile`](https://github.com/anxkhn/openwrt-plus-mobile)) built on `baresip` with 1-scan QR setup, Google Contacts, full-screen lock-screen ringing, 24/7 background guard, and automatic `+91` / international dialing.
- **Direct APK Download (`arm64-v8a`)**: [`openwrt-plus-mobile-v1.3.1-arm64.apk`](https://github.com/anxkhn/openwrt-plus-mobile/releases/latest/download/openwrt-plus-mobile-v1.3.1-arm64.apk)
<p align="center">
  <img src="assets/mobile-app.png" alt="OpenWrt+ Mobile companion app dark keypad, settings, and light keypad" width="100%" />
</p>

### Voice Mode: Landline on Your Phone (`:8080/phone`)
Make and receive unlimited calls on your fiber landline number directly from your phone over Wi-Fi. Scan one QR code in Linphone and dial.
<p align="center">
  <img src="assets/phone-setup.png" alt="OpenWrt+ Landline on Your Phone" width="100%" />
</p>

### ISP Uptime & Latency Logger (`:8086`)
24/7 WAN ping and outage tracking with a pure-SVG latency chart.
<p align="center">
  <img src="assets/isp-logger.png" alt="OpenWrt+ ISP Uptime and Latency Logger" width="100%" />
</p>

---

## Architecture

```mermaid
flowchart TB
    subgraph WAN["Fiber Optical WAN"]
        GPON["Internet WAN (Untouched)"]
        IMS["VoIP VLAN 660 (Landline Trunk)"]
    end

    subgraph ROUTER["OpenWrt+ on ISP Router (512 MB RAM · 200+ MB Free)"]
        HW["Stock Linux 5.10 + Hardware Packet Offload + Wi-Fi 6"]
        subgraph APPS["Persistent /tmp/app (180 MB UBIFS + USB 3.0) · Alpine 3.25"]
            RUST["OpenWrt+ Rust Daemon (< 1 MB RAM)\n:8080 HomeGuard · /drop (WebRTC P2P + Vault) · /phone\n:8086 ISP Uptime Logger"]
            AGH["AdGuard Home (30 MB RAM)\n115k Deduplicated Rules + Cloudflare DoH"]
            AST["Asterisk 22 PBX (20 MB RAM)\nLAN SIP :5068 · Real-Time Voice Priority"]
            DUFS["dufs Local Cloud (3 MB RAM) :3923"]
        end
    end

    subgraph LAN["Home Wi-Fi & LAN (192.168.1.0/24)"]
        DEV["Laptops, Phones, Tablets & Smart TVs"]
    end

    GPON --> HW
    IMS --> AST
    HW --> DEV
    DEV -->|"Transparent DNS"| AGH
    DEV -->|"Dashboard, P2P Signaling & Vault"| RUST
    DEV -->|"Direct WebRTC P2P File Transfer"| DEV
    DEV -->|"Linphone 1-Scan QR"| AST
```

---

## What You Get

- **24/7 Mini Raspberry Pi**: Full Alpine Linux 3.25 (`aarch64`, 28,500+ packages) with over 200 MB of free RAM and USB 3.0 storage support (`ext4`, `exFAT`, `FAT32`, swap). Run Python, Go, Rust, or Node services right on your router.
- **OpenWrt+ Dashboard (`:8080`)**: Real Wi-Fi 6 per-device traffic and signal strength, battery badges from companion reporters (`companions/`), 1-tap Pause Internet, per-device app and domain blocking, bedtime schedules, New-Device Guard, Wake-on-LAN, LED night mode, Light/Dark mode, and dynamic `services.json` (add services without recompiling).
- **Peer-to-Peer File Drop (`:8080/drop`)**: Auto-discovers open devices on Wi-Fi and transfers files directly device-to-device over WebRTC DataChannel with zero router bandwidth, plus a Persistent Drop Vault to upload and come back later.
- **Voice Mode (`:8080/phone`)**: Unlimited landline calling on your phone using your base fiber plan via Asterisk 22 and 1-scan Linphone QR setup, prioritized with real-time scheduling and Wi-Fi WMM voice QoS.
- **Smart DNS Blocking (`:3000`)**: Host-compiled, deduplicated blocklists (`./open-aot blocklist-sync`) covering ads, popups, popular NSFW, and phone/TV telemetry while keeping UPI payments, social media, and torrent sites working.
- **Native ISP DPI Bypass (`zapret` / `tpws`)**: Built-in transparent TLS SNI splitter (`./open-aot addon zapret install`, ~300 KB RAM, zero VPN overhead) that bypasses ISP SNI resets (such as `api.themoviedb.org`) on IPv4 and IPv6 for every device on Wi-Fi without routing your traffic through any third-party proxy.
- **Encrypted Config Payload Tools**: Download, decrypt, edit, re-encrypt, and upload Zyxel TR-069 `romfile.cfg` backups directly from `./open-aot`.

---

## Quick Start

```bash
git clone https://github.com/anxkhn/openwrt-plus.git
cd openwrt-plus

./open-aot init                  # save credentials to gitignored .env
./open-aot backup --full-mtd     # full read-only backup first
./open-aot unlock-ssh            # enable superadmin & LAN SSH
./open-aot unlock-ui             # unlock hidden router Web UI persistently
./open-aot debloat               # sinkhole ISP remote management
./open-aot install-os            # install Alpine Linux 3.25 on /tmp/app
./open-aot blocklist-sync        # compile deduplicated rules on host & upload
```

<details>
<summary><b>CLI Reference, Encrypted Config Tools & Building the Rust Daemon</b></summary>

### Encrypted Config Workflow
```bash
./open-aot cfg-download -o romfile.cfg
./open-aot cfg-decrypt -i romfile.cfg -o config.xml
./open-aot cfg-encrypt -i config.xml -o modified.cfg
./open-aot cfg-upload -i modified.cfg
```

### Addons & Maintenance
```bash
./open-aot status
./open-aot toggles
./open-aot toggle cpu-freq 1200000
./open-aot update
./open-aot prune
./open-aot blocklist-add "List Name" "https://example.com/list.txt" --sync
./open-aot addon zapret install  # install transparent SNI DPI bypass (tpws)
./open-aot restore --wipe-app --config backups/.../romfile-original.cfg
```

### Building the Rust Daemon (`rust/open-aot-daemon`)
```bash
cd rust/open-aot-daemon
rustup target add aarch64-unknown-linux-musl
cargo test
cargo build --release --target aarch64-unknown-linux-musl
```

`./open-aot install-os` installs the daemon's firewall tools. On an existing Alpine install, run `/tmp/app/bin/pi "apk add --no-cache iptables-legacy iptables"` from the router shell to add the firewall extensions used by the device controls.

</details>

---

## Documentation & Credits

- Technical guides: [docs/HARDWARE.md](docs/HARDWARE.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/VOIP_CALLING.md](docs/VOIP_CALLING.md), [docs/LIGHTWEIGHT_APPS.md](docs/LIGHTWEIGHT_APPS.md), [docs/SECURITY_AND_TINY_APPS.md](docs/SECURITY_AND_TINY_APPS.md), [docs/QOL_AND_LOCALSEND.md](docs/QOL_AND_LOCALSEND.md)
- Contributing & AI Agent setup: [CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md), [companions/README.md](companions/README.md)
- Upstream credits: [ankurpandeyvns](https://gist.github.com/ankurpandeyvns/0f72eb73f5724f83b9ceebe079162505), [sanidhyy/unlock-airtel-router](https://github.com/sanidhyy/unlock-airtel-router), [SiddharthDotNet/aot5221zy-unlock-cli](https://github.com/SiddharthDotNet/aot5221zy-unlock-cli), [REGEN-HALOGEN](https://github.com/REGEN-HALOGEN/Airtel-Fiber-Zyxel-AOT5221ZY-router-Reverse-Engineering), [darsaliq00/doorman](https://github.com/darsaliq00/doorman), [PairDrop](https://github.com/schlagmichdoch/PairDrop), [LocalSend](https://github.com/localsend/localsend), [zapret](https://github.com/bol-van/zapret), Alpine Linux, OpenWrt, Asterisk, Linphone, AdGuard Home, OISD, HaGeZi, and dufs.

> [!WARNING]
> Use only on hardware you legally own or have explicit permission to administer. Never commit `.env`, `backups/`, decrypted `.xml` configs, or raw calibration dumps. Licensed under the [MIT License](LICENSE).
