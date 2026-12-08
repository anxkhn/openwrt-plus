<p align="center">
  <img src="assets/banner.svg" alt="open-aot5222zy — Full control over your router" width="100%" />
</p>

# open-aot5222zy — Full control over your router

Open-source unlock, encrypted config editor, backup/restore, debloat, parental control, VoIP bridge, and Alpine Linux compute toolkit for legally owned **Airtel Zyxel AOT5222ZY** (`PX5311-R1`) and **AOT5221ZY** (`PX5311-R0`) GPON Wi-Fi 6 routers.

Keep your Airtel fiber internet, Wi-Fi 6, and GPON working untouched while turning your router's **dual-core ARM Cortex-A55 @ 1.2 GHz, 512 MiB RAM, 180 MiB persistent UBIFS partition, and USB 3.0 port** into an open, always-on Linux box and home network hub. No NAND flashing, no brick risk, and no e-waste.

## Screenshots

### HomeGuard v2 — Router Control Center, Parental Control & LAN Drop (`:8080`)
<p align="center">
  <img src="assets/homeguard-v2.png" alt="HomeGuard v2 — Router Control Center, Parental Control and LAN Drop" width="100%" />
</p>

### Airtel ISP Uptime & Latency Logger (`:8086`)
<p align="center">
  <img src="assets/isp-logger.png" alt="Airtel ISP Uptime and Latency Logger" width="100%" />
</p>

---

## Why zero-flash instead of flashing vanilla OpenWrt?

Reverse-engineering the `AOT5222ZY` flash layout (see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)) proved two hardware facts:

1. **End-to-end Secure Boot**: `mtd0` holds redundant TF-A FIP images with six RSA-2048 X.509 certificates and an AES-256 encrypted BL33 (U-Boot + built-in `zboot`). `zboot` verifies the kernel and mounts the active SquashFS rootfs (`ubi_r1`) through `dm-crypt` (`aes-xts-plain64`) + `dm-verity` (`sha256`). Upstream OpenWrt (`v25.12.6`) has no support for AArch64 Realtek PON SoCs (`rtl9607f`, `ca_ne`, `ca_rtk`, `omcidrv`, `rtk_wifi6`).
2. **You already have OpenWrt + 180 MiB writable flash + USB 3.0**: The router runs OpenWrt 22.03.0 (`Linux 5.10.138`, `aarch64`, glibc 2.34) with a writable `/etc` overlay (`ubi0:ubi_Config`), **180 MiB persistent UBIFS** at `/tmp/app` (`ubi1:ubi_apps`), **USB 3.0 Host** (`usb-storage`, `ext4`, `exFAT`, `FAT32`, `FUSE`, `swap`), and **unsigned out-of-tree kernel module loading** (`CONFIG_MODULE_SIG=n`, `CONFIG_MODVERSIONS=n`).

Running **Alpine Linux `aarch64` (3.25.0+)** inside `/tmp/app/alpine` gives you 28,500+ up-to-date packages (`apk update && apk upgrade`) while the stock kernel continues offloading GPON, NAT (3x 800 MHz Packet Engines), and Wi-Fi 6 at full line rate.

---

## Architecture Overview

```text
+-------------------------------------------------------------------+
|  Airtel Zyxel AOT5222ZY (Realtek RTL9607F · 2x Cortex-A55 · 512M) |
+-------------------------------------------------------------------+
|  Stock Linux 5.10.138 + Realtek GPON (nas0_100 / nas0_660) + WiFi6|
|  Writable /etc overlay (ubi0:ubi_Config) -> rc.local, dnsmasq     |
+-------------------------------------------------------------------+
|  Persistent UBIFS /tmp/app (180 MiB) + Optional USB 3.0 SSD/Drive |
|  +-- Alpine Linux 3.25.0 aarch64 (/tmp/app/alpine via /tmp/app/bin/pi)
|  |   +-- HomeGuard v2 (:8080)  Devices, Battery %, Bedtime,       |
|  |   |                         New-Device Guard, WoL, LEDs,       |
|  |   |                         CPU Speed, Built-in Web LAN Drop   |
|  |   +-- AdGuard Home (:3000)  220k+ HaGeZi Pro + Cloudflare DoH  |
|  |   +-- Copyparty (:3923)     Local File/Photo Cloud + WebDAV    |
|  |   +-- MicroBin (:8082)      Rust LAN Clipboard & Pastebin      |
|  |   +-- Gotify (:8085)        Self-Hosted Push Alerts            |
|  |   +-- ISP Logger (:8086)    24/7 Airtel Ping/Uptime SQLite DB  |
|  +-- VoIP VLAN Bridge (0 MiB)  br0 <-> nas0_660 -> LAN Softphones |
+-------------------------------------------------------------------+
```

---

## Hardware Verified on AOT5222ZY (PX5311-R1)

| Component | Verified Spec |
| :--- | :--- |
| **SoC / CPU** | Realtek `RTL9607F` (Cortina Taurus) · 2x ARM Cortex-A55 @ 1.20 GHz + 3x 800 MHz Packet Engines |
| **RAM / Flash** | 512 MiB DDR (`465 MiB` usable) · 512 MiB Micron `MT29F4G01ABAFD` SPI-NAND (`180 MiB` `ubi_apps`) |
| **Wi-Fi 6** | 5 GHz Realtek `10EC:C852` (80 MHz) + 2.4 GHz Realtek `10EC:0192` (PCIe Gen2 x1, multi-VAP) |
| **Ports** | 1x GPON SC/APC · 4x GbE LAN · **1x USB 3.0 Host** · 1x RJ-11 FXS VoIP · 2x internal UART |

Full partition table and boot-chain details: [docs/HARDWARE.md](docs/HARDWARE.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Requirements

- Python 3.9+ (standard library only, zero `pip` packages)
- `openssl` and `ssh` (plus `expect` or `sshpass` for non-interactive commands)
- Connected to your router over LAN or Wi-Fi (default `192.168.1.1`)

---

## Quick Start (End-to-End)

```bash
git clone https://github.com/anxkhn/open-aot5222zy.git
cd open-aot5222zy

# 1. Save router IP/credentials to local .env (gitignored)
./open-aot init

# 2. Full read-only backup FIRST (config + /etc + /config + MTD calibration)
./open-aot backup --full-mtd

# 3. Enable superadmin (UserLevel=0) & LAN SSH (reboots router once)
./open-aot unlock-ssh

# 4. Unlock hidden Zyxel Web UI pages permanently across reboots
./open-aot unlock-ui

# 5. Debloat Airtel remote management (TR-069, Nokia Corteca TR-369, MQTT)
./open-aot debloat

# 6. Install persistent Alpine Linux aarch64 OS on /tmp/app/alpine
./open-aot install-os

# 7. Launch the full Home Router Suite
./open-aot addon adguard install && ./open-aot addon adguard start
./open-aot addon isp install
./open-aot addon dashboard install
./open-aot addon copyparty install && ./open-aot addon copyparty start
./open-aot addon microbin install
./open-aot addon gotify install
```

---

## Complete CLI Reference

### 1. Core Unlock, Backup, Restore & Maintenance

| Command | Description |
| :--- | :--- |
| `./open-aot init` | Save router IP, username, password, and SSH port to local `.env` (gitignored) |
| `./open-aot backup [--full-mtd]` | Read-only backup of `romfile.cfg`, decrypted XML, `/etc`, `/config`, `kernel_config.gz`, and optional MTD partitions (`uboot`, `env`, `pon_info`, `mrd`, `DTB`) |
| `./open-aot unlock-ssh` | Back up config, patch `UserLevel=0` + LAN SSH, re-encrypt, and restore (reboots router) |
| `./open-aot unlock-ui` | Set `X_5067F0_DebugVersionFlag=1` via `ccctest` and install `/etc/rc.local` persistence |
| `./open-aot debloat [--disable-cwmp]` | Sinkhole Airtel TR-069 (`tms.airtelbroadband.in`), TR-369 Corteca (`verne.corteca.airtelbroadband.in`), and MQTT in `/etc/dnsmasq.conf` |
| `./open-aot install-os` | Install latest Alpine Linux `aarch64` minirootfs into `/tmp/app/alpine` + `/tmp/app/bin/pi` |
| `./open-aot update` | Update all Alpine OS packages (`apk update && apk upgrade`) |
| `./open-aot prune` | Clear `apk` caches, Python `__pycache__`, temp files, and old reboot logs on `/tmp/app` |
| `./open-aot status` | Show live CPU/RAM/temp/storage, debloat state, Alpine version, and running addons |
| `./open-aot ssh` / `./open-aot pi` | Open interactive SSH shell on OpenWrt host or inside Alpine Linux |
| `./open-aot restore [--wipe-app] [--config file.cfg]` | Remove open-aot hooks/addons and optionally restore an original encrypted backup |

### 2. Encrypted Zyxel TR-069 Config Payload Tools (Download, Decrypt, Edit, Encrypt, Upload)

Direct access to the router's AES-256-CBC (`Salted__`, MD5 EVP key derivation) `romfile.cfg` workflow — edit any of the 4,000+ TR-069 XML parameters (Wi-Fi, WAN, bridge mode, static DHCP, port forwarding, VoIP, firewall) offline and push it back:

```bash
# 1. Download raw encrypted romfile.cfg
./open-aot cfg-download -o romfile.cfg

# 2. Decrypt to editable TR-069 XML
./open-aot cfg-decrypt -i romfile.cfg -o config.xml

# 3. Edit config.xml in your editor of choice, then re-encrypt
./open-aot cfg-encrypt -i config.xml -o modified.cfg

# 4. Upload encrypted payload to router (prompts for confirmation, reboots router)
./open-aot cfg-upload -i modified.cfg
```

### 3. Native Router Toggles

```bash
./open-aot toggles                       # inspect debug-ui, cwmp, ssh, telnet, ftp, sinkhole, cpu-freq, temp
./open-aot toggle debug-ui on            # toggle unlocked Zyxel Web UI
./open-aot toggle airtel-sinkhole on     # toggle Airtel TR-069/TR-369 DNS sinkhole
./open-aot toggle cwmp off               # disable TR-069 CWMP live via ccctest
./open-aot toggle telnet-lan off         # enable/disable LAN Telnet
./open-aot toggle ftp-lan off            # enable/disable LAN FTP
./open-aot toggle cpu-freq 800000        # set CPU speed (500000..1200000 kHz)
```

### 4. Pluggable Addons (`./open-aot addon <name> <install|start|stop|status|remove>`)

| Addon | LAN URL | What it provides |
| :--- | :--- | :--- |
| **`dashboard`** | `http://192.168.1.1:8080/` | **HomeGuard v2** (also available as a **Rust fork** in `rust/open-aot-daemon/` — **709 KiB static ARM64 binary, `728 KiB` RAM**, serving both `:8080` and `:8086`!): Live connected devices, Wi-Fi 6 hardware byte counters & signal (`dBm`), Private MAC/OUI/DNS fingerprinting, battery %, 1-tap Pause Internet, 1-tap per-device app & domain blocker, bedtime schedules, New-Device Guard, Wake-on-LAN, LED night mode, CPU speed control, live ISP ping strip, and built-in **Web LAN Drop**. Default Admin PIN: `1234`. |
| **`adguard`** | `http://192.168.1.1:3000/` | **AdGuard Home**: Network-wide ad/tracker blocking (**HaGeZi Multi PRO** + **1Hosts Lite**) over **Cloudflare DoH/DoT (`1.1.1.1`)**, with safe `dnsmasq` forwarding + transparent LAN port 53 redirect so IoT devices cannot bypass it. |
| **`copyparty`** | `http://192.168.1.1:3923/` | **Copyparty**: Local file & photo cloud + WebDAV (auto-mounts and serves any plugged-in USB 3.0 drive). |
| **`microbin`** | `http://192.168.1.1:8082/` | **MicroBin (Rust)**: Instant LAN pastebin, clipboard, and short-code file drop across Mac, Windows, iOS, Android, and Android TV. |
| **`gotify`** | `http://192.168.1.1:8085/` | **Gotify (Go)**: Self-hosted push notification server (`admin`/`admin`). |
| **`isp`** | `http://192.168.1.1:8086/` | **ISP Uptime & Ping Logger**: 24/7 WAN latency & outage SQLite logger with optional Gotify drop/recovery alerts. |
| **`cloud`** | `http://192.168.1.1:8081/` | Simple USB 3.0 HTTP file server + Samba package. |
| **`tailscale`** | CLI (`tailscale up`) | Tailscale mesh VPN in `--tun=userspace-networking` mode. |

### 5. Airtel Fiber VoIP Softphone Bridge (Call From Your Phone/Mac Without a Handset)

```bash
./open-aot voip-bridge
```

Bridges Airtel's VoIP VLAN (`nas0_660`) to your LAN (`br0`) with **0 MiB RAM** (`ip route` + `iptables` `MASQUERADE` + AdGuard DNS rewrite) so free SIP apps like **Linphone** on iOS, Android, macOS, or Windows can register directly with your Airtel landline number. See [docs/VOIP_CALLING.md](docs/VOIP_CALLING.md) for exact softphone settings.

---

## Companion Battery Reporters (`companions/`)

See [companions/README.md](companions/README.md) for zero-bloat battery reporters that post to `http://192.168.1.1:8080/api/heartbeat`:
- **macOS**: `companions/macos/heartbeat.sh` (`pmset -g batt`)
- **Windows**: `companions/windows/heartbeat.ps1` (`Win32_Battery`)
- **iOS / iPadOS**: 3-action Apple Shortcuts personal automation
- **Android / Android TV**: MacroDroid / Tasker / Termux HTTP POST

---

## Deep-Dive Documentation

- [docs/HARDWARE.md](docs/HARDWARE.md) — SoC, clocks, Wi-Fi 6 PCIe radios, USB 3.0, and complete MTD/UBI partition map
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — TF-A RSA-2048 Secure Boot, `dm-crypt`/`dm-verity`, kernel 5.10.138 module loading, and Airtel TR-069/TR-369 analysis
- [docs/VOIP_CALLING.md](docs/VOIP_CALLING.md) — Airtel IMS/VoIP VLAN (`nas0_660`) bridge & Linphone/Zoiper setup
- [docs/LIGHTWEIGHT_APPS.md](docs/LIGHTWEIGHT_APPS.md) — Verified low-RAM Immich alternatives & tiny Rust/Go apps for Alpine 3.25 `aarch64`
- [docs/SECURITY_AND_TINY_APPS.md](docs/SECURITY_AND_TINY_APPS.md) — Router security hardening & tiny Rust/Go security/monitoring binaries
- [docs/QOL_AND_LOCALSEND.md](docs/QOL_AND_LOCALSEND.md) — Web LocalSend alternatives & top OpenWrt/ARM64 QoL tools

---

## Credits & Upstream Projects

This project builds on community reverse-engineering and integrates several open-source tools:

- **[ankurpandeyvns](https://gist.github.com/ankurpandeyvns/0f72eb73f5724f83b9ceebe079162505)** — Original Zyxel TR-069 AES-256-CBC backup/restore script and XML configuration analysis.
- **[sanidhyy/unlock-airtel-router](https://github.com/sanidhyy/unlock-airtel-router)** — AOT5221ZY / AOT5222ZY SSH unlock workflow and persistent `X_5067F0_DebugVersionFlag` UI unlock via `ccctest`.
- **[SiddharthDotNet/aot5221zy-unlock-cli](https://github.com/SiddharthDotNet/aot5221zy-unlock-cli)** & **[REGEN-HALOGEN/Airtel-Fiber-Zyxel-AOT5221ZY-router-Reverse-Engineering](https://github.com/REGEN-HALOGEN/Airtel-Fiber-Zyxel-AOT5221ZY-router-Reverse-Engineering)** — Community documentation of the Zyxel `PX5311` / `ccc_be` / RDM internals.
- **[darsaliq00/doorman](https://github.com/darsaliq00/doorman)** — Design inspiration for HomeGuard v2's bedtime schedules, new-device quarantine, Wake-on-LAN, LED night mode, and ISP connection monitoring.
- **Integrated & Referenced Open-Source Projects**: [Alpine Linux](https://alpinelinux.org/), [OpenWrt](https://openwrt.org/), [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome), [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists), [badmojr/1Hosts](https://github.com/badmojr/1Hosts), [9001/copyparty](https://github.com/9001/copyparty), [szabodanika/microbin](https://github.com/szabodanika/microbin), [Gotify](https://github.com/gotify/server), [Tailscale](https://github.com/tailscale/tailscale), and [Linphone](https://www.linphone.org/).

## Safety & Legal Disclaimer

Use this toolkit only on hardware you legally own or have explicit permission to administer. Never commit `.env`, `backups/`, decrypted `.xml` configs, or raw `pon_info`/`mrd` dumps to a public repository. Licensed under the [MIT License](LICENSE).
