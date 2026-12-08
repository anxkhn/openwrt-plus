# AGENTS.md

Instructions for AI coding agents setting up or modifying a legally owned Airtel Zyxel `AOT5222ZY` (`PX5311-R1`) or `AOT5221ZY` (`PX5311-R0`) router with `open-aot5222zy`.

## Hard Safety Rules

1. **Never flash NAND firmware slots (`uboot`, `zboot`, `ubi_k0`, `ubi_k1`, `ubi_r0`, `ubi_r1`) or touch `pon_info` / `mrd`.** This device enforces TF-A RSA-2048 Secure Boot, AES-256 encrypted U-Boot/zboot, and `dm-crypt` + `dm-verity` on `/`. Flashing breaks GPON fiber and Wi-Fi 6.
2. **Always take a full read-only backup before changing anything:** `./open-aot backup --full-mtd`.
3. **Never commit secrets or router data.** Keep `.env`, `backups/`, `*.cfg`, `*.xml`, `*.bin`, SIP credentials, phone numbers, MAC addresses, and SSIDs out of git.
4. **Never kill or replace proprietary GPON/Wi-Fi daemons** (`mosapp`, `zywifid`, `hostapd`, `ccc_be`, `ccc_das`, `hachi`).
5. **Keep port 5060 free on LAN for Zyxel SIP ALG avoidance.** Run Asterisk LAN SIP on `192.168.1.1:5068` (TCP + UDP) and Asterisk Airtel IMS transport on `<VOIP_VLAN_IP>:5062` (the IP assigned to `nas0_660`) so it never collides with stock `callmngr`.

## Device Compatibility & Porting to New Routers

### Tested Models
- Airtel Zyxel `AOT5222ZY` (`PX5311-R1`, Realtek `RTL9607F`, `aarch64`, glibc)
- Airtel Zyxel `AOT5221ZY` (`PX5311-R0`)
- Airtel Zyxel `PMG5617-R20B` (unlock workflow)

### Adding Support for Your Own Router With an AI Agent
If your router is a different ISP model (Zyxel, Nokia, ZTE, Huawei, Syrotech, or another OpenWrt-derived ONT), you can still use an AI coding agent in a loop to port `OpenWrt+` safely and open a pull request:
1. Connect your laptop to the router over LAN/Wi-Fi and ask your agent to inspect the web UI login flow, backup/restore endpoint, and config format without flashing NAND.
2. Once SSH or telnet is open, inspect `uname -a`, `/proc/mtd`, `df -kT`, `/proc/cmdline`, and `/etc/init.d` to locate a writable persistent partition (like `ubi_apps` or USB storage) and verify whether the bootloader enforces `dm-verity` or Secure Boot.
3. Cross-compile `rust/open-aot-daemon` for your router architecture (`aarch64-unknown-linux-musl`, `armv7-unknown-linux-musleabihf`, or `mipsel-unknown-linux-musl`) and adapt the Wi-Fi station counter command (`iw` / `iwinfo`) and firewall hooks.
4. Keep all router-specific differences isolated in a model profile or flag, test backup and restore cleanly, and submit a PR so other owners of that hardware avoid e-waste.

## Interactive Setup Workflow

When a user asks you to set up their router using this repository, follow these steps in order:

### Step 1: Interview the user first
Ask which features they want enabled before modifying the router:
1. **Unlock & Debloat**: Superadmin SSH (`UserLevel=0`), persistent unlocked Zyxel Web UI (`X_5067F0_DebugVersionFlag=1`), and Airtel TR-069 / Nokia Corteca TR-369 DNS sinkhole.
2. **HomeGuard v2 + ISP Logger (Rust, `860 kB` RAM)**: Connected devices with Wi-Fi 6 byte counters (`iw`), battery heartbeats, 1-tap Pause Internet, per-device app and domain blocker, bedtime schedules, New-Device Guard, Wake-on-LAN, LED night mode, CPU clock selector, Light/Dark toggle, dynamic `services.json`, and Web LAN Drop.
3. **AdGuard Home DNS Filtering**: Deduplicated host-compiled `unified.txt` (`./open-aot blocklist-sync`) with Cloudflare DoH (`1.1.1.1`), OISD Small, HaGeZi Pop-Up Ads, OISD NSFW Small, IndianList, native device telemetry lists, and UPI/social media allowlist.
4. **Local Cloud (`dufs`, Rust, `3.1 MiB` RAM)**: Instant LAN file upload, download, and WebDAV on `:3923` (auto-serves USB 3.0 storage when attached).
5. **Airtel Landline on Your Phone (Asterisk 22 + Linphone 1-Scan QR)**: Registers to Airtel IMS over `nas0_660` with P1 real-time QoS (`SCHED_RR 10`, `oom_score_adj=-1000`, Wi-Fi 6 WMM `AC_VO` `CLASSIFY 0:262`, zero-transcode `alaw`/`ulaw`) so any phone on Wi-Fi can make and receive calls on the landline number.

### Step 2: Execute safely
1. Verify connectivity to `192.168.1.1` and run `./open-aot init` (stores credentials in gitignored `.env`).
2. Run `./open-aot backup --full-mtd`.
3. If SSH is not yet enabled, run `./open-aot unlock-ssh`, wait ~90 seconds for reboot, then run `./open-aot unlock-ui`.
4. Run `./open-aot debloat` and `./open-aot install-os` (installs Alpine Linux 3.25 `aarch64` on `/tmp/app/alpine`).
5. Deploy only the features the user selected in Step 1. For the Rust daemon, cross-compile `rust/open-aot-daemon` for `aarch64-unknown-linux-musl` (`cargo build --release --target aarch64-unknown-linux-musl`) and copy it to `/tmp/app/bin/open-aot-daemon`.
6. Verify every enabled endpoint returns `HTTP 200`, confirm `MemAvailable > 150 MiB`, confirm internet DNS resolves normally, and confirm `/etc/rc.local` waits 35 seconds before calling `/tmp/app/bin/boot.sh` (so `mount_piubi.sh` finishes mounting `/tmp/app` first).

## Repository Layout

- `open-aot` & `open_aot/`: Zero-dependency Python 3 CLI (`cli.py`, `config.py`, `zyxel.py`, `router.py`, `toggles.py`, `addons.py`, `blocklist.py`).
- `rust/open-aot-daemon/`: Unified static Rust daemon serving HomeGuard v2 (`:8080`), `/phone`, and ISP Uptime Logger (`:8086`).
- `addons/`: Reference Python implementations (`dashboard/server.py`, `isp_monitor/monitor.py`).
- `companions/`: macOS, Windows, iOS Shortcuts, and Android battery heartbeat reporters.
- `blocklists.json`: Source list for host-side deduplication and pruning (`./open-aot blocklist-sync`).
- `docs/`: Verified hardware, Secure Boot architecture, VoIP IMS, and lightweight app guides.

## Verification Commands

```bash
python3 -m unittest discover -s tests -v
cd rust/open-aot-daemon && cargo test && cargo build --release --target aarch64-unknown-linux-musl
```
