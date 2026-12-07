# open-aot5222zy

Open-source unlock, backup/restore, debloat, native toggle, and Linux compute toolkit for legally owned **Airtel Zyxel AOT5222ZY** (OEM `PX5311-R1`) and **AOT5221ZY** (`PX5311-R0`) GPON Wi-Fi 6 routers.

The goal is simple: keep your ISP fiber internet and Wi-Fi 6 working untouched, avoid e-waste, and turn the router's **dual-core ARM Cortex-A55 @ 1.2 GHz, 512 MiB RAM, 180 MiB UBIFS app partition, and USB 3.0 port** into an open, updatable Linux compute box with zero NAND flashing risk.

## Why zero-flash?

Reverse-engineering the `AOT5222ZY` flash layout confirmed two hard constraints (see `docs/ARCHITECTURE.md`):
1. **End-to-end Secure Boot**: `mtd0` holds redundant TF-A FIP images with six RSA-2048 X.509 certificates and an AES-256 encrypted U-Boot + `zboot` that enforces `dm-crypt` (`aes-xts-plain64`) + `dm-verity` (`sha256`) on the active rootfs (`ubi_r1` -> `/dev/dm-0`). Flashing an unsigned kernel or vanilla OpenWrt 25.12.6 image over NAND is blocked by Secure Boot and would lose proprietary Realtek GPON (`ca_ne`, `ca_rtk`, `omcidrv`) and Wi-Fi 6 (`rtk_wifi6`) drivers.
2. **Writable open space already exists**: The stock OS is OpenWrt 22.03.0 (`Linux 5.10.138`, `aarch64`, glibc 2.34) with a writable `/etc` overlay (`ubi0:ubi_Config`), **146 MiB free** on persistent UBIFS `/tmp/app` (`ubi1:ubi_apps`), **USB 3.0** (`usb-storage`, `ext4`, `exFAT`, `FAT32`, `swap`), and **unsigned out-of-tree kernel module loading** (`CONFIG_MODULE_SIG=n`, `CONFIG_MODVERSIONS=n`).

Running **Alpine Linux `aarch64` (3.25.0+)** on `/tmp/app/alpine` gives you 28,500+ up-to-date packages (`apk update && apk upgrade`) without touching GPON, Wi-Fi, or flash slots.

## Requirements

- Python 3.9+ (stdlib only, no pip packages required)
- `openssl` and `ssh` (plus `expect` or `sshpass` for non-interactive commands)
- Router connected over LAN or Wi-Fi (default `192.168.1.1`)

## Quick start

```bash
# 1. Save router credentials to gitignored .env
./open-aot init

# 2. Take a full read-only backup first (config + /etc + /config + optional MTD)
./open-aot backup --full-mtd

# 3. Enable superadmin (UserLevel=0) and LAN SSH (reboots router once)
./open-aot unlock-ssh

# 4. Unlock hidden Zyxel Web UI pages persistently across reboots
./open-aot unlock-ui

# 5. Neutralize Airtel remote management (TR-069, TR-369 Corteca, MQTT)
./open-aot debloat

# 6. Install persistent Alpine Linux aarch64 compute OS on /tmp/app/alpine
./open-aot install-os

# 7. Launch the live web dashboard on http://192.168.1.1:8080/
./open-aot addon dashboard install
```

## Commands

| Command | What it does |
| :--- | :--- |
| `./open-aot init` | Save router IP, username, password, and SSH port to local `.env` (gitignored) |
| `./open-aot backup [--full-mtd]` | Read-only backup of `romfile.cfg`, decrypted XML, `/etc`, `/config`, `kernel_config.gz`, and optional MTD partitions (`uboot`, `env`, `pon_info`, `mrd`, `DTB`) |
| `./open-aot unlock-ssh` | Back up config, patch `UserLevel=0` + LAN SSH, and upload (reboots router) |
| `./open-aot unlock-ui` | Set `X_5067F0_DebugVersionFlag=1` via `ccctest` and persist in `/etc/rc.local` |
| `./open-aot debloat [--disable-cwmp]` | Sinkhole Airtel TR-069 / Nokia Corteca TR-369 / MQTT domains in `/etc/hosts` |
| `./open-aot install-os` | Install latest Alpine Linux `aarch64` minirootfs in `/tmp/app/alpine` + `/tmp/app/bin/pi` |
| `./open-aot update` | Update all Alpine OS packages (`apk update && apk upgrade`) |
| `./open-aot status` | Print live CPU/RAM/temp/storage, debloat state, Alpine version, and running addons |
| `./open-aot toggles` | Show all native router toggles (`debug-ui`, `cwmp`, `airtel-sinkhole`, `telnet-lan`, `ftp-lan`, `cpu-freq`) |
| `./open-aot toggle <name> <val>` | Change a native router setting safely via `ccctest` / `/etc/hosts` / `cpufreq` |
| `./open-aot addon <name> <action>` | Install, start, stop, check, or remove addons: `dashboard`, `adguard`, `cloud`, `tailscale` |
| `./open-aot ssh` / `./open-aot pi` | Open an interactive SSH shell on the OpenWrt host or inside Alpine Linux |
| `./open-aot restore [--wipe-app] [--config file.cfg]` | Remove open-aot hooks/addons and optionally restore an original encrypted backup |

## Addons

- **`dashboard`**: Zero-dependency live router telemetry UI on `http://192.168.1.1:8080/` (RAM, SoC temp, `/tmp/app` & USB usage, uptime, kernel/Alpine versions).
- **`adguard`**: AdGuard Home (`linux_arm64`) DNS ad-blocker and DoH/DoT server (`http://192.168.1.1:3000`).
- **`cloud`**: Auto-mounts a USB 3.0 drive (`ext4`/`exFAT`/`FAT32`) and serves local cloud storage on `http://192.168.1.1:8081/` (plus Samba support).
- **`tailscale`**: Tailscale mesh VPN in `--tun=userspace-networking` mode (works out of the box without kernel `CONFIG_TUN`).

## Safety & Legal

Use this toolkit only on hardware you legally own or have explicit permission to administer. Never commit `.env`, `backups/`, or raw `pon_info`/`mrd` dumps to a public repository.
