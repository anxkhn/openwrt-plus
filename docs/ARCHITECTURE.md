# Architecture, Secure Boot & Firmware Upgrade Reality

## 1. Boot Chain & Why Alternative Firmwares Cannot Be Flashed Over NAND

Analysis of `mtd0` (`uboot`) and `/proc/cmdline` shows:
- TF-A FIP images at `0x040000` and `0x100000` contain six RSA-2048 `rsassaPss` X.509 certificates and an AES-256 encrypted BL33 (U-Boot with `zboot` built in).
- Active firmware slot (`0` or `1`) is selected by Zyxel TLV (`ubi_tlv`).
- `zboot` verifies the kernel and passes a `dm-mod.create` kernel command line that wraps the SquashFS rootfs (`ubi_r1`, `mtdblock16`) in **`dm-crypt` (`aes-xts-plain64`) -> `/dev/dm-1`** and **`dm-verity` (`sha256`) -> `/dev/dm-0`**.
- Upstream OpenWrt (`v25.12.6`, released Oct 2026) does not support AArch64 Realtek PON SoCs (`rtl9607f`), nor their proprietary drivers (`ca_ne`, `ca_rtk`, `fc_mgr`, `omcidrv`, `rtk_wifi6`).

Consequently, flashing a custom kernel or upstream OpenWrt image over NAND will fail Secure Boot verification or break GPON and Wi-Fi 6.

## 2. What Can Be Upgraded & Customized Safely

- **Kernel (`Linux 5.10.138`)**: Kept untouched so GPON, Wi-Fi 6, hardware packet offload, and Secure Boot remain intact. Because `CONFIG_MODULE_SIG` and `CONFIG_MODVERSIONS` are **disabled** (`vermagic=5.10.138 SMP mod_unload aarch64`), out-of-tree kernel modules (`tun.ko`, `wireguard.ko`) can be compiled against matching 5.10.138 headers and loaded via `insmod` if full L3 VPN tunnels are ever needed.
- **Userspace OS (`/tmp/app/alpine`)**: Persistent **Alpine Linux `aarch64`** (3.25.0+) installed on the 180 MiB UBIFS `ubi_apps` partition. Updated cleanly at any time via `./open-aot update` (`apk update && apk upgrade`) with 28,500+ current packages.
- **Persistent Config Overlay (`/etc`)**: Mounted as `overlayfs` backed by `ubi0:ubi_Config` (`/config/openwrt_config/upper`). `/etc/rc.local` and `/etc/hosts` persist across reboots.
- **USB 3.0 Expansion**: `CONFIG_USB_STORAGE`, `CONFIG_EXT4_FS`, `CONFIG_EXFAT_FS`, `CONFIG_VFAT_FS`, `CONFIG_FUSE_FS`, and `CONFIG_SWAP` are compiled into the stock kernel.

## 3. Airtel Remote-Control Planes Neutralized by `debloat`

1. **TR-069 (`ztr69`)**: Connects to `http://tms.airtelbroadband.in:8103` and `ssl://broadband-mqtt.airtel.com:8883`.
2. **TR-369 / USP (`obuspa`)**: Launched 180 seconds after boot and connects over MQTT/TLS to Nokia Corteca (`verne.corteca.airtelbroadband.in`).

`./open-aot debloat` sinkholes all three domains in `/etc/hosts` (with optional `--disable-cwmp` via `ccctest`) without modifying Airtel's GPON WAN (`nas0_100` / `ppp111`) or VoIP (`nas0_660`) profiles.
