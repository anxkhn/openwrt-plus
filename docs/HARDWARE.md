# Hardware & Partition Reference — Airtel Zyxel AOT5222ZY (PX5311-R1)

## Core Hardware

| Component | Specification |
| :--- | :--- |
| **OEM Model** | Zyxel `PX5311-R1` (Airtel `AOT5222ZY`) |
| **SoC** | Realtek `RTL9607F` ("Elnath" / Cortina Taurus `ca_soc`, Chip ID `0x6900`, Rev `67`) |
| **CPU** | 2x ARM Cortex-A55 @ 1.20 GHz (`aarch64`, ARMv8.2-A, EL2 VHE, NEON/ASIMD, CRC32, DotProd) |
| **Network Offload** | 3x ARM Packet Engines (`arm_pe0`–`arm_pe2`) @ 800 MHz (`fc_mgr`, `ca_ne`, `ca_rtk`) |
| **Memory** | 512 MiB DDR (`476,624 kB` usable by Linux, ~230 MiB free at idle) |
| **Flash** | 512 MiB Micron `MT29F4G01ABAFD` SPI-NAND (256 KiB eraseblock, 4 KiB page) |
| **5 GHz Wi-Fi 6** | Realtek `10EC:C852` (PCIe Gen2 x1, `802.11a/n/ac/ax`, 80 MHz, multi-VAP) |
| **2.4 GHz Wi-Fi 6** | Realtek `10EC:0192` (PCIe Gen2 x1, `802.11b/g/n/ax`, 20/40 MHz, multi-VAP) |
| **WAN / LAN** | 1x GPON SC/APC optical (`nas0`), 4x Gigabit Ethernet LAN (`eth0.2`–`eth0.5`) |
| **USB** | 1x USB 3.0 + USB 2.0 Host (`taurus-usb3phy`, `usb-storage`, `ext4`/`exFAT`/`vfat`/`swap`) |
| **VoIP / Serial** | 1x RJ-11 FXS port; 2x internal Cortina UART headers (`ttyS0` @ 115200, `ttyS1`) |
| **Thermal Sensor** | `cortina_thermal` (`/sys/class/thermal/thermal_zone0/temp`, ~70–73 C typical) |

## MTD & UBI Partition Layout

- `mtd0` (`uboot`, 2 MiB): Redundant TF-A FIP images with RSA-2048 certs + AES-256 encrypted BL33 U-Boot/zboot
- `mtd1` / `mtd2` (`env` / `env2`, 256 KiB each): Redundant U-Boot environment
- `mtd3` (`zboot`, 1 MiB): Unused (zboot is compiled into BL33)
- `mtd4` / `mtd5` (`devconf` / `devconf_backup`, 1 MiB each): Device config
- `mtd6` (`pon_info`, 1 MiB): GPON optical calibration and PON credentials (back up and never overwrite)
- `mtd7` (`mrd`, 512 KiB): Manufacturing Record Data (MACs, serial, country code)
- `mtd8` (`ubi_device`, 230 MiB -> `ubi0`):
  - `ubi_Config` (10.1 MiB -> `/config` and `/etc` overlay)
  - Slot A: `ubi_DTB0` (496 KiB), `ubi_k0` (12.1 MiB), `ubi_r0` (80.1 MiB)
  - Slot B: `ubi_DTB1` (496 KiB), `ubi_k1` (12.1 MiB), `ubi_r1` (80.1 MiB, active SquashFS via `dm-crypt` + `dm-verity`)
  - `ubi_tlv` / `ubi_backup_tlv` (744 KiB each): A/B boot slot selector
- `mtd9` (`piubi`, 259.5 MiB -> `ubi1`):
  - `ubi_apps` (**180.1 MiB** -> `/tmp/app`, persistent UBIFS, ~146 MiB free out of the box)
  - `solid_data` (15.0 MiB -> `/tmp/solid_data`, persistent UBIFS)
  - `ubi_mrdcert1`, `ubi_mrdcert2`, `ubi_romd` (744 KiB each)
