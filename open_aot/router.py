"""High-level router operations: backup, unlock, debloat, Alpine OS, update, status, restore."""

from __future__ import annotations

import subprocess
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Optional

from .config import REPO_ROOT, RouterConfig, base_ssh_args, run_ssh
from .zyxel import ZyxelHTTPClient, decrypt_cfg, encrypt_xml, patch_xml_for_ssh

AIRTEL_BLOCK_BEGIN = "# BEGIN_AIRTEL_REMOTE_BLOCK"
AIRTEL_BLOCK_END = "# END_AIRTEL_REMOTE_BLOCK"
AIRTEL_BLOCK_DOMAINS = (
    "tms.airtelbroadband.in",
    "verne.corteca.airtelbroadband.in",
    "broadband-mqtt.airtel.com",
)

ALPINE_LATEST_YAML = "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/aarch64/latest-releases.yaml"
ALPINE_BASE_URL = "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/aarch64/"


def build_airtel_hosts_block() -> str:
    lines = [AIRTEL_BLOCK_BEGIN]
    for domain in AIRTEL_BLOCK_DOMAINS:
        lines.append(f"0.0.0.0 {domain}")
    lines.append(AIRTEL_BLOCK_END)
    return "\n".join(lines) + "\n"


def build_airtel_dnsmasq_block() -> str:
    lines = [AIRTEL_BLOCK_BEGIN]
    for domain in AIRTEL_BLOCK_DOMAINS:
        lines.append(f"address=/{domain}/0.0.0.0")
    lines.append(AIRTEL_BLOCK_END)
    return "\n".join(lines) + "\n"


def strip_marked_block(text: str, begin: str, end: str) -> str:
    out: list[str] = []
    skipping = False
    for line in text.splitlines(keepends=True):
        if line.strip() == begin:
            skipping = True
            continue
        if skipping and line.strip() == end:
            skipping = False
            continue
        if not skipping:
            out.append(line)
    return "".join(out)


def cmd_backup(cfg: RouterConfig, full_mtd: bool = False, out_dir: Optional[Path] = None) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = out_dir or (REPO_ROOT / "backups" / f"backup-{stamp}")
    dest.mkdir(parents=True, exist_ok=True)

    # 1. HTTP TR-069 config backup (encrypted + decrypted XML)
    print(f"[backup] Downloading TR-069 config backup from http://{cfg.ip}...")
    client = ZyxelHTTPClient(cfg.ip)
    if client.login(cfg.username, cfg.password):
        cfg_file = dest / "romfile-original.cfg"
        xml_file = dest / "romfile-original.xml"
        client.download_backup(cfg_file)
        decrypt_cfg(cfg_file, xml_file)
        print(f"  saved {cfg_file.name} and {xml_file.name}")
    else:
        print("  [warn] HTTP login failed; skipping romfile.cfg (continuing with SSH backup)")

    # 2. SSH backup of /etc, /config, system_info, and optional MTD partitions
    check = run_ssh(cfg, "echo OK", timeout=15)
    if check.returncode != 0:
        print("  [info] SSH not reachable yet; only HTTP config backup was saved.")
        return dest

    print("[backup] Saving system info, /etc, /config, and kernel_config.gz over SSH...")
    info = run_ssh(
        cfg,
        "uname -a; echo ---; cat /proc/cmdline; echo ---; cat /proc/mtd; echo ---; df -kT; echo ---; lsmod",
        timeout=30,
    )
    (dest / "system_info.txt").write_bytes(info.stdout)

    for remote_cmd, filename in [
        ("tar czf - /etc 2>/dev/null", "etc.tar.gz"),
        ("tar czf - /config 2>/dev/null", "config.tar.gz"),
        ("cat /proc/config.gz 2>/dev/null", "kernel_config.gz"),
    ]:
        res = run_ssh(cfg, remote_cmd, timeout=60)
        if res.stdout:
            (dest / filename).write_bytes(res.stdout)
            print(f"  saved {filename} ({len(res.stdout)} bytes)")

    if full_mtd:
        mtd_dir = dest / "mtd"
        mtd_dir.mkdir(exist_ok=True)
        for dev, name in [
            ("mtd0ro", "uboot"),
            ("mtd1ro", "env"),
            ("mtd2ro", "env2"),
            ("mtd6ro", "pon_info"),
            ("mtd7ro", "mrd"),
            ("mtd11ro", "ubi_DTB0"),
            ("mtd14ro", "ubi_DTB1"),
        ]:
            print(f"  dumping /dev/{dev} ({name})...")
            res = run_ssh(cfg, f"cat /dev/{dev} 2>/dev/null", timeout=120)
            if res.stdout:
                (mtd_dir / f"{dev}_{name}.bin").write_bytes(res.stdout)

    print(f"[backup] Complete: {dest}")
    return dest


def cmd_unlock_ssh(cfg: RouterConfig) -> Path:
    dest = REPO_ROOT / "backups" / f"unlock-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    dest.mkdir(parents=True, exist_ok=True)
    orig_cfg = dest / "config-original.cfg"
    orig_xml = dest / "config-original.xml"
    ssh_xml = dest / "config-ssh.xml"
    ssh_cfg = dest / "config-ssh.cfg"

    client = ZyxelHTTPClient(cfg.ip)
    if not client.login(cfg.username, cfg.password):
        raise RuntimeError(f"HTTP login failed for {cfg.username}@{cfg.ip}")

    client.download_backup(orig_cfg)
    decrypt_cfg(orig_cfg, orig_xml)
    patch_xml_for_ssh(orig_xml, ssh_xml, username=cfg.username, ssh_port=cfg.ssh_port)
    encrypt_xml(ssh_xml, ssh_cfg)

    client = ZyxelHTTPClient(cfg.ip)
    if not client.login(cfg.username, cfg.password):
        raise RuntimeError("Second HTTP login failed before restore")
    client.restore_backup(ssh_cfg)
    print(f"[unlock-ssh] Original backup saved in {dest}")
    print("[unlock-ssh] Config uploaded. Router is rebooting (~90 seconds). Run `open-aot unlock-ui` once back online.")
    return dest


def cmd_unlock_ui(cfg: RouterConfig) -> None:
    script = r"""set -e
reply=$(/usr/bin/ccctest -f /proc/self/fd/0 2>&1 <<'CCC'
RDMNAME config;
REQUEST;
SEL InternetGatewayDevice.DeviceInfo;
SET X_5067F0_DebugVersionFlag boolean 1;
SEND;
REQUEST;
SEL InternetGatewayDevice.DeviceInfo;
GET X_5067F0_DebugVersionFlag;
SEND;
CCC
) || true
echo "$reply"

startup=/etc/rc.local
[ -f "$startup" ] || printf '#!/bin/sh\n\nexit 0\n' > "$startup"
if ! grep -q 'X_5067F0_DebugVersionFlag' "$startup"; then
  tmp=/tmp/rc.local.new.$$
  cat > "$tmp" <<'RCLOCAL'
#!/bin/sh
# BEGIN_UNLOCK_UI
(
  sleep 20
  /usr/bin/ccctest -f /proc/self/fd/0 <<'CCC'
RDMNAME config;
REQUEST;
SEL InternetGatewayDevice.DeviceInfo;
SET X_5067F0_DebugVersionFlag boolean 1;
SEND;
CCC
) </dev/null >/tmp/unlock-ui.log 2>&1 &
# END_UNLOCK_UI
RCLOCAL
  tail -n +2 "$startup" >> "$tmp"
  mv -f "$tmp" "$startup"
  chmod +x "$startup"
  echo "Installed persistent /etc/rc.local UI unlock hook."
else
  echo "Persistent /etc/rc.local UI unlock hook already installed."
fi
"""
    res = run_ssh(cfg, script, timeout=45)
    print(res.stdout.decode("utf-8", errors="ignore"))
    if res.returncode != 0:
        raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))


def cmd_debloat(cfg: RouterConfig, disable_tr069_live: bool = False) -> None:
    block = build_airtel_dnsmasq_block()
    remote = f"""set -e
if ! grep -q '{AIRTEL_BLOCK_BEGIN}' /etc/dnsmasq.conf 2>/dev/null; then
  cat >> /etc/dnsmasq.conf <<'EOF'

{block.rstrip()}
EOF
  killall -HUP dnsmasq 2>/dev/null || true
  echo "Added Airtel TR-069 / TR-369 Corteca / MQTT sinkhole entries to /etc/dnsmasq.conf."
else
  echo "Airtel remote-control domains already sinkholed in /etc/dnsmasq.conf."
fi
"""
    if disable_tr069_live:
        remote += r"""
/usr/bin/ccctest -f /proc/self/fd/0 2>&1 <<'CCC' || true
RDMNAME config;
REQUEST;
SEL InternetGatewayDevice.ManagementServer;
SET EnableCWMP boolean 0;
SEND;
CCC
echo "Requested CWMP disable via ccctest."
"""
    res = run_ssh(cfg, remote, timeout=30)
    print(res.stdout.decode("utf-8", errors="ignore"))
    if res.returncode != 0:
        raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))


def _resolve_latest_alpine_tarball() -> tuple[str, str]:
    with urllib.request.urlopen(ALPINE_LATEST_YAML, timeout=20) as resp:
        text = resp.read().decode("utf-8", errors="ignore")
    in_mini = False
    for line in text.splitlines():
        s = line.strip()
        if s == "flavor: alpine-minirootfs":
            in_mini = True
        elif in_mini and s.startswith("file:"):
            filename = s.split(":", 1)[1].strip()
            return filename, ALPINE_BASE_URL + filename
    raise RuntimeError("Could not locate latest alpine-minirootfs filename")


def cmd_install_os(cfg: RouterConfig) -> None:
    filename, url = _resolve_latest_alpine_tarball()
    print(f"[install-os] Latest Alpine Linux aarch64 minirootfs: {filename}")
    remote = f"""set -e
mkdir -p /tmp/app/alpine /tmp/app/bin /tmp/app/shared /tmp/app/addons
if [ ! -f /tmp/app/alpine/etc/alpine-release ]; then
  echo "Downloading {url}..."
  wget -qO- "{url}" | tar xzf - -C /tmp/app/alpine
else
  echo "Alpine already installed: $(cat /tmp/app/alpine/etc/alpine-release)"
fi

cat > /tmp/app/bin/pi <<'EOF'
#!/bin/sh
set -e
ROOT=/tmp/app/alpine
mkdir -p "$ROOT/proc" "$ROOT/sys" "$ROOT/dev" "$ROOT/dev/pts" "$ROOT/mnt/app" "$ROOT/mnt/usb"
grep -q " $ROOT/proc " /proc/mounts || mount -t proc proc "$ROOT/proc"
grep -q " $ROOT/sys " /proc/mounts || mount -t sysfs sysfs "$ROOT/sys"
grep -q " $ROOT/dev " /proc/mounts || mount --bind /dev "$ROOT/dev"
grep -q " $ROOT/dev/pts " /proc/mounts || mount --bind /dev/pts "$ROOT/dev/pts"
grep -q " $ROOT/mnt/app " /proc/mounts || mount --bind /tmp/app/shared "$ROOT/mnt/app"
printf "nameserver 1.1.1.1\\nnameserver 8.8.8.8\\n" > "$ROOT/etc/resolv.conf"
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export HOME=/root
export TERM="${{TERM:-xterm-256color}}"
if [ $# -eq 0 ]; then
  exec /usr/sbin/chroot "$ROOT" /bin/sh -l
else
  exec /usr/sbin/chroot "$ROOT" /bin/sh -lc "$*"
fi
EOF
chmod +x /tmp/app/bin/pi
/tmp/app/bin/pi "apk update && apk add --no-cache bash python3 htop curl ca-certificates iptables-legacy iptables"
"""
    res = run_ssh(cfg, remote, timeout=240)
    print(res.stdout.decode("utf-8", errors="ignore"))
    if res.returncode != 0:
        raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))


def cmd_update(cfg: RouterConfig) -> None:
    res = run_ssh(cfg, '/tmp/app/bin/pi "apk update && apk upgrade --no-cache && cat /etc/alpine-release"', timeout=180)
    print(res.stdout.decode("utf-8", errors="ignore"))
    if res.returncode != 0:
        raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))


def cmd_prune(cfg: RouterConfig) -> None:
    script = r"""set -e
echo "=== BEFORE ==="
df -k /tmp/app
rm -rf /tmp/app/alpine/var/cache/apk/* /tmp/app/alpine/etc/apk/cache/* /tmp/app/alpine/tmp/* /tmp/app/alpine/root/.cache/* 2>/dev/null || true
find /tmp/app/alpine/usr/lib/python* -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
ls -t /tmp/app/log_backup/sw_reboot_log_*.tar.gz 2>/dev/null | tail -n +3 | xargs rm -f 2>/dev/null || true
rm -rf /tmp/adguard-dl 2>/dev/null || true
sync
echo "=== AFTER ==="
df -k /tmp/app
"""
    res = run_ssh(cfg, script, timeout=60)
    print(res.stdout.decode("utf-8", errors="ignore"))
    if res.returncode != 0:
        raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))


def cmd_status(cfg: RouterConfig) -> None:
    script = r"""
echo "=== ROUTER ==="
uname -a
cat /proc/device-tree/model 2>/dev/null; echo ""
echo "Temp: $(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo n/a) mC"
free | head -n 2
df -kT / /config /tmp/app /tmp/solid_data 2>/dev/null
echo "=== AIRTEL DEBLOAT ==="
grep -q 'BEGIN_AIRTEL_REMOTE_BLOCK' /etc/dnsmasq.conf 2>/dev/null && echo "dnsmasq_sinkhole=ENABLED" || echo "dnsmasq_sinkhole=DISABLED"
echo "=== ALPINE COMPUTE OS ==="
if [ -f /tmp/app/alpine/etc/alpine-release ]; then
  echo "alpine=$(cat /tmp/app/alpine/etc/alpine-release)"
  /tmp/app/bin/pi "python3 --version 2>/dev/null || true"
else
  echo "alpine=NOT_INSTALLED"
fi
echo "=== RUNNING ADDONS ==="
ps w 2>/dev/null | grep -E "dashboard/server.py|AdGuardHome|filebrowser|tailscaled" | grep -v grep || echo "none"
"""
    res = run_ssh(cfg, script, timeout=30)
    print(res.stdout.decode("utf-8", errors="ignore"))
    if res.returncode != 0:
        raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))


def cmd_restore(cfg: RouterConfig, config_cfg: Optional[Path] = None, wipe_app: bool = False) -> None:
    remote = f"""set -e
for target_file in /etc/hosts /etc/dnsmasq.conf; do
  if [ -f "$target_file" ] && grep -q '{AIRTEL_BLOCK_BEGIN}' "$target_file"; then
    awk '/{AIRTEL_BLOCK_BEGIN}/{{skip=1;next}} /{AIRTEL_BLOCK_END}/{{skip=0;next}} !skip{{print}}' "$target_file" > /tmp/clean.tmp
    mv -f /tmp/clean.tmp "$target_file"
    echo "Removed Airtel sinkhole block from $target_file."
  fi
done
killall -HUP dnsmasq 2>/dev/null || true
if [ -f /etc/rc.local ]; then
  awk '/# BEGIN_OPEN_AOT/{{skip=1;next}} /# END_OPEN_AOT/{{skip=0;next}} !skip{{print}}' /etc/rc.local > /tmp/rc.local.clean
  mv -f /tmp/rc.local.clean /etc/rc.local
  chmod +x /etc/rc.local
fi
"""
    if wipe_app:
        remote += """
for m in /tmp/app/alpine/dev/pts /tmp/app/alpine/dev /tmp/app/alpine/sys /tmp/app/alpine/proc /tmp/app/alpine/mnt/app; do
  umount "$m" 2>/dev/null || true
done
rm -rf /tmp/app/alpine /tmp/app/bin /tmp/app/addons
echo "Removed /tmp/app/alpine, /tmp/app/bin, and /tmp/app/addons."
"""
    res = run_ssh(cfg, remote, timeout=45)
    print(res.stdout.decode("utf-8", errors="ignore"))

    if config_cfg:
        if not config_cfg.exists():
            raise FileNotFoundError(f"Backup file not found: {config_cfg}")
        client = ZyxelHTTPClient(cfg.ip)
        if not client.login(cfg.username, cfg.password):
            raise RuntimeError("HTTP login failed for config restore")
        client.restore_backup(config_cfg)
        print(f"[restore] Uploaded {config_cfg}; router is rebooting to restored config.")


def cmd_voip_bridge(cfg: RouterConfig, subnet: str = "10.5.0.0/16", ims_domain: str = "mu.ims.airtel.in", ims_proxy: str = "10.5.109.197") -> None:
    script = f"""set -e
VOIP_GW=$(ip route show dev nas0_660 | awk '/via/{{print $3; exit}}')
if [ -z "$VOIP_GW" ]; then
  VOIP_GW=$(awk '$6=="nas0_660"{{print $1; exit}}' /proc/net/arp)
fi
if [ -z "$VOIP_GW" ]; then
  echo "Could not auto-detect nas0_660 gateway. Check ip route show dev nas0_660." >&2
  exit 1
fi
ip route replace {subnet} via "$VOIP_GW" dev nas0_660
iptables -w 5 -t nat -C POSTROUTING -o nas0_660 -j MASQUERADE 2>/dev/null || iptables -w 5 -t nat -I POSTROUTING 1 -o nas0_660 -j MASQUERADE
iptables -w 5 -C FORWARD -i br0 -o nas0_660 -j ACCEPT 2>/dev/null || iptables -w 5 -I FORWARD 1 -i br0 -o nas0_660 -j ACCEPT
iptables -w 5 -C FORWARD -i nas0_660 -o br0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -w 5 -I FORWARD 1 -i nas0_660 -o br0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
if ps w | grep -q "[A]dGuardHome"; then
  /tmp/app/bin/pi "curl -fsS -X POST http://127.0.0.1:3000/control/rewrite/add -H 'Content-Type: application/json' -d '{{\\"domain\\":\\"{ims_domain}\\",\\"answer\\":\\"{ims_proxy}\\"}}'" >/dev/null 2>&1 || true
fi
echo "VoIP bridge active: {subnet} via $VOIP_GW (nas0_660), DNS rewrite {ims_domain} -> {ims_proxy}"
"""
    res = run_ssh(cfg, script, timeout=30)
    print(res.stdout.decode("utf-8", errors="ignore"))
    if res.returncode != 0:
        raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))


def cmd_cfg_download(cfg: RouterConfig, out_cfg: Path) -> None:
    client = ZyxelHTTPClient(cfg.ip)
    if not client.login(cfg.username, cfg.password):
        raise RuntimeError(f"HTTP login failed for {cfg.username}@{cfg.ip}")
    client.download_backup(out_cfg)
    print(f"Downloaded encrypted backup: {out_cfg} ({out_cfg.stat().st_size} bytes)")


def cmd_cfg_upload(cfg: RouterConfig, in_cfg: Path) -> None:
    client = ZyxelHTTPClient(cfg.ip)
    if not client.login(cfg.username, cfg.password):
        raise RuntimeError(f"HTTP login failed for {cfg.username}@{cfg.ip}")
    client.restore_backup(in_cfg)
    print(f"Uploaded encrypted config {in_cfg}. Router is rebooting (~90s).")


def cmd_ssh(cfg: RouterConfig, pi_shell: bool = False) -> int:
    target = f"{cfg.username}@{cfg.ip}"
    cmd = base_ssh_args(cfg) + ["-t", target]
    if pi_shell:
        cmd.append("/tmp/app/bin/pi")
    return subprocess.run(cmd, check=False).returncode
