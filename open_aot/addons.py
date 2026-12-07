"""Pluggable addon manager for /tmp/app (dashboard, adguard, cloud, tailscale)."""

from __future__ import annotations

import base64
from pathlib import Path

from .config import REPO_ROOT, RouterConfig, run_ssh

ADDONS = ("dashboard", "adguard", "cloud", "tailscale")


def addon_action(cfg: RouterConfig, name: str, action: str) -> None:
    if name not in ADDONS:
        raise ValueError(f"Unknown addon '{name}'. Available: {', '.join(ADDONS)}")

    if name == "dashboard":
        _handle_dashboard(cfg, action)
    elif name == "adguard":
        _handle_adguard(cfg, action)
    elif name == "cloud":
        _handle_cloud(cfg, action)
    elif name == "tailscale":
        _handle_tailscale(cfg, action)


def _handle_dashboard(cfg: RouterConfig, action: str) -> None:
    server_src = REPO_ROOT / "addons" / "dashboard" / "server.py"
    if action in ("install", "start"):
        payload = base64.b64encode(server_src.read_bytes()).decode("ascii")
        remote = f"""set -e
mkdir -p /tmp/app/addons/dashboard
printf '%s' '{payload}' | /tmp/app/bin/pi "base64 -d" > /tmp/app/addons/dashboard/server.py
chmod +x /tmp/app/addons/dashboard/server.py
# Stop any existing dashboard instance
pkill -f "addons/dashboard/server.py" 2>/dev/null || true
sleep 1
mkdir -p /tmp/app/alpine/mnt/dashboard
grep -q " /tmp/app/alpine/mnt/dashboard " /proc/mounts || mount --bind /tmp/app/addons/dashboard /tmp/app/alpine/mnt/dashboard
iptables -C INPUT -i br0 -p tcp --dport 8080 -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -i br0 -p tcp --dport 8080 -j ACCEPT
(trap '' HUP; /tmp/app/bin/pi "nohup python3 /mnt/dashboard/server.py --host 0.0.0.0 --port 8080 >/dev/null 2>&1 </dev/null &" >/tmp/dashboard.log 2>&1 </dev/null &)
sleep 2
ps w | grep "dashboard/server.py" | grep -v grep || true
echo "Dashboard running at http://{cfg.ip}:8080/"
"""
        res = run_ssh(cfg, remote, timeout=60)
        print(res.stdout.decode("utf-8", errors="ignore"))
        if res.returncode != 0:
            raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))
    elif action == "stop":
        res = run_ssh(cfg, 'pkill -f "dashboard/server.py" 2>/dev/null || true; echo "Dashboard stopped."')
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "remove":
        res = run_ssh(
            cfg,
            'pkill -f "dashboard/server.py" 2>/dev/null || true; umount /tmp/app/alpine/mnt/dashboard 2>/dev/null || true; rm -rf /tmp/app/addons/dashboard; echo "Dashboard removed."',
        )
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "status":
        res = run_ssh(cfg, 'ps w | grep "dashboard/server.py" | grep -v grep || echo "Dashboard not running."')
        print(res.stdout.decode("utf-8", errors="ignore"))


def _handle_adguard(cfg: RouterConfig, action: str) -> None:
    if action == "install":
        remote = r"""set -e
mkdir -p /tmp/app/addons/adguard /tmp/adguard-work
if [ ! -x /tmp/app/addons/adguard/AdGuardHome ]; then
  echo "Downloading latest AdGuard Home (linux_arm64)..."
  /tmp/app/bin/pi "curl -fsSL https://static.adguard.com/adguardhome/release/AdGuardHome_linux_arm64.tar.gz" \
    | tar xzf - --strip-components=2 -C /tmp/app/addons/adguard AdGuardHome/AdGuardHome
  chmod +x /tmp/app/addons/adguard/AdGuardHome
fi
echo "AdGuard Home installed at /tmp/app/addons/adguard/AdGuardHome."
echo "Run 'open-aot addon adguard start' to launch setup UI on http://192.168.1.1:3000"
"""
        res = run_ssh(cfg, remote, timeout=180)
        print(res.stdout.decode("utf-8", errors="ignore"))
        if res.returncode != 0:
            raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))
    elif action == "start":
        remote = f"""set -e
mkdir -p /tmp/adguard-work
pkill -f "/tmp/app/addons/adguard/AdGuardHome" 2>/dev/null || true
iptables -C INPUT -i br0 -p tcp --dport 3000 -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -i br0 -p tcp --dport 3000 -j ACCEPT
(trap '' HUP; /tmp/app/addons/adguard/AdGuardHome -c /tmp/app/addons/adguard/AdGuardHome.yaml -w /tmp/adguard-work >/tmp/adguard.log 2>&1 </dev/null &)
sleep 2
ps w | grep AdGuardHome | grep -v grep || true
echo "AdGuard Home UI: http://{cfg.ip}:3000 (initial setup; choose DNS port 5353 first to test safely)"
"""
        res = run_ssh(cfg, remote, timeout=30)
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "stop":
        res = run_ssh(cfg, 'pkill -f "AdGuardHome" 2>/dev/null || true; echo "AdGuard Home stopped."')
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "remove":
        res = run_ssh(cfg, 'pkill -f "AdGuardHome" 2>/dev/null || true; rm -rf /tmp/app/addons/adguard /tmp/adguard-work; echo "AdGuard Home removed."')
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "status":
        res = run_ssh(cfg, 'ps w | grep AdGuardHome | grep -v grep || echo "AdGuard Home not running."')
        print(res.stdout.decode("utf-8", errors="ignore"))


def _handle_cloud(cfg: RouterConfig, action: str) -> None:
    if action == "install":
        remote = r"""set -e
mkdir -p /tmp/app/addons/cloud /tmp/app/shared/cloud
/tmp/app/bin/pi "apk add --no-cache samba"
echo "Local cloud helpers ready. Plug a USB 3.0 drive (ext4/exfat/vfat) and run 'open-aot addon cloud start'."
"""
        res = run_ssh(cfg, remote, timeout=120)
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "start":
        remote = f"""set -e
mkdir -p /tmp/usb /tmp/app/shared/cloud
USB_DEV=""
for d in /dev/sda1 /dev/sda /dev/sdb1; do
  if [ -b "$d" ]; then USB_DEV="$d"; break; fi
done
if [ -n "$USB_DEV" ]; then
  grep -q " /tmp/usb " /proc/mounts || mount "$USB_DEV" /tmp/usb || true
  echo "Mounted USB storage $USB_DEV at /tmp/usb"
  SERVE_DIR="/mnt/usb"
  mkdir -p /tmp/app/alpine/mnt/usb
  grep -q " /tmp/app/alpine/mnt/usb " /proc/mounts || mount --bind /tmp/usb /tmp/app/alpine/mnt/usb
else
  echo "No USB drive detected yet; serving /tmp/app/shared/cloud"
  SERVE_DIR="/mnt/app/cloud"
fi
pkill -f "http.server 8081" 2>/dev/null || true
iptables -C INPUT -i br0 -p tcp --dport 8081 -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -i br0 -p tcp --dport 8081 -j ACCEPT
(trap '' HUP; /tmp/app/bin/pi "nohup python3 -m http.server 8081 --directory $SERVE_DIR >/dev/null 2>&1 </dev/null &" >/tmp/cloud.log 2>&1 </dev/null &)
sleep 1
echo "Local cloud HTTP file server running at http://{cfg.ip}:8081/"
"""
        res = run_ssh(cfg, remote, timeout=30)
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "stop":
        res = run_ssh(cfg, 'pkill -f "http.server 8081" 2>/dev/null || true; echo "Local cloud server stopped."')
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "remove":
        res = run_ssh(cfg, 'pkill -f "http.server 8081" 2>/dev/null || true; rm -rf /tmp/app/addons/cloud; echo "Local cloud addon removed."')
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "status":
        res = run_ssh(cfg, 'ps w | grep "http.server 8081" | grep -v grep || echo "Local cloud server not running."')
        print(res.stdout.decode("utf-8", errors="ignore"))


def _handle_tailscale(cfg: RouterConfig, action: str) -> None:
    if action == "install":
        remote = r"""set -e
/tmp/app/bin/pi "apk add --no-cache tailscale"
echo "Tailscale installed inside Alpine. Note: stock 5.10.138 kernel lacks CONFIG_TUN, so Tailscale runs in --tun=userspace-networking mode."
"""
        res = run_ssh(cfg, remote, timeout=180)
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "start":
        remote = r"""set -e
pkill -f "tailscaled" 2>/dev/null || true
(trap '' HUP; /tmp/app/bin/pi "nohup tailscaled --tun=userspace-networking --socks5-server=localhost:1055 --state=/mnt/app/tailscaled.state >/dev/null 2>&1 </dev/null &" >/tmp/tailscaled.log 2>&1 </dev/null &)
sleep 2
echo "tailscaled started (userspace-networking). Authenticate with: ssh airtel '/tmp/app/bin/pi tailscale up'"
"""
        res = run_ssh(cfg, remote, timeout=30)
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "stop":
        res = run_ssh(cfg, 'pkill -f "tailscaled" 2>/dev/null || true; echo "tailscaled stopped."')
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "remove":
        res = run_ssh(cfg, 'pkill -f "tailscaled" 2>/dev/null || true; /tmp/app/bin/pi "apk del tailscale" 2>/dev/null || true; echo "Tailscale removed."')
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "status":
        res = run_ssh(cfg, '/tmp/app/bin/pi "tailscale status" 2>&1 || echo "tailscaled not running."')
        print(res.stdout.decode("utf-8", errors="ignore"))
