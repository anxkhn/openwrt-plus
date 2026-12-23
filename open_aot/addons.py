"""Pluggable addon manager for /tmp/app (dashboard, adguard, zapret, cloud, tailscale)."""

from __future__ import annotations

import base64
from pathlib import Path

from .config import REPO_ROOT, RouterConfig, run_ssh, upload_file

ADDONS = ("dashboard", "adguard", "zapret", "cloud", "copyparty", "microbin", "gotify", "isp", "tailscale")


def addon_action(cfg: RouterConfig, name: str, action: str) -> None:
    if name not in ADDONS:
        raise ValueError(f"Unknown addon '{name}'. Available: {', '.join(ADDONS)}")

    if name == "dashboard":
        _handle_dashboard(cfg, action)
    elif name == "adguard":
        _handle_adguard(cfg, action)
    elif name == "zapret":
        _handle_zapret(cfg, action)
    elif name == "cloud":
        _handle_cloud(cfg, action)
    elif name == "copyparty":
        _handle_copyparty(cfg, action)
    elif name == "microbin":
        _handle_microbin(cfg, action)
    elif name == "gotify":
        _handle_gotify(cfg, action)
    elif name == "isp":
        _handle_isp(cfg, action)
    elif name == "tailscale":
        _handle_tailscale(cfg, action)


def _handle_dashboard(cfg: RouterConfig, action: str) -> None:
    server_src = REPO_ROOT / "addons" / "dashboard" / "server.py"
    if action in ("install", "start"):
        run_ssh(cfg, "mkdir -p /tmp/app/addons/dashboard /tmp/app/alpine/mnt/dashboard", timeout=20)
        upload_file(cfg, server_src, "/tmp/app/addons/dashboard/server.py")
        remote = f"""set -e
chmod +x /tmp/app/addons/dashboard/server.py
/tmp/app/bin/pi "apk info -e iptables-legacy iptables >/dev/null 2>&1 || apk add --no-cache iptables-legacy iptables"
/tmp/app/bin/pi "command -v iw >/dev/null 2>&1 || apk add --no-cache iw"
grep -q " /tmp/app/alpine/mnt/dashboard " /proc/mounts || mount --bind /tmp/app/addons/dashboard /tmp/app/alpine/mnt/dashboard
touch /tmp/app/alpine/mnt/host-hosts
grep -q " /tmp/app/alpine/mnt/host-hosts " /proc/mounts || mount --bind /etc/hosts /tmp/app/alpine/mnt/host-hosts
iptables -w 5 -C INPUT -i br0 -p tcp --dport 8080 -j ACCEPT 2>/dev/null || iptables -w 5 -I INPUT 1 -i br0 -p tcp --dport 8080 -j ACCEPT
if ps w | grep -q "[A]dGuardHome"; then
  iptables -w 5 -t nat -C PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null || iptables -w 5 -t nat -I PREROUTING 1 -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353
  iptables -w 5 -t nat -C PREROUTING -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null || iptables -w 5 -t nat -I PREROUTING 1 -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 5353
fi
for p in $(ps w | awk '$4 == "python3" || $5 == "python3" {{ if ($0 ~ /dashboard\/server\.py/) print $1 }}'); do kill "$p" 2>/dev/null || true; done
sleep 1
(trap '' HUP; /tmp/app/bin/pi "nohup python3 /mnt/dashboard/server.py --host 0.0.0.0 --port 8080 >/dev/null 2>&1 </dev/null &" >/tmp/dashboard.log 2>&1 </dev/null &)
sleep 2
ps w | grep "[d]ashboard/server.py" || true
echo "HomeGuard Dashboard running at http://{cfg.ip}:8080/ (default Admin PIN: 1234)"
"""
        res = run_ssh(cfg, remote, timeout=90)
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
mkdir -p /tmp/app/addons/adguard /tmp/adguard-work /tmp/adguard-dl
if [ ! -x /tmp/app/addons/adguard/AdGuardHome ]; then
  echo "Downloading latest AdGuard Home (linux_arm64)..."
  /tmp/app/bin/pi "curl -fsSL https://static.adguard.com/adguardhome/release/AdGuardHome_linux_arm64.tar.gz" \
    | tar xzf - -C /tmp/adguard-dl
  mv -f /tmp/adguard-dl/AdGuardHome/AdGuardHome /tmp/app/addons/adguard/AdGuardHome
  chmod +x /tmp/app/addons/adguard/AdGuardHome
  rm -rf /tmp/adguard-dl
fi
if [ ! -f /tmp/app/addons/adguard/AdGuardHome.yaml ]; then
  cat > /tmp/app/addons/adguard/AdGuardHome.yaml <<'YAML'
http:
  pprof:
    port: 6060
    enabled: false
  address: 0.0.0.0:3000
  session_ttl: 720h
users: []
dns:
  bind_hosts:
    - 0.0.0.0
    - "::"
  port: 5353
  upstream_dns:
    - https://cloudflare-dns.com/dns-query
    - tls://1dot1dot1dot1.cloudflare-dns.com
    - 1.1.1.1
    - 1.0.0.1
  bootstrap_dns:
    - 1.1.1.1
    - 1.0.0.1
  fallback_dns:
    - 1.1.1.1
    - 1.0.0.1
  cache_size: 4194304
  cache_optimistic: true
  protection_enabled: true
  filtering_enabled: true
  blocking_mode: default
filtering:
  filters_update_interval: 24
  safe_fs_patterns:
    - /tmp/app/addons/adguard/*.txt
filters:
  - enabled: true
    url: https://o0.pages.dev/Lite/adblock.txt
    name: 1Hosts (Lite)
    id: 1
querylog:
  enabled: true
  file_enabled: false
  interval: 24h
  size_memory: 1000
statistics:
  enabled: true
  interval: 24h
schema_version: 29
YAML
fi
/tmp/app/addons/adguard/AdGuardHome --version
echo "AdGuard Home installed with Cloudflare DNS (DoH/DoT/1.1.1.1) + 1Hosts (Lite)."
"""
        res = run_ssh(cfg, remote, timeout=180)
        print(res.stdout.decode("utf-8", errors="ignore"))
        if res.returncode != 0:
            raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))
    elif action == "start":
        remote = f"""set -e
mkdir -p /tmp/adguard-work
killall AdGuardHome 2>/dev/null || true
iptables -w 5 -C INPUT -i br0 -p tcp --dport 3000 -j ACCEPT 2>/dev/null || iptables -w 5 -I INPUT 1 -i br0 -p tcp --dport 3000 -j ACCEPT
iptables -w 5 -C INPUT -i br0 -p udp --dport 5353 -j ACCEPT 2>/dev/null || iptables -w 5 -I INPUT 1 -i br0 -p udp --dport 5353 -j ACCEPT
iptables -w 5 -C INPUT -i br0 -p tcp --dport 5353 -j ACCEPT 2>/dev/null || iptables -w 5 -I INPUT 1 -i br0 -p tcp --dport 5353 -j ACCEPT
(trap '' HUP; /tmp/app/addons/adguard/AdGuardHome --no-check-update -c /tmp/app/addons/adguard/AdGuardHome.yaml -w /tmp/adguard-work >/tmp/adguard.log 2>&1 </dev/null &)
sleep 3
if ! ps w | grep -q "[A]dGuardHome"; then
  while iptables -w 5 -t nat -D PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null; do :; done
  while iptables -w 5 -t nat -D PREROUTING -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null; do :; done
  if [ -x /tmp/app/bin/pi ]; then
    /tmp/app/bin/pi "while ip6tables-legacy -w 5 -t nat -D PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null; do :; done; while ip6tables-legacy -w 5 -t nat -D PREROUTING -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null; do :; done; while ip6tables-legacy -w 5 -D FORWARD -i br0 -p udp --dport 53 -j DROP 2>/dev/null; do :; done; while ip6tables-legacy -w 5 -D FORWARD -i br0 -p tcp --dport 53 -j DROP 2>/dev/null; do :; done" 2>/dev/null || true
  fi
  if [ -f /etc/dnsmasq.conf.bak ]; then cp -p /etc/dnsmasq.conf.bak /etc/dnsmasq.conf; fi
  killall dnsmasq 2>/dev/null || true; sleep 1; dnsmasq --interface=br0 || true
  echo "AdGuard Home failed to start; cleared DNS redirects and restored dnsmasq." >&2
  exit 1
fi
iptables -w 5 -t nat -C PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null || iptables -w 5 -t nat -I PREROUTING 1 -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353
iptables -w 5 -t nat -C PREROUTING -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null || iptables -w 5 -t nat -I PREROUTING 1 -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 5353
if [ -x /tmp/app/bin/pi ] && netstat -tuln 2>/dev/null | grep -q ':::5353'; then
  /tmp/app/bin/pi "ip6tables-legacy -w 5 -C INPUT -i br0 -p udp --dport 5353 -j ACCEPT 2>/dev/null || ip6tables-legacy -w 5 -I INPUT 1 -i br0 -p udp --dport 5353 -j ACCEPT" 2>/dev/null || true
  /tmp/app/bin/pi "ip6tables-legacy -w 5 -C INPUT -i br0 -p tcp --dport 5353 -j ACCEPT 2>/dev/null || ip6tables-legacy -w 5 -I INPUT 1 -i br0 -p tcp --dport 5353 -j ACCEPT" 2>/dev/null || true
  if /tmp/app/bin/pi "ip6tables-legacy -w 5 -t nat -C PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null || ip6tables-legacy -w 5 -t nat -I PREROUTING 1 -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353" 2>/dev/null && \
     /tmp/app/bin/pi "ip6tables-legacy -w 5 -t nat -C PREROUTING -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null || ip6tables-legacy -w 5 -t nat -I PREROUTING 1 -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 5353" 2>/dev/null; then
    /tmp/app/bin/pi "ip6tables-legacy -w 5 -C FORWARD -i br0 -p udp --dport 53 -j DROP 2>/dev/null || ip6tables-legacy -w 5 -I FORWARD 1 -i br0 -p udp --dport 53 -j DROP" 2>/dev/null || true
    /tmp/app/bin/pi "ip6tables-legacy -w 5 -C FORWARD -i br0 -p tcp --dport 53 -j DROP 2>/dev/null || ip6tables-legacy -w 5 -I FORWARD 1 -i br0 -p tcp --dport 53 -j DROP" 2>/dev/null || true
  fi
fi
[ -f /etc/dnsmasq.conf.bak ] || cp -p /etc/dnsmasq.conf /etc/dnsmasq.conf.bak 2>/dev/null || true
cat > /etc/dnsmasq.conf <<'DNSCONF'
no-resolv
server=127.0.0.1#5353
# BEGIN_AIRTEL_REMOTE_BLOCK
address=/tms.airtelbroadband.in/0.0.0.0
address=/verne.corteca.airtelbroadband.in/0.0.0.0
address=/broadband-mqtt.airtel.com/0.0.0.0
# END_AIRTEL_REMOTE_BLOCK
DNSCONF
killall dnsmasq 2>/dev/null || true
sleep 1
dnsmasq --interface=br0
ps w | grep AdGuardHome | grep -v grep || true
echo "AdGuard Home UI: http://{cfg.ip}:3000 (LAN DNS :53 -> :5353, Cloudflare DoH + 1Hosts Lite)"
"""
        res = run_ssh(cfg, remote, timeout=60)
        print(res.stdout.decode("utf-8", errors="ignore"))
        if res.returncode != 0:
            raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))
    elif action == "stop":
        res = run_ssh(
            cfg,
            'set -e; '
            'while iptables -w 5 -t nat -D PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null; do :; done; '
            'while iptables -w 5 -t nat -D PREROUTING -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null; do :; done; '
            'while iptables -w 5 -D INPUT -i br0 -p tcp --dport 3000 -j ACCEPT 2>/dev/null; do :; done; '
            'while iptables -w 5 -D INPUT -i br0 -p udp --dport 5353 -j ACCEPT 2>/dev/null; do :; done; '
            'while iptables -w 5 -D INPUT -i br0 -p tcp --dport 5353 -j ACCEPT 2>/dev/null; do :; done; '
            'if [ -x /tmp/app/bin/pi ]; then '
            '/tmp/app/bin/pi "while ip6tables-legacy -w 5 -t nat -D PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null; do :; done; '
            'while ip6tables-legacy -w 5 -t nat -D PREROUTING -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null; do :; done; '
            'while ip6tables-legacy -w 5 -D FORWARD -i br0 -p udp --dport 53 -j DROP 2>/dev/null; do :; done; '
            'while ip6tables-legacy -w 5 -D FORWARD -i br0 -p tcp --dport 53 -j DROP 2>/dev/null; do :; done; '
            'while ip6tables-legacy -w 5 -D INPUT -i br0 -p udp --dport 5353 -j ACCEPT 2>/dev/null; do :; done; '
            'while ip6tables-legacy -w 5 -D INPUT -i br0 -p tcp --dport 5353 -j ACCEPT 2>/dev/null; do :; done" 2>/dev/null || true; fi; '
            'if [ -f /etc/dnsmasq.conf.bak ]; then cp -p /etc/dnsmasq.conf.bak /etc/dnsmasq.conf; fi; '
            'killall dnsmasq 2>/dev/null || true; sleep 1; dnsmasq --interface=br0; '
            'killall AdGuardHome 2>/dev/null || true; '
            'echo "AdGuard Home stopped and dnsmasq restored."',
            timeout=60,
        )
        print(res.stdout.decode("utf-8", errors="ignore"))
        if res.returncode != 0:
            raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))
    elif action == "remove":
        _handle_adguard(cfg, "stop")
        res = run_ssh(cfg, 'rm -rf /tmp/app/addons/adguard /tmp/adguard-work; echo "AdGuard Home removed."')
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


def _handle_copyparty(cfg: RouterConfig, action: str) -> None:
    if action == "install":
        remote = r"""set -e
mkdir -p /tmp/app/addons/copyparty /tmp/app/shared/cloud
if [ ! -f /tmp/app/addons/copyparty/copyparty-sfx.py ]; then
  echo "Downloading latest copyparty-sfx.py..."
  /tmp/app/bin/pi "curl -fsSL https://github.com/9001/copyparty/releases/latest/download/copyparty-sfx.py" \
    > /tmp/app/addons/copyparty/copyparty-sfx.py
  chmod +x /tmp/app/addons/copyparty/copyparty-sfx.py
fi
ls -l /tmp/app/addons/copyparty/copyparty-sfx.py
echo "copyparty installed at /tmp/app/addons/copyparty/copyparty-sfx.py"
"""
        res = run_ssh(cfg, remote, timeout=120)
        print(res.stdout.decode("utf-8", errors="ignore"))
        if res.returncode != 0:
            raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))
    elif action == "start":
        remote = f"""set -e
mkdir -p /tmp/app/addons/copyparty /tmp/app/shared/cloud /tmp/app/alpine/mnt/copyparty /tmp/usb
grep -q " /tmp/app/alpine/mnt/copyparty " /proc/mounts || mount --bind /tmp/app/addons/copyparty /tmp/app/alpine/mnt/copyparty
USB_DEV=""
for d in /dev/sda1 /dev/sda /dev/sdb1; do
  if [ -b "$d" ]; then USB_DEV="$d"; break; fi
done
if [ -n "$USB_DEV" ]; then
  grep -q " /tmp/usb " /proc/mounts || mount "$USB_DEV" /tmp/usb || true
  mkdir -p /tmp/app/alpine/mnt/usb
  grep -q " /tmp/app/alpine/mnt/usb " /proc/mounts || mount --bind /tmp/usb /tmp/app/alpine/mnt/usb
  VOL_ARG="-v /mnt/usb::rw"
  echo "copyparty serving USB drive ($USB_DEV) at /mnt/usb"
else
  VOL_ARG="-v /mnt/app/cloud::rw"
  echo "copyparty serving internal /tmp/app/shared/cloud (plug a USB 3.0 drive and restart to serve USB)"
fi
pkill -f "copyparty-sfx.py" 2>/dev/null || true
sleep 1
iptables -C INPUT -i br0 -p tcp --dport 3923 -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -i br0 -p tcp --dport 3923 -j ACCEPT
(trap '' HUP; /tmp/app/bin/pi "nohup python3 /mnt/copyparty/copyparty-sfx.py -i 0.0.0.0 -p 3923 --no-thumb --hist /tmp/copyparty-hist $VOL_ARG >/tmp/copyparty.log 2>&1 </dev/null &" >/dev/null 2>&1 </dev/null &)
sleep 3
ps w | grep copyparty | grep -v grep || true
echo "copyparty Web Cloud / WebDAV running at http://{cfg.ip}:3923/"
"""
        res = run_ssh(cfg, remote, timeout=45)
        print(res.stdout.decode("utf-8", errors="ignore"))
        if res.returncode != 0:
            raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))
    elif action == "stop":
        res = run_ssh(cfg, 'pkill -f "copyparty-sfx.py" 2>/dev/null || true; echo "copyparty stopped."')
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "remove":
        res = run_ssh(
            cfg,
            'pkill -f "copyparty-sfx.py" 2>/dev/null || true; '
            'umount /tmp/app/alpine/mnt/copyparty 2>/dev/null || true; '
            'rm -rf /tmp/app/addons/copyparty; echo "copyparty removed."',
        )
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "status":
        res = run_ssh(cfg, 'ps w | grep "copyparty-sfx.py" | grep -v grep || echo "copyparty not running."')
        print(res.stdout.decode("utf-8", errors="ignore"))


def _handle_microbin(cfg: RouterConfig, action: str) -> None:
    if action in ("install", "start"):
        remote = f"""set -e
mkdir -p /tmp/app/addons/microbin /tmp/app/alpine/mnt/microbin
if [ ! -x /tmp/app/addons/microbin/microbin ]; then
  mkdir -p /tmp/mb-dl
  /tmp/app/bin/pi "curl -fsSL https://github.com/szabodanika/microbin/releases/download/v2.1.0/microbin-v2.1.0-aarch64-unknown-linux-musl.tar.gz" | tar xzf - -C /tmp/mb-dl
  find /tmp/mb-dl -name microbin -type f -exec mv -f {{}} /tmp/app/addons/microbin/microbin \\;
  chmod +x /tmp/app/addons/microbin/microbin
  rm -rf /tmp/mb-dl
fi
grep -q " /tmp/app/alpine/mnt/microbin " /proc/mounts || mount --bind /tmp/app/addons/microbin /tmp/app/alpine/mnt/microbin
iptables -w 5 -C INPUT -i br0 -p tcp --dport 8082 -j ACCEPT 2>/dev/null || iptables -w 5 -I INPUT 1 -i br0 -p tcp --dport 8082 -j ACCEPT
for p in $(ps w | awk '/[m]icrobin/{{print $1}}'); do kill "$p" 2>/dev/null || true; done
(trap '' HUP; /tmp/app/bin/pi "mkdir -p /tmp/microbin-data && cd /tmp/microbin-data && nohup /mnt/microbin/microbin --bind 0.0.0.0 --port 8082 --public-path http://{cfg.ip}:8082 --enable-burn-after --editable --no-listing >/tmp/microbin.log 2>&1 </dev/null &" >/dev/null 2>&1 </dev/null &)
sleep 2
echo "MicroBin running at http://{cfg.ip}:8082/"
"""
        res = run_ssh(cfg, remote, timeout=120)
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "stop":
        res = run_ssh(cfg, 'for p in $(ps w | awk "/[m]icrobin/{print \\$1}"); do kill "$p" 2>/dev/null || true; done; echo "MicroBin stopped."')
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "remove":
        res = run_ssh(cfg, 'for p in $(ps w | awk "/[m]icrobin/{print \\$1}"); do kill "$p" 2>/dev/null || true; done; umount /tmp/app/alpine/mnt/microbin 2>/dev/null || true; rm -rf /tmp/app/addons/microbin; echo "MicroBin removed."')
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "status":
        res = run_ssh(cfg, 'ps w | grep "[m]icrobin" || echo "MicroBin not running."')
        print(res.stdout.decode("utf-8", errors="ignore"))


def _handle_gotify(cfg: RouterConfig, action: str) -> None:
    if action in ("install", "start"):
        remote = f"""set -e
mkdir -p /tmp/app/addons/gotify /tmp/app/alpine/mnt/gotify
/tmp/app/bin/pi "command -v gotify-server >/dev/null 2>&1 || apk add --no-cache gotify"
grep -q " /tmp/app/alpine/mnt/gotify " /proc/mounts || mount --bind /tmp/app/addons/gotify /tmp/app/alpine/mnt/gotify
iptables -w 5 -C INPUT -i br0 -p tcp --dport 8085 -j ACCEPT 2>/dev/null || iptables -w 5 -I INPUT 1 -i br0 -p tcp --dport 8085 -j ACCEPT
for p in $(ps w | awk '/[g]otify-server/{{print $1}}'); do kill "$p" 2>/dev/null || true; done
(trap '' HUP; /tmp/app/bin/pi "GOTIFY_SERVER_PORT=8085 GOTIFY_DATABASE_CONNECTION=/mnt/gotify/gotify.db GOTIFY_UPLOADEDIMAGESDIR=/tmp/gotify-images nohup /usr/bin/gotify-server >/tmp/gotify.log 2>&1 </dev/null &" >/dev/null 2>&1 </dev/null &)
sleep 2
echo "Gotify running at http://{cfg.ip}:8085/ (default login: admin/admin)"
"""
        res = run_ssh(cfg, remote, timeout=120)
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "stop":
        res = run_ssh(cfg, 'for p in $(ps w | awk "/[g]otify-server/{print \\$1}"); do kill "$p" 2>/dev/null || true; done; echo "Gotify stopped."')
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "remove":
        res = run_ssh(cfg, 'for p in $(ps w | awk "/[g]otify-server/{print \\$1}"); do kill "$p" 2>/dev/null || true; done; /tmp/app/bin/pi "apk del gotify" 2>/dev/null || true; echo "Gotify removed."')
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "status":
        res = run_ssh(cfg, 'ps w | grep "[g]otify-server" || echo "Gotify not running."')
        print(res.stdout.decode("utf-8", errors="ignore"))


def _handle_isp(cfg: RouterConfig, action: str) -> None:
    src = REPO_ROOT / "addons" / "isp_monitor" / "monitor.py"
    if action in ("install", "start"):
        run_ssh(cfg, "mkdir -p /tmp/app/addons/isp_monitor /tmp/app/alpine/mnt/isp", timeout=20)
        upload_file(cfg, src, "/tmp/app/addons/isp_monitor/monitor.py")
        remote = f"""set -e
chmod +x /tmp/app/addons/isp_monitor/monitor.py
grep -q " /tmp/app/alpine/mnt/isp " /proc/mounts || mount --bind /tmp/app/addons/isp_monitor /tmp/app/alpine/mnt/isp
iptables -w 5 -C INPUT -i br0 -p tcp --dport 8086 -j ACCEPT 2>/dev/null || iptables -w 5 -I INPUT 1 -i br0 -p tcp --dport 8086 -j ACCEPT
for p in $(ps w | awk '$4 == "python3" || $5 == "python3" {{ if ($0 ~ /isp\/monitor\.py/) print $1 }}'); do kill "$p" 2>/dev/null || true; done
(trap '' HUP; /tmp/app/bin/pi "nohup python3 /mnt/isp/monitor.py --host 0.0.0.0 --port 8086 --interval 30 >/tmp/isp.log 2>&1 </dev/null &" >/dev/null 2>&1 </dev/null &)
sleep 2
echo "ISP Uptime & Ping Logger running at http://{cfg.ip}:8086/"
"""
        res = run_ssh(cfg, remote, timeout=60)
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "stop":
        res = run_ssh(cfg, 'for p in $(ps w | awk \'$4 == "python3" || $5 == "python3" { if ($0 ~ /isp\\/monitor\\.py/) print $1 }\'); do kill "$p" 2>/dev/null || true; done; echo "ISP monitor stopped."')
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "remove":
        res = run_ssh(cfg, 'for p in $(ps w | awk \'$4 == "python3" || $5 == "python3" { if ($0 ~ /isp\\/monitor\\.py/) print $1 }\'); do kill "$p" 2>/dev/null || true; done; rm -rf /tmp/app/addons/isp_monitor; echo "ISP monitor removed."')
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "status":
        res = run_ssh(cfg, 'ps w | grep "[i]sp/monitor.py" || echo "ISP monitor not running."')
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


def _handle_zapret(cfg: RouterConfig, action: str) -> None:
    """Install and manage zapret tpws transparent TLS SNI DPI bypass (IPv4 + IPv6)."""
    if action == "install":
        remote = r"""set -e
mkdir -p /tmp/app/addons/zapret /tmp/app/alpine/mnt/zapret
grep -q " /tmp/app/alpine/mnt/zapret " /proc/mounts || mount --bind /tmp/app/addons/zapret /tmp/app/alpine/mnt/zapret
/tmp/app/bin/pi '
  curl -fsSL --max-time 60 -o /tmp/zapret.tar.gz https://github.com/bol-van/zapret/releases/download/v72.13/zapret-v72.13-openwrt-embedded.tar.gz
  rm -rf /tmp/zapret-extract && mkdir -p /tmp/zapret-extract
  tar xzf /tmp/zapret.tar.gz -C /tmp/zapret-extract
'
TPWS_SRC=$(find /tmp/app/alpine/tmp/zapret-extract -name tpws | grep -E 'arm64|aarch64' | head -n 1)
[ -n "$TPWS_SRC" ] || { echo "arm64 tpws binary not found in archive" >&2; exit 1; }
cp -f "$TPWS_SRC" /tmp/app/addons/zapret/tpws
chmod +x /tmp/app/addons/zapret/tpws
rm -rf /tmp/app/alpine/tmp/zapret.tar.gz /tmp/app/alpine/tmp/zapret-extract
if [ ! -f /tmp/app/addons/zapret/hosts.txt ]; then
cat > /tmp/app/addons/zapret/hosts.txt <<'HOSTS'
api.themoviedb.org
themoviedb.org
www.themoviedb.org
image.tmdb.org
tmdb.org
HOSTS
fi
cat > /tmp/app/bin/zapret-ip-sync.sh <<'SYNCEOF'
#!/bin/sh
PORT="1080"
[ -f /mnt/zapret/hosts.txt ] || exit 0
netstat -tuln 2>/dev/null | grep -q ":$PORT " || exit 0
RESOLVED=$(python3 - <<'PY'
import json, os, socket, struct, time

CACHE = "/tmp/tpws-seen.json"
TTL = 86400
now = int(time.time())
try:
    with open(CACHE) as f:
        seen = json.load(f)
except Exception:
    seen = {"v4": {}, "v6": {}}

def dns_query(domain, qtype):
    tid = os.urandom(2)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in domain.strip(".").split(".")) + b"\x00"
    pkt = tid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + struct.pack("!HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(pkt, ("127.0.0.1", 5353))
        data, _ = s.recvfrom(2048)
    except Exception:
        return []
    finally:
        s.close()
    if len(data) < 12:
        return []
    qdcount, ancount = struct.unpack("!HH", data[4:8])
    pos = 12
    for _ in range(qdcount):
        while pos < len(data):
            l = data[pos]
            if l == 0:
                pos += 1; break
            if (l & 0xC0) == 0xC0:
                pos += 2; break
            pos += l + 1
        pos += 4
    out = []
    for _ in range(ancount):
        if pos >= len(data):
            break
        if (data[pos] & 0xC0) == 0xC0:
            pos += 2
        else:
            while pos < len(data) and data[pos] != 0:
                pos += data[pos] + 1
            pos += 1
        if pos + 10 > len(data):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[pos:pos+10])
        pos += 10
        rdata = data[pos:pos+rdlen]
        pos += rdlen
        if rtype == 1 and rdlen == 4:
            ip = socket.inet_ntop(socket.AF_INET, rdata)
            if ip != "0.0.0.0":
                out.append(ip)
        elif rtype == 28 and rdlen == 16:
            ip = socket.inet_ntop(socket.AF_INET6, rdata)
            if ip != "::":
                out.append(ip)
    return out

with open("/mnt/zapret/hosts.txt") as f:
    hosts = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]

for h in hosts:
    for ip in dns_query(h, 1):
        seen["v4"][ip] = now
    for ip in dns_query(h, 28):
        seen["v6"][ip] = now

seen["v4"] = {k: v for k, v in seen["v4"].items() if now - v < TTL}
seen["v6"] = {k: v for k, v in seen["v6"].items() if now - v < TTL}
with open(CACHE, "w") as f:
    json.dump(seen, f)

print("V4:" + " ".join(sorted(seen["v4"])))
print("V6:" + " ".join(sorted(seen["v6"])))
PY
)
V4_IPS=$(printf '%s\n' "$RESOLVED" | awk -F'V4:' '/^V4:/{print $2}')
V6_IPS=$(printf '%s\n' "$RESOLVED" | awk -F'V6:' '/^V6:/{print $2}')
if [ -n "$V4_IPS" ]; then
  iptables-legacy -w 5 -t nat -N TPWS_BYPASS 2>/dev/null || true
  iptables-legacy -w 5 -t nat -F TPWS_BYPASS
  for ip in $V4_IPS; do
    iptables-legacy -w 5 -t nat -A TPWS_BYPASS -d "$ip" -p tcp --dport 443 -j REDIRECT --to-ports "$PORT"
  done
  iptables-legacy -w 5 -t nat -C PREROUTING -i br0 -p tcp --dport 443 -j TPWS_BYPASS 2>/dev/null || \
    iptables-legacy -w 5 -t nat -I PREROUTING 1 -i br0 -p tcp --dport 443 -j TPWS_BYPASS
fi
if [ -n "$V6_IPS" ]; then
  ip6tables-legacy -w 5 -t nat -N TPWS_BYPASS 2>/dev/null || true
  ip6tables-legacy -w 5 -t nat -F TPWS_BYPASS
  for ip6 in $V6_IPS; do
    ip6tables-legacy -w 5 -t nat -A TPWS_BYPASS -d "$ip6" -p tcp --dport 443 -j REDIRECT --to-ports "$PORT"
  done
  ip6tables-legacy -w 5 -t nat -C PREROUTING -i br0 -p tcp --dport 443 -j TPWS_BYPASS 2>/dev/null || \
    ip6tables-legacy -w 5 -t nat -I PREROUTING 1 -i br0 -p tcp --dport 443 -j TPWS_BYPASS
fi
SYNCEOF
chmod +x /tmp/app/bin/zapret-ip-sync.sh
cat > /tmp/app/bin/zapret-tpws.sh <<'TPWSEOF'
#!/bin/sh
set -e
HOSTS_FILE="/tmp/app/addons/zapret/hosts.txt"
TPWS_BIN="/tmp/app/addons/zapret/tpws"
PORT="1080"
[ -x "$TPWS_BIN" ] || exit 0
[ -f "$HOSTS_FILE" ] || exit 0
iptables -w 5 -C INPUT -i br0 -p tcp --dport "$PORT" -j ACCEPT 2>/dev/null || \
  iptables -w 5 -I INPUT 1 -i br0 -p tcp --dport "$PORT" -j ACCEPT
if [ -x /tmp/app/bin/pi ]; then
  /tmp/app/bin/pi "ip6tables-legacy -w 5 -C INPUT -i br0 -p tcp --dport $PORT -j ACCEPT 2>/dev/null || ip6tables-legacy -w 5 -I INPUT 1 -i br0 -p tcp --dport $PORT -j ACCEPT" 2>/dev/null || true
fi
if ! pidof tpws >/dev/null 2>&1; then
  "$TPWS_BIN" --daemon --pidfile=/tmp/tpws.pid \
    --bind-addr=192.168.1.1 \
    --bind-iface6=br0 --bind-linklocal=unwanted \
    --port="$PORT" \
    --hostlist="$HOSTS_FILE" \
    --tlsrec=sni --split-pos=1,midsld
  sleep 1
fi
pidof tpws >/dev/null 2>&1 || { echo "tpws failed to start" >&2; exit 1; }
[ -x /tmp/app/bin/pi ] && /tmp/app/bin/pi /mnt/bin/zapret-ip-sync.sh
TPWSEOF
chmod +x /tmp/app/bin/zapret-tpws.sh
/tmp/app/bin/zapret-tpws.sh
if [ -f /tmp/app/bin/boot.sh ] && ! grep -q 'zapret-tpws.sh' /tmp/app/bin/boot.sh; then
  printf '\n# Start zapret tpws transparent SNI DPI bypass for ISP-reset domains\nmkdir -p /tmp/app/alpine/mnt/zapret && grep -q " /tmp/app/alpine/mnt/zapret " /proc/mounts || mount --bind /tmp/app/addons/zapret /tmp/app/alpine/mnt/zapret\n/tmp/app/bin/zapret-tpws.sh >/tmp/zapret-tpws.log 2>&1 || true\n' >> /tmp/app/bin/boot.sh
fi
/tmp/app/bin/pi '(crontab -l 2>/dev/null | grep -v "zapret-ip-sync.sh"; echo "*/15 * * * * /mnt/bin/zapret-ip-sync.sh >/dev/null 2>&1") | crontab -' 2>/dev/null || true
sync
echo "zapret tpws installed and running on :1080 (hostlist: /tmp/app/addons/zapret/hosts.txt)."
"""
        res = run_ssh(cfg, remote, timeout=120)
        print(res.stdout.decode("utf-8", errors="ignore"))
        if res.returncode != 0:
            raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))
    elif action == "start":
        res = run_ssh(cfg, "/tmp/app/bin/zapret-tpws.sh && echo 'zapret tpws running on :1080.'", timeout=60)
        print(res.stdout.decode("utf-8", errors="ignore"))
        if res.returncode != 0:
            raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))
    elif action == "stop":
        res = run_ssh(
            cfg,
            'while iptables -w 5 -t nat -D PREROUTING -i br0 -p tcp --dport 443 -j TPWS_BYPASS 2>/dev/null; do :; done; '
            'iptables -w 5 -t nat -F TPWS_BYPASS 2>/dev/null || true; '
            'iptables -w 5 -t nat -X TPWS_BYPASS 2>/dev/null || true; '
            'while iptables -w 5 -D INPUT -i br0 -p tcp --dport 1080 -j ACCEPT 2>/dev/null; do :; done; '
            'if [ -x /tmp/app/bin/pi ]; then '
            '/tmp/app/bin/pi "while ip6tables-legacy -w 5 -t nat -D PREROUTING -i br0 -p tcp --dport 443 -j TPWS_BYPASS 2>/dev/null; do :; done; '
            'ip6tables-legacy -w 5 -t nat -F TPWS_BYPASS 2>/dev/null || true; '
            'ip6tables-legacy -w 5 -t nat -X TPWS_BYPASS 2>/dev/null || true; '
            'while ip6tables-legacy -w 5 -D INPUT -i br0 -p tcp --dport 1080 -j ACCEPT 2>/dev/null; do :; done" 2>/dev/null || true; fi; '
            'killall tpws 2>/dev/null || true; echo "zapret tpws stopped and NAT bypass rules removed."',
            timeout=60,
        )
        print(res.stdout.decode("utf-8", errors="ignore"))
        if res.returncode != 0:
            raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))
    elif action == "remove":
        _handle_zapret(cfg, "stop")
        res = run_ssh(
            cfg,
            'umount /tmp/app/alpine/mnt/zapret 2>/dev/null || true; '
            'rm -rf /tmp/app/addons/zapret /tmp/app/bin/zapret-tpws.sh /tmp/app/bin/zapret-ip-sync.sh; '
            '/tmp/app/bin/pi "(crontab -l 2>/dev/null | grep -v zapret-ip-sync.sh) | crontab -" 2>/dev/null || true; '
            'echo "zapret removed."',
            timeout=30,
        )
        print(res.stdout.decode("utf-8", errors="ignore"))
    elif action == "status":
        res = run_ssh(
            cfg,
            'ps w | grep "[t]pws" || echo "zapret tpws not running."; '
            'iptables -t nat -L TPWS_BYPASS -n -v 2>/dev/null | head -n 15 || true',
            timeout=20,
        )
        print(res.stdout.decode("utf-8", errors="ignore"))
