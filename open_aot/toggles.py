"""Inspect and toggle native Zyxel/Airtel router settings safely via ccctest, /etc/hosts, and sysfs."""

from __future__ import annotations

from .config import RouterConfig, run_ssh
from .router import AIRTEL_BLOCK_BEGIN, AIRTEL_BLOCK_END, build_airtel_dnsmasq_block

TOGGLE_SPEC = {
    "debug-ui": "Unlock hidden Zyxel Web UI pages (X_5067F0_DebugVersionFlag: on/off)",
    "airtel-sinkhole": "Block Airtel TR-069 / TR-369 Corteca / MQTT domains in /etc/hosts (on/off)",
    "cwmp": "Airtel TR-069 CWMP auto-configuration client (on/off)",
    "telnet-lan": "LAN Telnet remote management interface (on/off)",
    "ftp-lan": "LAN FTP server remote management interface (on/off)",
    "cpu-freq": "CPU clock frequency in kHz (500000|600000|800000|1000000|1100000|1200000)",
}

VALID_FREQS = ("500000", "600000", "800000", "1000000", "1100000", "1200000")


def list_toggles(cfg: RouterConfig) -> None:
    script = r"""
ccc_get() {
  /usr/bin/ccctest -f /proc/self/fd/0 2>&1 <<EOF | awk -F= '/^[[:space:]]*Value=/{print $2; exit}'
RDMNAME config;
REQUEST;
SEL $1;
GET $2;
SEND;
EOF
}
echo "=== NATIVE ROUTER TOGGLES ==="
echo "debug-ui        = $(ccc_get InternetGatewayDevice.DeviceInfo X_5067F0_DebugVersionFlag)"
echo "cwmp            = $(ccc_get InternetGatewayDevice.ManagementServer EnableCWMP)"
echo "ssh-interface   = $(ccc_get InternetGatewayDevice.X_5067F0_RemoteMGMT.SSH Interface)"
echo "telnet-lan      = $(ccc_get InternetGatewayDevice.X_5067F0_RemoteMGMT.TELNET Interface)"
echo "ftp-lan         = $(ccc_get InternetGatewayDevice.X_5067F0_RemoteMGMT.FTP Interface)"
grep -q 'BEGIN_AIRTEL_REMOTE_BLOCK' /etc/dnsmasq.conf 2>/dev/null && echo "airtel-sinkhole = on" || echo "airtel-sinkhole = off"
echo "cpu-freq        = $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null || echo n/a) kHz"
echo "soc-temp        = $(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo n/a) mC"
"""
    res = run_ssh(cfg, script, timeout=30)
    print(res.stdout.decode("utf-8", errors="ignore"))
    if res.returncode != 0:
        raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))


def set_toggle(cfg: RouterConfig, name: str, value: str) -> None:
    if name not in TOGGLE_SPEC:
        raise ValueError(f"Unknown toggle '{name}'. Available: {', '.join(TOGGLE_SPEC)}")

    val = value.strip().lower()

    if name == "cpu-freq":
        if val not in VALID_FREQS:
            raise ValueError(f"Invalid cpu-freq '{val}'. Choose one of: {', '.join(VALID_FREQS)}")
        cmd = f"echo {val} > /sys/devices/system/cpu/cpu0/cpufreq/scaling_setspeed && cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq"
    elif name == "airtel-sinkhole":
        if val not in ("on", "off"):
            raise ValueError("airtel-sinkhole requires 'on' or 'off'")
        if val == "on":
            block = build_airtel_dnsmasq_block().rstrip()
            cmd = f"""if ! grep -q '{AIRTEL_BLOCK_BEGIN}' /etc/dnsmasq.conf 2>/dev/null; then
cat >> /etc/dnsmasq.conf <<'EOF'

{block}
EOF
fi
killall -HUP dnsmasq 2>/dev/null || true
echo "airtel-sinkhole=on"
"""
        else:
            cmd = f"""awk '/{AIRTEL_BLOCK_BEGIN}/{{skip=1;next}} /{AIRTEL_BLOCK_END}/{{skip=0;next}} !skip{{print}}' /etc/dnsmasq.conf > /tmp/dnsmasq.conf.clean && mv -f /tmp/dnsmasq.conf.clean /etc/dnsmasq.conf && (killall -HUP dnsmasq 2>/dev/null || true) && echo "airtel-sinkhole=off" """
    elif name in ("debug-ui", "cwmp"):
        if val not in ("on", "off"):
            raise ValueError(f"{name} requires 'on' or 'off'")
        bval = "1" if val == "on" else "0"
        if name == "debug-ui":
            sel, param = "InternetGatewayDevice.DeviceInfo", "X_5067F0_DebugVersionFlag"
        else:
            sel, param = "InternetGatewayDevice.ManagementServer", "EnableCWMP"
        cmd = f"""/usr/bin/ccctest -f /proc/self/fd/0 2>&1 <<'CCC'
RDMNAME config;
REQUEST;
SEL {sel};
SET {param} boolean {bval};
SEND;
REQUEST;
SEL {sel};
GET {param};
SEND;
CCC
"""
    elif name in ("telnet-lan", "ftp-lan"):
        if val not in ("on", "off"):
            raise ValueError(f"{name} requires 'on' or 'off'")
        iface = "LAN" if val == "on" else "Disable"
        sub = "TELNET" if name == "telnet-lan" else "FTP"
        cmd = f"""/usr/bin/ccctest -f /proc/self/fd/0 2>&1 <<'CCC'
RDMNAME config;
REQUEST;
SEL InternetGatewayDevice.X_5067F0_RemoteMGMT.{sub};
SET Interface string {iface};
SEND;
REQUEST;
SEL InternetGatewayDevice.X_5067F0_RemoteMGMT.{sub};
GET Interface;
SEND;
CCC
"""
    else:
        raise ValueError(f"Unhandled toggle: {name}")

    res = run_ssh(cfg, cmd, timeout=30)
    print(res.stdout.decode("utf-8", errors="ignore"))
    if res.returncode != 0:
        raise RuntimeError(res.stderr.decode("utf-8", errors="ignore"))
