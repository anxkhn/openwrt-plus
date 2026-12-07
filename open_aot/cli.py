"""CLI entrypoint for open-aot5222zy."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Optional

from . import __version__
from .addons import ADDONS, addon_action
from .config import get_config, save_env
from .router import (
    cmd_backup,
    cmd_debloat,
    cmd_install_os,
    cmd_prune,
    cmd_restore,
    cmd_ssh,
    cmd_status,
    cmd_unlock_ssh,
    cmd_unlock_ui,
    cmd_update,
)
from .toggles import TOGGLE_SPEC, list_toggles, set_toggle


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="open-aot",
        description="Open-source unlock, backup/restore, debloat, and Linux compute toolkit for Airtel Zyxel AOT5222ZY/AOT5221ZY routers.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--ip", help="Router IP (default: 192.168.1.1)")
    p.add_argument("-u", "--username", help="Router username (default: admin)")
    p.add_argument("-p", "--password", help="Router password (reads .env if omitted)")
    p.add_argument("--port", type=int, help="SSH port (default: 22)")

    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="Save router connection details to local .env (gitignored)")

    b = sub.add_parser("backup", help="Full read-only backup of config, /etc, /config, and optional MTD partitions")
    b.add_argument("--full-mtd", action="store_true", help="Also dump uboot, env, pon_info, mrd, and DTBs")
    b.add_argument("-o", "--out", type=Path, help="Output directory")

    sub.add_parser("unlock-ssh", help="Enable superadmin (UserLevel=0) and LAN SSH via encrypted config restore")
    sub.add_parser("unlock-ui", help="Unlock hidden Zyxel Web UI pages persistently via ccctest + /etc/rc.local")

    d = sub.add_parser("debloat", help="Sinkhole Airtel TR-069 / TR-369 Corteca / MQTT remote-control domains")
    d.add_argument("--disable-cwmp", action="store_true", help="Also set ManagementServer.EnableCWMP=0 via ccctest")

    sub.add_parser("install-os", help="Install persistent Alpine Linux aarch64 compute OS on /tmp/app/alpine")
    sub.add_parser("update", help="Update Alpine Linux packages (apk update && apk upgrade)")
    sub.add_parser("prune", help="Clear apk/Python caches and old reboot logs on /tmp/app")
    sub.add_parser("status", help="Show live hardware, temp, storage, debloat, OS, and addon status")

    sub.add_parser("ssh", help="Open interactive SSH shell to router OpenWrt host")
    sub.add_parser("pi", help="Open interactive shell inside the Alpine Linux compute environment")

    a = sub.add_parser("addon", help="Manage router addons (dashboard, adguard, cloud, tailscale)")
    a.add_argument("name", choices=ADDONS, help="Addon name")
    a.add_argument("action", choices=("install", "start", "stop", "status", "remove"), help="Action")

    sub.add_parser("toggles", help="Show current state of all native router toggles")
    t = sub.add_parser("toggle", help="Toggle a native router setting safely")
    t.add_argument("name", choices=tuple(TOGGLE_SPEC.keys()), help="Setting name")
    t.add_argument("value", help="Value (on/off or kHz for cpu-freq)")

    r = sub.add_parser("restore", help="Remove open-aot hooks/addons and optionally restore an original romfile.cfg")
    r.add_argument("--config", type=Path, help="Encrypted romfile.cfg backup to upload (reboots router)")
    r.add_argument("--wipe-app", action="store_true", help="Remove /tmp/app/alpine, /tmp/app/bin, and /tmp/app/addons")

    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    need_pw = args.command not in ("ssh", "pi")
    cfg = get_config(
        ip=args.ip,
        username=args.username,
        password=args.password,
        ssh_port=args.port,
        require_password=need_pw,
    )

    if args.command == "init":
        save_env(cfg)
        print(f"Saved router config to .env for {cfg.username}@{cfg.ip}:{cfg.ssh_port}")
        return 0
    if args.command == "backup":
        cmd_backup(cfg, full_mtd=args.full_mtd, out_dir=args.out)
        return 0
    if args.command == "unlock-ssh":
        cmd_unlock_ssh(cfg)
        return 0
    if args.command == "unlock-ui":
        cmd_unlock_ui(cfg)
        return 0
    if args.command == "debloat":
        cmd_debloat(cfg, disable_tr069_live=args.disable_cwmp)
        return 0
    if args.command == "install-os":
        cmd_install_os(cfg)
        return 0
    if args.command == "update":
        cmd_update(cfg)
        return 0
    if args.command == "prune":
        cmd_prune(cfg)
        return 0
    if args.command == "status":
        cmd_status(cfg)
        return 0
    if args.command == "ssh":
        return cmd_ssh(cfg, pi_shell=False)
    if args.command == "pi":
        return cmd_ssh(cfg, pi_shell=True)
    if args.command == "addon":
        addon_action(cfg, args.name, args.action)
        return 0
    if args.command == "toggles":
        list_toggles(cfg)
        return 0
    if args.command == "toggle":
        set_toggle(cfg, args.name, args.value)
        return 0
    if args.command == "restore":
        cmd_restore(cfg, config_cfg=args.config, wipe_app=args.wipe_app)
        return 0
    return 1
