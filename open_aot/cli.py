"""CLI entrypoint for open-aot5222zy."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Optional

from . import __version__
from .addons import ADDONS, addon_action
from .blocklist import add_blocklist, load_blocklists, sync_blocklists
from .config import get_config, save_env
from .router import (
    cmd_backup,
    cmd_cfg_download,
    cmd_cfg_upload,
    cmd_debloat,
    cmd_install_os,
    cmd_prune,
    cmd_restore,
    cmd_ssh,
    cmd_status,
    cmd_unlock_ssh,
    cmd_unlock_ui,
    cmd_update,
    cmd_voip_bridge,
)
from .toggles import TOGGLE_SPEC, list_toggles, set_toggle
from .zyxel import ZYXEL_CONFIG_KEY, decrypt_cfg, encrypt_xml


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

    a = sub.add_parser("addon", help="Manage router addons (dashboard, adguard, zapret, cloud, tailscale)")
    a.add_argument("name", choices=ADDONS, help="Addon name")
    a.add_argument("action", choices=("install", "start", "stop", "status", "remove"), help="Action")

    sub.add_parser("toggles", help="Show current state of all native router toggles")
    t = sub.add_parser("toggle", help="Toggle a native router setting safely")
    t.add_argument("name", choices=tuple(TOGGLE_SPEC.keys()), help="Setting name")
    t.add_argument("value", help="Value (on/off or kHz for cpu-freq)")

    r = sub.add_parser("restore", help="Remove open-aot hooks/addons and optionally restore an original romfile.cfg")
    r.add_argument("--config", type=Path, help="Encrypted romfile.cfg backup to upload (reboots router)")
    r.add_argument("--wipe-app", action="store_true", help="Remove /tmp/app/alpine, /tmp/app/bin, and /tmp/app/addons")

    vb = sub.add_parser("voip-bridge", help="Bridge Airtel VoIP VLAN (nas0_660) to LAN SIP softphones (0 MiB RAM)")
    vb.add_argument("--subnet", default="10.5.0.0/16", help="Airtel IMS subnet (default: 10.5.0.0/16)")
    vb.add_argument("--ims-domain", default="mu.ims.airtel.in", help="IMS registrar domain")
    vb.add_argument("--ims-proxy", default="10.5.109.197", help="IMS outbound proxy IP")

    cd = sub.add_parser("cfg-download", help="Download raw encrypted romfile.cfg from router")
    cd.add_argument("-o", "--output", type=Path, required=True, help="Output .cfg path")

    cdec = sub.add_parser("cfg-decrypt", help="Decrypt AES-256-CBC romfile.cfg to editable TR-069 XML")
    cdec.add_argument("-i", "--input", type=Path, required=True, help="Input encrypted .cfg")
    cdec.add_argument("-o", "--output", type=Path, required=True, help="Output .xml path")
    cdec.add_argument("-k", "--key", default=ZYXEL_CONFIG_KEY, help="AES-256-CBC passphrase")

    cenc = sub.add_parser("cfg-encrypt", help="Encrypt edited TR-069 XML back to Salted__ romfile.cfg")
    cenc.add_argument("-i", "--input", type=Path, required=True, help="Input .xml path")
    cenc.add_argument("-o", "--output", type=Path, required=True, help="Output encrypted .cfg")
    cenc.add_argument("-k", "--key", default=ZYXEL_CONFIG_KEY, help="AES-256-CBC passphrase")

    cu = sub.add_parser("cfg-upload", help="Upload encrypted .cfg payload to router (triggers reboot!)")
    cu.add_argument("-i", "--input", type=Path, required=True, help="Input encrypted .cfg")
    cu.add_argument("-y", "--yes", action="store_true", help="Skip confirmation prompt")

    ba = sub.add_parser("blocklist-add", help="Add a DNS blocklist URL to blocklists.json and optionally sync")
    ba.add_argument("name", help="Friendly list name")
    ba.add_argument("url", help="Blocklist URL")
    ba.add_argument("--sync", action="store_true", help="Immediately unify, prune, and upload to router")

    bs = sub.add_parser("blocklist-sync", help="Fetch, deduplicate, and prune all blocklists on host, then upload unified.txt to router")
    bs.add_argument("--dry-run", action="store_true", help="Build unified list locally without uploading")

    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    need_pw = args.command not in ("ssh", "pi", "cfg-decrypt", "cfg-encrypt", "blocklist-add") or (
        args.command == "blocklist-add" and getattr(args, "sync", False)
    )
    if args.command == "blocklist-sync" and getattr(args, "dry_run", False):
        need_pw = False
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
    if args.command == "voip-bridge":
        cmd_voip_bridge(cfg, subnet=args.subnet, ims_domain=args.ims_domain, ims_proxy=args.ims_proxy)
        return 0
    if args.command == "cfg-download":
        cmd_cfg_download(cfg, args.output)
        return 0
    if args.command == "cfg-decrypt":
        decrypt_cfg(args.input, args.output, key=args.key)
        print(f"Decrypted {args.input} -> {args.output}")
        return 0
    if args.command == "cfg-encrypt":
        encrypt_xml(args.input, args.output, key=args.key)
        print(f"Encrypted {args.input} -> {args.output}")
        return 0
    if args.command == "cfg-upload":
        if not args.yes:
            ans = input(f"Upload {args.input} to {cfg.ip} and reboot router? [yes/no]: ").strip().lower()
            if ans != "yes":
                print("Upload cancelled.")
                return 0
        cmd_cfg_upload(cfg, args.input)
        return 0
    if args.command == "blocklist-add":
        lists = add_blocklist(args.name, args.url)
        print(f"Saved {len(lists)} blocklists in blocklists.json.")
        if args.sync:
            sync_blocklists(cfg)
        return 0
    if args.command == "blocklist-sync":
        sync_blocklists(cfg, dry_run=args.dry_run)
        return 0
    return 1
