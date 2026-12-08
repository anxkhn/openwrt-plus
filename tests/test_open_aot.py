"""Unit tests for open-aot5222zy (no live router required)."""

from __future__ import annotations

import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from addons.dashboard.server import collect_metrics
from open_aot.blocklist import compile_unified_rules
from open_aot.cli import build_parser
from open_aot.router import (
    AIRTEL_BLOCK_BEGIN,
    AIRTEL_BLOCK_END,
    build_airtel_hosts_block,
    strip_marked_block,
)
from open_aot.zyxel import decrypt_cfg, encrypt_xml, patch_xml_for_ssh


SAMPLE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<InternetGatewayDevice>
  <X_5067F0_Ext>
    <LoginPrivilegeMgmt>
      <i1>
        <UserName PARAMETER="configured" TYPE="string">admin</UserName>
        <UserLevel PARAMETER="configured" TYPE="uint8" MAX="2" MIN="0">1</UserLevel>
      </i1>
    </LoginPrivilegeMgmt>
  </X_5067F0_Ext>
  <X_5067F0_RemoteMGMT>
    <Enable PARAMETER="configured" TYPE="boolean">0</Enable>
    <SSH>
      <Interface PARAMETER="configured" TYPE="string">Disable</Interface>
    </SSH>
  </X_5067F0_RemoteMGMT>
</InternetGatewayDevice>
"""


class TestOpenAOT(unittest.TestCase):
    def test_patch_xml_for_ssh(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "in.xml"
            dst = Path(td) / "out.xml"
            src.write_text(SAMPLE_XML, encoding="utf-8")

            port = patch_xml_for_ssh(src, dst, username="admin", ssh_port=22)
            self.assertEqual(port, 22)

            root = ET.parse(dst).getroot()
            self.assertEqual(root.findtext("X_5067F0_Ext/LoginPrivilegeMgmt/i1/UserLevel"), "0")
            self.assertEqual(root.findtext("X_5067F0_RemoteMGMT/Enable"), "1")
            self.assertEqual(root.findtext("X_5067F0_RemoteMGMT/SSH/Interface"), "LAN")
            self.assertEqual(root.findtext("X_5067F0_RemoteMGMT/SSH/Port"), "22")

    def test_airtel_hosts_block_roundtrip(self) -> None:
        base = "127.0.0.1 localhost\n"
        combined = base + build_airtel_hosts_block()
        self.assertIn("tms.airtelbroadband.in", combined)
        self.assertIn("verne.corteca.airtelbroadband.in", combined)
        self.assertIn("broadband-mqtt.airtel.com", combined)
        cleaned = strip_marked_block(combined, AIRTEL_BLOCK_BEGIN, AIRTEL_BLOCK_END)
        self.assertEqual(cleaned, base)

    def test_cli_subcommands(self) -> None:
        parser = build_parser()
        for argv in [
            ["backup", "--full-mtd"],
            ["unlock-ssh"],
            ["unlock-ui"],
            ["debloat", "--disable-cwmp"],
            ["install-os"],
            ["update"],
            ["status"],
            ["toggles"],
            ["toggle", "cpu-freq", "1200000"],
            ["addon", "dashboard", "install"],
            ["addon", "adguard", "install"],
            ["addon", "cloud", "start"],
            ["addon", "copyparty", "start"],
            ["addon", "microbin", "start"],
            ["addon", "gotify", "start"],
            ["addon", "isp", "start"],
            ["addon", "tailscale", "status"],
            ["prune"],
            ["voip-bridge"],
            ["cfg-download", "-o", "romfile.cfg"],
            ["cfg-decrypt", "-i", "romfile.cfg", "-o", "config.xml"],
            ["cfg-encrypt", "-i", "config.xml", "-o", "out.cfg"],
            ["cfg-upload", "-i", "out.cfg", "--yes"],
            ["blocklist-add", "Test", "https://example.com/list.txt", "--sync"],
            ["blocklist-sync", "--dry-run"],
            ["restore", "--wipe-app"],
        ]:
            args = parser.parse_args(argv)
            self.assertEqual(args.command, argv[0])

    def test_compile_unified_rules_prunes_subdomains_and_dupes(self) -> None:
        raw = [
            "! comment\n||example.com^\n||sub.example.com^\n||a.b.example.com^\n",
            "||example.com^\n||tracker.net^\n",
        ]
        rules, raw_count = compile_unified_rules(raw)
        self.assertEqual(raw_count, 5)
        self.assertEqual(rules, ["||example.com^", "||tracker.net^"])

    def test_cfg_encrypt_decrypt_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            xml_in = Path(td) / "in.xml"
            cfg_file = Path(td) / "romfile.cfg"
            xml_out = Path(td) / "out.xml"
            xml_in.write_text(SAMPLE_XML, encoding="utf-8")
            encrypt_xml(xml_in, cfg_file)
            self.assertTrue(cfg_file.read_bytes().startswith(b"Salted__"))
            decrypt_cfg(cfg_file, xml_out)
            self.assertEqual(xml_out.read_text(encoding="utf-8"), SAMPLE_XML)

    def test_dashboard_metrics_schema(self) -> None:
        m = collect_metrics()
        for key in ("hostname", "kernel", "arch", "memory", "storage"):
            self.assertIn(key, m)


if __name__ == "__main__":
    unittest.main()
