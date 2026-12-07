"""Zyxel TR-069 HTTP backup/restore and AES-256-CBC XML configuration helpers."""

from __future__ import annotations

import hashlib
import http.cookiejar
import os
import re
import subprocess
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

# Publicly documented Zyxel PX5311 / AOT5221ZY / AOT5222ZY config backup key
ZYXEL_CONFIG_KEY = "EwhJaD44DfprDOs7OXx9jzAtLg5PKtD8"


def _set_xml_value(parent: ET.Element, name: str, value: str, **attrs: str) -> None:
    node = parent.find(name)
    if node is None:
        node = ET.SubElement(parent, name, PARAMETER="configured", **attrs)
    node.text = value


def patch_xml_for_ssh(
    xml_in: Path,
    xml_out: Path,
    username: str = "admin",
    ssh_port: int = 22,
) -> int:
    """Patch decrypted Zyxel XML to grant UserLevel=0 and LAN SSH access."""
    tree = ET.parse(xml_in)
    root = tree.getroot()

    account = next(
        (
            entry
            for entry in root.findall("X_5067F0_Ext/LoginPrivilegeMgmt/*")
            if entry.findtext("UserName") == username
        ),
        None,
    )
    remote = root.find("X_5067F0_RemoteMGMT")
    ssh = root.find("X_5067F0_RemoteMGMT/SSH")

    if account is None or remote is None or ssh is None:
        raise ValueError("Required LoginPrivilegeMgmt or X_5067F0_RemoteMGMT/SSH XML nodes not found")

    port_str = str(ssh_port)
    _set_xml_value(account, "UserLevel", "0", TYPE="uint8", MIN="0", MAX="2")
    _set_xml_value(remote, "Enable", "1", TYPE="boolean")
    _set_xml_value(ssh, "Interface", "LAN", TYPE="string", LENGTH="64")
    _set_xml_value(ssh, "Port", port_str, TYPE="uint32", MIN="0", MAX="4294967295")

    tree.write(xml_out, encoding="UTF-8", xml_declaration=True, short_empty_elements=False)
    return ssh_port


def decrypt_cfg(input_cfg: Path, output_xml: Path, key: str = ZYXEL_CONFIG_KEY) -> None:
    res = subprocess.run(
        ["openssl", "aes-256-cbc", "-md", "MD5", "-k", key, "-d", "-in", str(input_cfg), "-out", str(output_xml)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0 and "bad decrypt" in res.stderr:
        raise RuntimeError(f"OpenSSL decrypt failed: {res.stderr.strip()}")
    first = output_xml.read_text(encoding="utf-8", errors="ignore").lstrip()
    if not first.startswith("<?xml"):
        raise RuntimeError("Decrypted output does not start with <?xml")


def encrypt_xml(input_xml: Path, output_cfg: Path, key: str = ZYXEL_CONFIG_KEY) -> None:
    res = subprocess.run(
        ["openssl", "aes-256-cbc", "-md", "MD5", "-k", key, "-e", "-in", str(input_xml), "-out", str(output_cfg)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"OpenSSL encrypt failed: {res.stderr.strip()}")
    if output_cfg.read_bytes()[:8] != b"Salted__":
        raise RuntimeError("Encrypted file missing OpenSSL Salted__ header")


class ZyxelHTTPClient:
    """Minimal HTTP client for Zyxel /cgi-bin/login_advance.cgi and backupRestore.cgi."""

    def __init__(self, router_ip: str = "192.168.1.1"):
        self.router_ip = router_ip
        self.cookie_jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookie_jar)
        )

    def _request(self, url: str, data: dict[str, str] | None = None, headers: dict[str, str] | None = None) -> bytes:
        hdrs = headers or {}
        encoded = urllib.parse.urlencode(data).encode() if data else None
        req = urllib.request.Request(url, data=encoded, headers=hdrs)
        with self.opener.open(req, timeout=20) as resp:
            return resp.read()

    def login(self, username: str, password: str) -> bool:
        url = f"http://{self.router_ip}/cgi-bin/login_advance.cgi"
        page = self._request(url).decode("utf-8", errors="ignore")
        match = re.search(r"var sid = '([^']+)'", page)
        if not match:
            return False
        sid = match.group(1)

        encoded_pw = urllib.parse.quote(password, safe="")
        encoded_pw = re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), encoded_pw)
        pw_hash = hashlib.md5(f"{encoded_pw}:{sid}".encode("latin-1")).hexdigest()

        self._request(
            url,
            data={
                "Loginuser": username,
                "LoginPasswordValue": pw_hash,
                "LoginSidValue": sid,
                "submitValue": "1",
                "Prestige_Login": "Login",
                "fake_username": "",
                "fake_pass": "",
            },
        )
        return any(c.name == "COOKIE_SESSION_KEY" for c in self.cookie_jar)

    def download_backup(self, output_cfg: Path) -> None:
        backup_url = f"http://{self.router_ip}/cgi-bin/backupRestore.cgi"
        headers = {"Referer": backup_url}
        self._request(backup_url, data={"configFilter": "1"}, headers=headers)
        time.sleep(3)
        raw = self._request(f"http://{self.router_ip}/romfile.cfg", headers=headers)
        if not raw.startswith(b"Salted__"):
            raise RuntimeError("Router did not return an encrypted romfile.cfg")
        output_cfg.write_bytes(raw)

    def restore_backup(self, config_cfg: Path) -> None:
        raw = config_cfg.read_bytes()
        if not raw.startswith(b"Salted__"):
            raise ValueError("Backup file must be OpenSSL-encrypted (Salted__)")
        backup_url = f"http://{self.router_ip}/cgi-bin/backupRestore.cgi"
        boundary = "----OpenAOTBoundary" + os.urandom(12).hex()
        body = b"\r\n".join([
            f"--{boundary}".encode(),
            b'Content-Disposition: form-data; name="tools_FW_UploadFile"; filename="config.cfg"',
            b"Content-Type: application/octet-stream",
            b"",
            raw,
            f"--{boundary}".encode(),
            b'Content-Disposition: form-data; name="postflag"',
            b"",
            b"1",
            f"--{boundary}--".encode(),
            b"",
        ])
        req = urllib.request.Request(
            backup_url,
            data=body,
            headers={
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "Referer": backup_url,
            },
        )
        with self.opener.open(req, timeout=30):
            pass
