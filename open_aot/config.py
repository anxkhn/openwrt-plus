"""Configuration, .env loading, and SSH transport helpers."""

from __future__ import annotations

import base64
import getpass
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

DEFAULT_ROUTER_IP = "192.168.1.1"
DEFAULT_USERNAME = "admin"
DEFAULT_SSH_PORT = 22
REPO_ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = REPO_ROOT / ".env"


@dataclass
class RouterConfig:
    ip: str = DEFAULT_ROUTER_IP
    username: str = DEFAULT_USERNAME
    password: str = ""
    ssh_port: int = DEFAULT_SSH_PORT


def load_env(path: Path = ENV_FILE) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        values[key.strip()] = val
    return values


def save_env(cfg: RouterConfig, path: Path = ENV_FILE) -> None:
    content = (
        f'ROUTER_IP="{cfg.ip}"\n'
        f'USERNAME="{cfg.username}"\n'
        f'PASSWORD="{cfg.password}"\n'
        f'SSH_PORT="{cfg.ssh_port}"\n'
    )
    path.write_text(content, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def get_config(
    ip: Optional[str] = None,
    username: Optional[str] = None,
    password: Optional[str] = None,
    ssh_port: Optional[int] = None,
    require_password: bool = True,
) -> RouterConfig:
    env = load_env()
    resolved_ip = ip or os.environ.get("OPEN_AOT_IP") or env.get("ROUTER_IP") or DEFAULT_ROUTER_IP
    resolved_user = username or os.environ.get("OPEN_AOT_USER") or env.get("USERNAME") or DEFAULT_USERNAME
    resolved_pass = password or os.environ.get("OPEN_AOT_PASS") or env.get("PASSWORD") or ""
    resolved_port = int(ssh_port or os.environ.get("OPEN_AOT_PORT") or env.get("SSH_PORT") or DEFAULT_SSH_PORT)

    if require_password and not resolved_pass:
        resolved_pass = getpass.getpass(f"Router password for {resolved_user}@{resolved_ip}: ")

    return RouterConfig(
        ip=resolved_ip,
        username=resolved_user,
        password=resolved_pass,
        ssh_port=resolved_port,
    )


def base_ssh_args(cfg: RouterConfig, batch: bool = False) -> list[str]:
    args = [
        "ssh",
        "-p", str(cfg.ssh_port),
        "-o", "HostKeyAlgorithms=+ssh-rsa",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=10",
    ]
    if batch:
        args += ["-o", "BatchMode=yes"]
    else:
        args += [
            "-o", "PreferredAuthentications=publickey,password",
            "-o", "PasswordAuthentication=yes",
        ]
    return args


def run_ssh(
    cfg: RouterConfig,
    remote_cmd: str,
    *,
    stdin_bytes: Optional[bytes] = None,
    capture_output: bool = True,
    timeout: int = 120,
) -> subprocess.CompletedProcess:
    """Run a command over SSH. Uses key auth if available, otherwise sshpass/expect/interactive."""
    target = f"{cfg.username}@{cfg.ip}"
    cmd = base_ssh_args(cfg) + [target, remote_cmd]

    if cfg.password and shutil.which("sshpass"):
        cmd = ["sshpass", "-p", cfg.password] + cmd
        return subprocess.run(
            cmd,
            input=stdin_bytes,
            capture_output=capture_output,
            timeout=timeout,
            check=False,
        )

    if cfg.password and stdin_bytes is None and shutil.which("expect"):
        expect_script = (
            f"set timeout {timeout}\n"
            "log_user 1\n"
            "set pw $env(OPEN_AOT_EXPECT_PW)\n"
            "spawn -noecho {*}$argv\n"
            "expect {\n"
            '  "yes/no" { send "yes\\r"; exp_continue }\n'
            '  "password:" { send "$pw\\r"; exp_continue }\n'
            "  eof\n"
            "}\n"
            "catch wait result\n"
            "exit [lindex $result 3]\n"
        )
        env = os.environ.copy()
        env["OPEN_AOT_EXPECT_PW"] = cfg.password
        with tempfile.NamedTemporaryFile("w", suffix=".exp", delete=False) as tf:
            tf.write(expect_script)
            exp_path = tf.name
        try:
            res = subprocess.run(
                ["expect", "-f", exp_path, "--"] + cmd,
                capture_output=capture_output,
                timeout=timeout + 10,
                env=env,
                check=False,
            )
        finally:
            try:
                os.unlink(exp_path)
            except OSError:
                pass
        if capture_output and res.stdout:
            lines = res.stdout.splitlines(keepends=True)
            cleaned = [line for line in lines if b"'s password:" not in line]
            res = subprocess.CompletedProcess(
                res.args, res.returncode, b"".join(cleaned), res.stderr
            )
        return res

    return subprocess.run(
        cmd,
        input=stdin_bytes,
        capture_output=capture_output,
        timeout=timeout,
        check=False,
    )


def upload_file(cfg: RouterConfig, local_path: Path, remote_path: str, chunk_size: int = 3072) -> None:
    """Upload a local file to the router in small base64 chunks (avoids Dropbear exec arg limits)."""
    b64 = base64.b64encode(local_path.read_bytes()).decode("ascii")
    tmp_b64 = "/tmp/.open_aot_upload.b64"
    res = run_ssh(cfg, f"rm -f {tmp_b64}", timeout=20)
    if res.returncode != 0:
        raise RuntimeError(f"Failed to prepare upload: {res.stderr.decode(errors='ignore')}")
    for i in range(0, len(b64), chunk_size):
        chunk = b64[i : i + chunk_size]
        res = run_ssh(cfg, f"printf '%s' '{chunk}' >> {tmp_b64}", timeout=20)
        if res.returncode != 0:
            raise RuntimeError(f"Upload chunk failed: {res.stderr.decode(errors='ignore')}")
    res = run_ssh(
        cfg,
        f"/tmp/app/bin/pi 'base64 -d' < {tmp_b64} > {remote_path} && rm -f {tmp_b64}",
        timeout=30,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Upload decode failed: {res.stderr.decode(errors='ignore')}")
