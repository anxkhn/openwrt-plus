"""Host-side blocklist downloader, deduplicator, subdomain pruner, and router uploader.

All heavy parsing, sorting, and subdomain pruning runs on the host machine (Mac/PC)
so the router only ever loads a single tiny local `/tmp/app/addons/adguard/unified.txt`.
"""

from __future__ import annotations

import concurrent.futures
import json
import re
import subprocess
import urllib.request
from pathlib import Path
from typing import Optional

from .config import REPO_ROOT, RouterConfig, base_ssh_args, run_ssh

BLOCKLISTS_FILE = REPO_ROOT / "blocklists.json"
REMOTE_UNIFIED = "/tmp/app/addons/adguard/unified.txt"
DOM_RE = re.compile(r"^\|\|([a-z0-9.-]+)\^$")


def load_blocklists(path: Path = BLOCKLISTS_FILE) -> list[dict[str, str]]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return list(data.get("lists") or [])


def save_blocklists(lists: list[dict[str, str]], path: Path = BLOCKLISTS_FILE) -> None:
    path.write_text(json.dumps({"lists": lists}, indent=2) + "\n", encoding="utf-8")


def add_blocklist(name: str, url: str, path: Path = BLOCKLISTS_FILE) -> list[dict[str, str]]:
    lists = load_blocklists(path)
    if any(item.get("url") == url for item in lists):
        return lists
    lists.append({"name": name, "url": url})
    save_blocklists(lists, path)
    return lists


def _fetch_one(item: dict[str, str]) -> tuple[str, str]:
    req = urllib.request.Request(item["url"], headers={"User-Agent": "open-aot5222zy/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return item["name"], resp.read().decode("utf-8", errors="ignore")


def compile_unified_rules(raw_texts: list[str]) -> tuple[list[str], int]:
    """Strip comments, deduplicate, and prune redundant subdomains."""
    raw_count = 0
    domains: set[str] = set()
    other_rules: set[str] = set()

    for text in raw_texts:
        for line in text.splitlines():
            s = line.strip().lower()
            if not s or s.startswith("!") or s.startswith("#"):
                continue
            raw_count += 1
            m = DOM_RE.match(s)
            if m:
                domains.add(m.group(1).strip("."))
            else:
                other_rules.add(s)

    pruned: list[str] = []
    for d in domains:
        parts = d.split(".")
        redundant = False
        for i in range(1, len(parts) - 1):
            if ".".join(parts[i:]) in domains:
                redundant = True
                break
        if not redundant:
            pruned.append(f"||{d}^")

    final_rules = sorted(pruned) + sorted(other_rules)
    return final_rules, raw_count


def sync_blocklists(
    cfg: RouterConfig,
    lists_path: Path = BLOCKLISTS_FILE,
    dry_run: bool = False,
) -> dict:
    lists = load_blocklists(lists_path)
    if not lists:
        raise RuntimeError(f"No blocklists configured in {lists_path}")

    print(f"[blocklist] Fetching {len(lists)} lists in parallel on host...")
    raw_texts: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(_fetch_one, item) for item in lists]
        for fut in concurrent.futures.as_completed(futs):
            name, content = fut.result()
            print(f"  fetched: {name} ({len(content) // 1024} KiB)")
            raw_texts.append(content)

    final_rules, raw_count = compile_unified_rules(raw_texts)
    payload = ("\n".join(final_rules) + "\n").encode("utf-8")
    removed = raw_count - len(final_rules)
    print(
        f"[blocklist] Unified {raw_count} -> {len(final_rules)} unique rules "
        f"(pruned {removed} duplicates/subdomains, {len(payload) / 1024:.1f} KiB)"
    )

    if dry_run:
        return {"raw": raw_count, "unique": len(final_rules), "bytes": len(payload)}

    # Stream compressed unified.txt over SSH (fast, tiny wire transfer)
    import gzip

    gz_bytes = gzip.compress(payload, compresslevel=6)
    print(f"[blocklist] Uploading {len(gz_bytes) / 1024:.1f} KiB gzipped -> {cfg.ip}:{REMOTE_UNIFIED}...")

    if cfg.password:
        # Use expect + cat stdin via sh wrapper so no Dropbear arg limit is hit
        import tempfile

        with tempfile.NamedTemporaryFile(suffix=".gz", delete=False) as tf:
            tf.write(gz_bytes)
            tmp_gz = Path(tf.name)
        try:
            ssh_cmd = " ".join(
                base_ssh_args(cfg)
                + [
                    f"{cfg.username}@{cfg.ip}",
                    f'"gzip -dc > {REMOTE_UNIFIED}.tmp && mv -f {REMOTE_UNIFIED}.tmp {REMOTE_UNIFIED}"',
                ]
            )
            exp = (
                "set timeout 60\n"
                f'spawn sh -c "{ssh_cmd} < {tmp_gz}"\n'
                "expect {\n"
                '  "yes/no" { send "yes\\r"; exp_continue }\n'
                '  "password:" { send "$env(OPEN_AOT_EXPECT_PW)\\r"; exp_continue }\n'
                "  eof\n"
                "}\n"
                "catch wait res\n"
                "exit [lindex $res 3]\n"
            )
            import os

            env = os.environ.copy()
            env["OPEN_AOT_EXPECT_PW"] = cfg.password
            res = subprocess.run(["expect", "-c", exp], env=env, capture_output=True, text=True, check=False)
            if res.returncode != 0:
                raise RuntimeError(f"Upload failed: {res.stderr or res.stdout}")
        finally:
            tmp_gz.unlink(missing_ok=True)
    else:
        cmd = base_ssh_args(cfg) + [
            f"{cfg.username}@{cfg.ip}",
            f"gzip -dc > {REMOTE_UNIFIED}.tmp && mv -f {REMOTE_UNIFIED}.tmp {REMOTE_UNIFIED}",
        ]
        res = subprocess.run(cmd, input=gz_bytes, capture_output=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"Upload failed: {res.stderr.decode(errors='ignore')}")

    # Trigger AdGuard Home live reload (zero downtime!)
    reload_res = run_ssh(
        cfg,
        '/tmp/app/bin/pi "curl -fsS -X POST http://127.0.0.1:3000/control/filtering/refresh -H \'Content-Type: application/json\' -d \'{\\"whitelist\\":false}\'"',
        timeout=30,
    )
    print("[blocklist] AdGuard Home reloaded:", reload_res.stdout.decode(errors="ignore").strip())
    return {"raw": raw_count, "unique": len(final_rules), "bytes": len(payload)}
