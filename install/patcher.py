#!/usr/bin/env python3
"""Config helpers for cloak-panel install phases.

Usage:
  patcher.py token
  patcher.py proxychains <config-file>

`token` prints a fresh API token ("cp-" + urlsafe secret).
`proxychains` backs the file up once to <file>.cp-orig and rewrites the
[ProxyList] section to route everything through Tor's SOCKS5 on 127.0.0.1:9050,
enabling proxy_dns and a chain mode when none is uncommented.
"""
from __future__ import annotations

import os
import secrets
import shutil
import sys
from pathlib import Path

CHAIN_LINES = ("strict_chain", "dynamic_chain", "random_chain")
TOR_PROXY = "socks5 127.0.0.1 9050"


def token() -> str:
    return "cp-" + secrets.token_urlsafe(32)


def patch_proxychains(path: Path) -> None:
    """Rewrite <path> so proxychains sends traffic through Tor (9050)."""
    target = path.resolve()  # keep a symlinked config pointing at its real file
    mode = target.stat().st_mode & 0o7777
    original = target.read_text(encoding="utf-8", errors="replace")
    backup = Path(str(target) + ".cp-orig")
    if not backup.exists():
        shutil.copy2(target, backup)

    lines = original.splitlines()
    out: list[str] = []
    in_proxies = False
    has_chain = False
    has_proxy_dns = False
    for raw in lines:
        stripped = raw.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_proxies = stripped.strip("[]").lower() == "proxylist"
            if in_proxies:
                continue  # re-added below with the Tor proxy
            out.append(raw)
            continue
        if in_proxies:
            continue  # drop whatever proxy list the file had
        if not stripped.startswith("#"):
            head = stripped.split()[0] if stripped.split() else ""
            if head in CHAIN_LINES:
                has_chain = True
            if head == "proxy_dns":
                has_proxy_dns = True
        out.append(raw)

    # collapse trailing blank lines so the new section stays tidy
    while out and not out[-1].strip():
        out.pop()

    extra: list[str] = []
    if not has_chain:
        extra.append("strict_chain")
    if not has_proxy_dns:
        extra.append("proxy_dns")
    if extra:
        out = extra + [""] + out
    out += ["", "[ProxyList]", TOR_PROXY, ""]

    tmp = Path(str(target) + ".cp-tmp")
    tmp.write_text("\n".join(out), encoding="utf-8")
    os.chmod(tmp, mode)
    tmp.replace(target)


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    cmd = argv[1]
    if cmd == "token":
        print(token())
        return 0
    if cmd == "proxychains":
        if len(argv) != 3:
            print("usage: patcher.py proxychains <config-file>", file=sys.stderr)
            return 2
        target = Path(argv[2])
        if not target.is_file():
            print(f"not a file: {target}", file=sys.stderr)
            return 1
        patch_proxychains(target)
        return 0
    print(f"unknown command: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
