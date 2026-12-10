#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Is the vendored mcp_wazuh current and unmodified?

Rule: on every code change, check upstream for a newer version and, when GitHub has
one, take it in whole. tools/preflight.py runs this on every release check.

    python3 tools/check_mcp_wazuh.py            # check
    python3 tools/check_mcp_wazuh.py --update   # take the newer upstream file in whole

Exit 0: current (or GitHub unreachable: prints WARN, never blocks a release
for a network problem). Exit 1: upstream has another version, or the vendored
file no longer matches its manifest (someone edited it - it must stay as
published; missing features are reported upstream, never patched in).
Standard library only.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "lib" / "vendor"
FILE = VENDOR / "mcp_wazuh.py"
MANIFEST = VENDOR / "mcp_wazuh.json"
COMMITS = ("https://api.github.com/repos/jasoncheng7115/jasontools-mcp/commits"
           "?path=mcp_wazuh/mcp_wazuh.py&per_page=1")


def version_of(text: str) -> str | None:
    """mcp_wazuh states its version in the docstring's first line ("... - v1.3.8")."""
    m = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', text, re.M) or \
        re.search(r'MCP server for Wazuh[^\n]*?- v(\d+(?:\.\d+)+)', text)
    return m.group(1) if m else None


def fetch(url: str, timeout: int = 20) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "jt-wazuh-mgr-release-check"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310 - fixed https URLs above
        return r.read()


def main(argv: list[str]) -> int:
    update = "--update" in argv
    man = json.loads(MANIFEST.read_text())
    local = FILE.read_bytes()
    local_sha = hashlib.sha256(local).hexdigest()
    if local_sha != man["sha256"] and not update:
        print(f"mcp_wazuh: FAIL - lib/vendor/mcp_wazuh.py does not match its manifest "
              f"(sha256 {local_sha[:12]} != {man['sha256'][:12]}). It must stay as published; "
              f"report missing features upstream instead of editing it.")
        return 1
    try:
        up = fetch(man["raw_url"])
    except Exception as e:  # network: warn, do not block
        print(f"mcp_wazuh: WARN - could not reach GitHub to compare versions ({e}); "
              f"vendored {man['version']} is unmodified.")
        return 0
    up_ver = version_of(up.decode("utf-8", "replace"))
    up_sha = hashlib.sha256(up).hexdigest()
    if up_sha == man["sha256"]:
        print(f"mcp_wazuh: OK - vendored {man['version']} is the published version.")
        return 0
    if not update:
        print(f"mcp_wazuh: FAIL - GitHub has {up_ver or 'a different file'} "
              f"(vendored {man['version']}). Take it with: python3 tools/check_mcp_wazuh.py --update, "
              f"then run python3 -m unittest tests.test_ai.")
        return 1
    try:
        commit = json.loads(fetch(COMMITS))[0]["sha"]
    except Exception as e:
        print(f"mcp_wazuh: WARN - could not read the upstream commit id ({e})")
        commit = ""
    FILE.write_bytes(up)
    man.update(version=up_ver or man["version"], sha256=up_sha, commit=commit or man.get("commit", ""))
    MANIFEST.write_text(json.dumps(man, indent=2, ensure_ascii=False) + "\n")
    print(f"mcp_wazuh: updated to {man['version']} ({up_sha[:12]}). Run the AI tool tests and the "
          f"e2e check before releasing, and add a CHANGELOG line.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
