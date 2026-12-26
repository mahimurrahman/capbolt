#!/usr/bin/env python3
"""Verify that every Rust symbol cited in guideline/agent.md's Source Code Map exists in source files."""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT_MD = os.path.join(ROOT, "guideline", "agent.md")

def main() -> int:
    with open(AGENT_MD, "r", encoding="utf-8") as f:
        text = f.read()

    # Parse markdown table rows matching: | `src/foo.rs` or `crates/capbolt-core/src/foo.rs` | ... | `sym1`, `sym2` |
    row_re = re.compile(
        r"^\|\s*`((?:crates/capbolt-(?:core|wasm)/)?src/[a-zA-Z0-9_]+\.rs)`\s*\|[^|]+\|([^|]+)\|\s*$",
        re.M,
    )
    rows = row_re.findall(text)
    if not rows:
        print("ERROR: No Source Code Map rows found in guideline/agent.md", file=sys.stderr)
        return 1

    missing = []
    checked = 0
    for rel_path, symbols_cell in rows:
        abs_path = os.path.join(ROOT, rel_path)
        if not os.path.isfile(abs_path):
            missing.append((rel_path, "<file missing>"))
            continue
        with open(abs_path, "r", encoding="utf-8") as src_f:
            src_text = src_f.read()

        # Check every backticked identifier or Type::method reference
        for token in re.findall(r"`([A-Za-z_][A-Za-z0-9_:]*)`", symbols_cell):
            checked += 1
            if "::" in token:
                parts = token.split("::")
                if not all(re.search(rf"\b{re.escape(p)}\b", src_text) for p in parts):
                    missing.append((rel_path, token))
            else:
                if not re.search(rf"\b(?:fn|struct|enum|const|mod|type)\s+{re.escape(token)}\b", src_text):
                    # Also allow module exports like `pub mod foo` or crate attributes
                    if not re.search(rf"\b{re.escape(token)}\b", src_text):
                        missing.append((rel_path, token))

    # Specifically guard against known stale/nonexistent names from v0.1.0 docs
    banned = ["admit_json_frame", "issue_challenge", "approve_challenge", "verify_audit_file", "validate_sql_readonly", "run_internal_mock_server", "ToolRule", "canonical_json"]
    for b in banned:
        if re.search(rf"\b{re.escape(b)}\b", text):
            missing.append(("guideline/agent.md", f"stale symbol '{b}' must not appear"))

    if missing:
        print("ERROR: Documentation symbol drift detected:", file=sys.stderr)
        for path, sym in missing:
            print(f"  - {path}: `{sym}` not found", file=sys.stderr)
        return 1

    print(f"OK: Verified {checked} symbol references across {len(rows)} source files in guideline/agent.md.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
