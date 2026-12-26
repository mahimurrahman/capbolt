"""CLI launcher delegating to the native `capbolt` binary."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def _is_self_wrapper(candidate: Path) -> bool:
    """Avoid recursing into this Python console script entry point."""
    try:
        argv0 = Path(sys.argv[0])
        if argv0.exists() and os.path.samefile(candidate, argv0):
            return True
    except OSError:
        pass
    try:
        head = candidate.read_bytes()[:256]
    except OSError:
        return True
    return head.startswith(b"#!") and b"capbolt._cli" in head


def find_capbolt_binary() -> str | None:
    """Locate a bundled native `capbolt` executable or another native binary on PATH."""
    exe_name = "capbolt.exe" if sys.platform == "win32" else "capbolt"
    pkg_dir = Path(__file__).resolve().parent
    for bundled in (pkg_dir / "bin" / exe_name, pkg_dir / exe_name):
        if bundled.is_file() and os.access(bundled, os.X_OK):
            return str(bundled)

    path_env = os.environ.get("PATH", "")
    for directory in path_env.split(os.pathsep):
        if not directory:
            continue
        candidate = Path(directory) / exe_name
        if candidate.is_file() and os.access(candidate, os.X_OK) and not _is_self_wrapper(candidate):
            return str(candidate)
    return None


def main(argv: list[str] | None = None) -> int:
    """Execute the native `capbolt` binary with `argv` (defaults to `sys.argv[1:]`)."""
    args = sys.argv[1:] if argv is None else list(argv)
    binary = find_capbolt_binary()
    if binary is None:
        sys.stderr.write(
            "capbolt: native `capbolt` CLI binary was not found in package data or PATH.\n"
            "Install the native binary from:\n"
            "  https://github.com/mahimurrahman/capbolt/releases\n"
            "or build from source with:\n"
            "  cargo install --git https://github.com/mahimurrahman/capbolt\n"
        )
        return 127

    if os.name == "posix":
        os.execv(binary, [binary, *args])
    completed = subprocess.run([binary, *args], check=False)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
