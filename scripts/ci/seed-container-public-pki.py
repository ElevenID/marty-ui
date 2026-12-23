#!/usr/bin/env python3
"""Seed reviewed public Git objects before the private-reader BuildKit step."""

from pathlib import Path
import os
import platform
import runpy
import subprocess
import time

HELPER = Path("/usr/local/lib/marty-public-pki-seed.py")
LOCK = Path("/tmp/marty-public-pki-Cargo.lock")
HOME = Path("/opt/private-cargo")
SECRET = Path("/run/secrets/private_forks_read_token")


def main() -> None:
    if (SECRET.exists() or SECRET.is_symlink()
            or any(key in os.environ for key in
                   ("PRIVATE_FORKS_READ_TOKEN", "PRIVATE_FORKS_TOKEN_FILE"))):
        raise SystemExit("Public PKI seed must not receive private credentials")

    # This uses the exact same validated Git database identities as host CI.
    # Only the reviewed Linux x86_64 build base uses these Cargo 1.95 objects.
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("Public container PKI seed skipped: unqualified platform")
        return
    if HOME.parent.resolve() != HOME.parent:
        print("Public container PKI seed skipped: nonstandard Cargo home")
        return

    helper = runpy.run_path(str(HELPER))
    start = time.monotonic()
    try:
        helper["validate_lock"](LOCK)
        env = helper["public_environment"](HOME)
        if not helper["run"](["cargo", "--version"], env).startswith("cargo 1.95.0 "):
            print("Public container PKI seed skipped: unqualified Cargo")
            return
        installed = helper["seed"](HOME, env)
    except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired, KeyError) as error:
        # The normal locked private-reader fetch remains authoritative. SystemExit
        # from a failed rollback deliberately remains fatal.
        print(f"Public container PKI seed unavailable ({type(error).__name__}); normal fetch will run")
        return
    print(f"Public container PKI seed {'installed' if installed else 'skipped'} in {time.monotonic() - start:.2f}s")


if __name__ == "__main__":
    main()
