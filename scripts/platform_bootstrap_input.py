#!/usr/bin/env python3
"""Stage or verify the exact platform-owned bootstrap used by release publishers."""

from __future__ import annotations

import argparse
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

PLATFORM_COMMIT = "e17613c29c2196837876fcc9d310cec45203e9ba"
BOOTSTRAP_URL = f"https://raw.githubusercontent.com/ElevenID/platform/{PLATFORM_COMMIT}/install.sh"
BOOTSTRAP_BYTES = 40679
BOOTSTRAP_SHA256 = "3ebc3727efc35ef6a2ffa994af6178cdd8c6be45b92a09ef39715780c05ef251"


def _verify(data: bytes) -> None:
    if len(data) != BOOTSTRAP_BYTES or sha256(data).hexdigest() != BOOTSTRAP_SHA256:
        raise ValueError("installer bootstrap differs from the pinned platform source")


def stage_bootstrap(destination: Path) -> None:
    with urlopen(BOOTSTRAP_URL, timeout=30) as response:
        if response.geturl() != BOOTSTRAP_URL:
            raise ValueError("platform bootstrap source unexpectedly redirected")
        data = response.read(BOOTSTRAP_BYTES + 1)
    _verify(data)
    with destination.open("xb") as stream:
        stream.write(data)


def verify_bootstrap(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("installer bootstrap input must be a regular file")
    with path.open("rb") as stream:
        _verify(stream.read(BOOTSTRAP_BYTES + 1))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("stage", "verify"))
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        if args.operation == "stage":
            stage_bootstrap(args.path)
        else:
            verify_bootstrap(args.path)
    except (OSError, ValueError) as error:
        parser.exit(1, f"platform bootstrap input failed: {error}\n")


if __name__ == "__main__":
    main()
