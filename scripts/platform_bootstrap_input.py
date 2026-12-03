#!/usr/bin/env python3
"""Stage or verify the exact platform-owned bootstrap used by release publishers."""

from __future__ import annotations

import argparse
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

PLATFORM_COMMIT = "34b2ff5e7bacd8d6518ffa0a04f800655e659327"
BOOTSTRAP_URL = f"https://raw.githubusercontent.com/ElevenID/platform/{PLATFORM_COMMIT}/install.sh"
BOOTSTRAP_BYTES = 48543
BOOTSTRAP_SHA256 = "4eed3a7ddbe863b0a76a4b08253cb81f540e4f4ee9ea0ef3d51bcc6c7adc30f0"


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
