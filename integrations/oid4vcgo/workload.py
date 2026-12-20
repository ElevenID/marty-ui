"""Provision the two test TLS identities on the controller's loopback server."""
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from with_disposable_policy_owner_kms import Bao, owner_environment, policy_workload_environment


def main():
    address, ca = sys.argv[1:]
    if not re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", address):
        raise ValueError("expected disposable loopback OpenBao")
    root = Path(ca).parent
    bao = Bao(address, Path(ca), sys.stdin.read())
    owner = owner_environment(bao, root, address, reuse_transit=True)
    # Output only public parameters and paths to the two scoped grants.
    json.dump(policy_workload_environment(bao, root, address, owner), sys.stdout)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit(f"Test workload provisioning failed ({type(error).__name__})") from None
