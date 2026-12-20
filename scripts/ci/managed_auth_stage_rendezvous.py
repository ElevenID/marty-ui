"""Return one durable stage receipt to its original protected signer."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import time

from managed_auth_stage_consumption import bind
from verify_managed_auth_stage_permit import (
    MAX_RECORD_BYTES, WORKFLOW, authorizer, digest, private_bytes, provenance, release, require,
    verify_permit, verify_request,
)
import installer_candidate_rendezvous as transport


SCHEMA = "elevenid.managed-auth-stage-rendezvous/v1"
RECEIPT = "managed-auth-stage-consumption.json"


def identity(context: dict, invocation: dict, release_id: int) -> dict:
    run = invocation["signer_run"]
    return dict(id=transport.positive_id(release_id), author_id=transport.SHARED_ACTIONS_BOT,
                tag_name=f"managed-auth-stage-{run}-1-{context['nonce']}",
                target_commitish=invocation["signer_sha"], draft=True, prerelease=True,
                name=f"Managed Auth stage receipt {run}/1",
                body="Disposable stage receipt transport. Nonce: " + context["nonce"])


def descriptor_fields(reviewed: dict, permit: dict, invocation: dict, approved: int) -> dict:
    return dict(schema=SCHEMA, controller_user_id=transport.controller_id(approved),
                request_sha256=invocation["approved_sha256"], permit_sha256=permit["permit_sha256"],
                context_sha256=reviewed["context_sha256"], expires_at=permit["expires_at"],
                signer_source_sha=invocation["signer_sha"], signer_run_id=invocation["signer_run"],
                signer_run_attempt=invocation["signer_attempt"])


def bound_descriptor(path: Path, reviewed: dict, permit: dict, invocation: dict, approved: int) -> dict:
    descriptor = release.decode(private_bytes(path, MAX_RECORD_BYTES))
    base = descriptor_fields(reviewed, permit, invocation, approved)
    require(isinstance(descriptor, dict) and set(descriptor) == {*base, "release"},
            "Managed Auth stage transport descriptor differs")
    owned = identity(reviewed["context"], invocation, descriptor["release"]["id"])
    require(descriptor == {**base, "release": owned}, "Managed Auth stage transport binding differs")
    return owned


def prepare(client, descriptor: Path, reviewed: dict, permit: dict,
            invocation: dict, approved: int, now: int) -> None:
    base = descriptor_fields(reviewed, permit, invocation, approved)
    require(now < permit["expires_at"] - transport.RESERVE, "Stage permit expires too soon for transport")
    authorizer.write_exclusive(descriptor.with_suffix(".intent.json"), release.encode(base))
    creation = {k: v for k, v in identity(reviewed["context"], invocation, 1).items()
                if k not in {"id", "author_id"}}
    remote = client.request("POST", transport.REPO + "/releases", creation)
    owned = identity(reviewed["context"], invocation, remote["id"])
    transport.check_release(remote, owned)
    authorizer.write_exclusive(descriptor, release.encode({**base, "release": owned}))


def publish(client, endpoint: str, owned: dict, approved: int, registry: Path,
            reviewed: dict, permit: dict, approved_sha256: str, now: int) -> None:
    user = client.whoami()
    require(type(user.get("id")) is int and user["id"] == approved and user.get("type") == "User",
            "Stage controller uploader is not the approved user")
    require(now < permit["expires_at"] - transport.RESERVE, "Stage receipt transport deadline expired")
    raw = private_bytes(registry / (reviewed["context"]["nonce"] + ".json"), MAX_RECORD_BYTES)
    bind(release.decode(raw), reviewed, permit, approved_sha256, now)
    transport.check_release(client.request("GET", endpoint), owned)
    asset = transport.receipt_asset(client.request("GET", endpoint + "/assets?per_page=100"), approved)
    if asset is None:
        asset = transport.receipt_asset([client.upload_receipt(owned["id"], raw)], approved)
    require(asset["size"] == len(raw) and asset["digest"] == "sha256:" + digest(raw),
            "Published stage receipt differs from the durable controller record")


def receive(client, endpoint: str, owned: dict, approved: int, receipt: Path,
            reviewed: dict, permit: dict, approved_sha256: str, clock=time.time, sleep=time.sleep) -> None:
    deadline = permit["expires_at"] - transport.RESERVE
    while int(clock()) < deadline:
        transport.check_release(client.request("GET", endpoint), owned)
        assets_url = endpoint + "/assets?per_page=100"
        asset = transport.receipt_asset(client.request("GET", assets_url), approved)
        if asset is None:
            sleep(min(5, max(0, deadline - int(clock()))))
            continue
        raw = client.download(asset["id"], asset["size"])
        require("sha256:" + digest(raw) == asset["digest"], "Downloaded stage receipt digest differs")
        transport.check_release(client.request("GET", endpoint), owned)
        require(transport.receipt_asset(client.request("GET", assets_url), approved) == asset,
                "Stage receipt changed during download")
        now = int(clock())
        require(now < deadline, "Stage receipt transport deadline expired")
        bind(release.decode(raw), reviewed, permit, approved_sha256, now)
        authorizer.write_exclusive(receipt.with_suffix(".transport.json"), release.encode({
            "schema": SCHEMA, "release": owned, "asset": asset, "receipt_sha256": digest(raw),
            "permit_sha256": permit["permit_sha256"], "verified_at": now,
        }))
        authorizer.write_exclusive(receipt, raw)
        return
    raise ValueError("Stage controller receipt deadline expired")


def retire(client, endpoint: str, owned: dict, approved: int, receipt: Path) -> None:
    """Retire only the draft transport after retaining its signed output."""
    raw = private_bytes(receipt, MAX_RECORD_BYTES)
    transport.check_release(client.request("GET", endpoint), owned)
    asset = transport.receipt_asset(client.request("GET", endpoint + "/assets?per_page=100"), approved)
    require(asset is not None and asset["digest"] == "sha256:" + digest(raw),
            "Stage receipt draft differs from retained evidence")
    client.retire_draft(owned["id"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "publish", "receive", "retire"))
    for key in ("request", "grant-dir", "gh", "cosign", "descriptor"):
        parser.add_argument("--" + key, type=Path, required=True)
    for key in ("approved-sha256", "signer-sha"):
        parser.add_argument("--" + key, required=True)
    for key in ("signer-run", "signer-attempt", "controller-user-id"):
        parser.add_argument("--" + key, type=int, required=True)
    parser.add_argument("--registry", type=Path)
    options = vars(parser.parse_args())
    action, descriptor, registry, approved = (options.pop(key) for key in
                                              ("action", "descriptor", "registry", "controller_user_id"))
    try:
        require((registry is not None) == (action == "publish"), "Controller registry belongs to publish only")
        if action != "publish":
            require(provenance.workflow_repository(os.environ, workflow=WORKFLOW) == release.REPOSITORY
                    and os.environ["GITHUB_SHA"] == options["signer_sha"]
                    and os.environ["GITHUB_RUN_ID"] == str(options["signer_run"])
                    and os.environ["GITHUB_RUN_ATTEMPT"] == str(options["signer_attempt"]) == "1",
                    "Stage receipt transport does not match the protected signer invocation")
        permit = verify_permit(**options)
        approved_sha256 = options["approved_sha256"]
        reviewed = verify_request(private_bytes(options["request"], MAX_RECORD_BYTES), approved_sha256)
        client = transport.Client(os.environ.get("GH_TOKEN"))
        if action == "prepare":
            prepare(client, descriptor, reviewed, permit, options, approved, int(time.time()))
        else:
            owned = bound_descriptor(descriptor, reviewed, permit, options, approved)
            endpoint = f"{transport.REPO}/releases/{owned['id']}"
            output = options["grant_dir"] / RECEIPT
            if action == "publish":
                publish(client, endpoint, owned, approved, registry, reviewed, permit, approved_sha256, int(time.time()))
            elif action == "receive":
                receive(client, endpoint, owned, approved, output, reviewed, permit, approved_sha256)
            else:
                retire(client, endpoint, owned, approved, output)
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Managed Auth stage receipt transport refused: {error}\n")


if __name__ == "__main__":
    main()
