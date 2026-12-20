"""Exercise the stage receipt transport and the private files it retains."""

from copy import deepcopy
from pathlib import Path
import sys

import pytest

if sys.platform != "linux":
    pytest.skip("stage receipt transport uses private Linux file custody", allow_module_level=True)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "ci"))
import managed_auth_stage_rendezvous as relay
from managed_auth_stage_consumption import SCHEMA
from managed_auth_stage_request import SCOPE


@pytest.fixture
def staged(tmp_path):
    tmp_path.chmod(0o700)
    invocation = dict(approved_sha256="b" * 64, signer_sha="a" * 40, signer_run=77, signer_attempt=1)
    target = dict(guest_id="11111111-1111-4111-8111-111111111111", disk_id="c" * 64,
                  engine_id="22222222-2222-4222-8222-222222222222",
                  installation_id="33333333-3333-4333-8333-333333333333")
    reviewed = dict(context={**target, "nonce": "d" * 64}, context_sha256="e" * 64,
                    qualification_inputs_sha256="f" * 64)
    permit = dict(permit_sha256="1" * 64, context_sha256=reviewed["context_sha256"],
                  producer_invocation="https://github.com/ElevenID/marty-ui/actions/runs/77/attempts/1",
                  issued_at=100, expires_at=700)
    receipt = dict(schema=SCHEMA, scope=SCOPE, nonce=reviewed["context"]["nonce"], target=target,
                   context_sha256=reviewed["context_sha256"],
                   qualification_inputs_sha256=reviewed["qualification_inputs_sha256"],
                   approved_request_sha256=invocation["approved_sha256"], stage_permit_sha256=permit["permit_sha256"],
                   permit_producer_invocation=permit["producer_invocation"], consumed_at=101, expires_at=700,
                   installation_ready=False, host_observation_sha256="2" * 64,
                   first_process_check_sha256="3" * 64, final_process_check_sha256="4" * 64)
    return tmp_path, invocation, reviewed, permit, receipt


class Client:
    def __init__(self):
        self.user = {"id": 6, "type": "User", "login": "fixture-controller"}
        self.remote = None
        self.asset = None
        self.receipt = None
        self.retired = False

    def request(self, method, path, body=None):
        if method == "POST":
            assert self.remote is None and path == relay.transport.REPO + "/releases"
            self.remote = {**body, "id": 91, "author": {"id": relay.transport.SHARED_ACTIONS_BOT}}
            return deepcopy(self.remote)
        assert method == "GET" and path.startswith(relay.transport.REPO + "/releases/91")
        if path.endswith("/assets?per_page=100"):
            return [deepcopy(self.asset)] if self.asset else []
        return deepcopy(self.remote)

    def whoami(self):
        return deepcopy(self.user)

    def upload_receipt(self, release_id, raw):
        assert release_id == 91 and self.asset is None
        self.receipt = raw
        self.asset = {"id": 92, "name": relay.transport.RECEIPT, "state": "uploaded",
                      "uploader": deepcopy(self.user), "size": len(raw), "digest": "sha256:" + relay.digest(raw)}
        return deepcopy(self.asset)

    def download(self, asset_id, size):
        assert asset_id == 92 and size == len(self.receipt)
        return self.receipt

    def retire_draft(self, release_id):
        assert release_id == 91
        self.retired = True


def start(client, staged):
    root, invocation, reviewed, permit, receipt = staged
    descriptor = root / "transport.json"
    relay.prepare(client, descriptor, reviewed, permit, invocation, 6, 105)
    owned = relay.bound_descriptor(descriptor, reviewed, permit, invocation, 6)
    return f"{relay.transport.REPO}/releases/91", owned


def test_exact_controller_receipt_round_trip(staged):
    root, invocation, reviewed, permit, receipt = staged
    client = Client()
    endpoint, owned = start(client, staged)
    assert owned["draft"] is True
    output = root / relay.RECEIPT
    raw = relay.release.encode(receipt)
    relay.authorizer.write_exclusive(root / (receipt["nonce"] + ".json"), raw)
    for _ in range(2):  # A retry can only confirm the same asset, never upload again.
        relay.publish(client, endpoint, owned, 6, root, reviewed, permit, invocation["approved_sha256"], 130)
    relay.receive(client, endpoint, owned, 6, output, reviewed, permit, invocation["approved_sha256"],
                  clock=lambda: 131)
    assert output.read_bytes() == raw
    assert output.with_suffix(".transport.json").is_file()
    relay.retire(client, endpoint, owned, 6, output)
    assert client.retired


@pytest.mark.parametrize("change", ["uploader", "target", "invocation", "process-check", "draft", "expired"])
def test_wrong_controller_receipt_has_no_signer_output(staged, change):
    root, invocation, reviewed, permit, receipt = staged
    client = Client()
    endpoint, owned = start(client, staged)
    if change == "uploader":
        client.user["id"] = 7
    if change == "target":
        receipt["target"]["installation_id"] = "44444444-4444-4444-8444-444444444444"
    if change == "invocation":
        receipt["permit_producer_invocation"] += "0"
    if change == "process-check":
        receipt["final_process_check_sha256"] = receipt["first_process_check_sha256"]
    if change == "draft":
        client.remote["draft"] = False
    client.upload_receipt(91, relay.release.encode(receipt))
    output = root / relay.RECEIPT
    with pytest.raises(ValueError):
        relay.receive(client, endpoint, owned, 6, output, reviewed, permit, invocation["approved_sha256"],
                      clock=lambda: 580 if change == "expired" else 131)
    assert not output.exists()
