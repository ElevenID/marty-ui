"""Native workload profile contracts; no provider or credential access."""

from pathlib import Path
import re
from unittest.mock import Mock, patch
from urllib.error import HTTPError

import pytest

from scripts import with_disposable_policy_owner_kms as fixture


class WorkloadBao:
    """Record provisioning while enforcing each simulated signer's key scope."""

    token = "fixture-administrator"

    def __init__(self, metadata_override=None):
        self.keys = {}
        self.roles = {}
        self.policies = {}
        self.signers = {"owner-key": "owner-scoped-token"}
        self.sign_attempts = []
        self.metadata_override = metadata_override or {}

    def request(self, method, path, body=None, *, token=None):
        if path.startswith("transit/keys/"):
            key = path.removeprefix("transit/keys/")
            if method == "POST":
                self.keys[key] = body
                return {}
            if method == "GET":
                return {"data": {
                    **self.keys[key], "latest_version": 1, **self.metadata_override,
                }}
        if method == "POST" and path.startswith("pki/roles/"):
            self.roles[path.removeprefix("pki/roles/")] = body
            return {}
        if method == "PUT" and path.startswith("sys/policies/acl/"):
            self.policies[path.removeprefix("sys/policies/acl/")] = body["policy"]
            return {}
        if method == "POST" and path == "auth/token/create":
            assert body["no_default_policy"] is True
            assert body["ttl"] == "1h"
            assert len(body["policies"]) == 1
            policy = self.policies[body["policies"][0]]
            key = re.fullmatch(
                r'path "transit/keys/([^"*]+)" \{ capabilities = \["read"\] \}\n'
                r'path "transit/sign/\1" \{ capabilities = \["update"\] \}',
                policy,
            ).group(1)
            scoped_token = "scoped-" + key
            self.signers[key] = scoped_token
            return {"auth": {"client_token": scoped_token}}
        if method == "POST" and path.startswith("transit/sign/"):
            target = path.removeprefix("transit/sign/")
            assert body["key_version"] == 1
            self.sign_attempts.append((target, token))
            if self.signers[target] != token:
                raise HTTPError("https://fixture.invalid", 403, "denied", {}, None)
            return {"data": {"signature": "test-only-signature"}}
        raise AssertionError(f"unexpected fixture operation: {method} {path}")


def owner_inputs(root: Path):
    token_file = root / "owner-token"
    token_file.write_text("owner-scoped-token", encoding="ascii")
    return {
        fixture.TLS_PREFIX + "KMS_KEY_NAME": "owner-key",
        fixture.TLS_PREFIX + "KMS_TOKEN_FILE": str(token_file),
        "MARTY_TEST_POLICY_OWNER_CA_CERT": str(root / "workload-ca.pem"),
    }


@pytest.mark.parametrize(
    "profile, client, server, rejected, prefix",
    [
        ("policy-flow", "flow", "presentation-policy", "auth", "POLICY"),
        ("organization-auth", "auth", "organization", "gateway", "ORGANIZATION"),
    ],
)
def test_profiles_preserve_exact_uri_eku_and_separate_nonexportable_signers(
    tmp_path, profile, client, server, rejected, prefix,
):
    bao = WorkloadBao()
    owner = owner_inputs(tmp_path)
    with patch.object(fixture, "public_certificate", return_value="public-certificate") as issue:
        environment = fixture.policy_workload_environment(
            bao, tmp_path, "https://127.0.0.1:8200", owner, profile=profile,
        )

    assert environment[f"MARTY_TEST_{prefix}_WORKLOAD_CA_CERT"] == owner[
        "MARTY_TEST_POLICY_OWNER_CA_CERT"
    ]
    assert len(bao.keys) == 2
    assert all(configuration == {
        "type": "ecdsa-p256", "exportable": False, "allow_plaintext_backup": False,
    } for configuration in bao.keys.values())
    assert len(bao.signers) == 3
    assert len(set(bao.signers.values())) == 3
    assert len(bao.sign_attempts) == 9
    assert sum(bao.signers[key] != token for key, token in bao.sign_attempts) == 6

    assert issue.call_count == 3
    client_issue, wrong_issue, server_issue = issue.call_args_list
    assert client_issue.args[1:3] == wrong_issue.args[1:3]
    assert client_issue.args[4] == wrong_issue.args[4] == client
    assert server_issue.args[4] == "localhost"
    for call, service, is_server in (
        (client_issue, client, False),
        (wrong_issue, rejected, False),
        (server_issue, server, True),
    ):
        role = bao.roles[call.args[3]]
        uri = f"spiffe://marty.internal/service/{service}"
        assert role["allowed_uri_sans"] == [uri]
        assert call.kwargs["uri_sans"] == uri
        assert role["server_flag"] is is_server
        assert role["client_flag"] is (not is_server)
        assert role["use_csr_sans"] is False
        assert role["use_csr_common_name"] is False
        assert role["allow_any_name"] is False
        assert role["allow_subdomains"] is False
        assert role["allow_ip_sans"] is is_server
        assert role["allowed_domains"] == ["localhost" if is_server else client]

    client_prefix = f"MARTY_TEST_{prefix}_{client.upper()}_CLIENT_TLS_"
    server_prefix = f"MARTY_TEST_{prefix}_GRPC_SERVER_TLS_"
    for identity_prefix in (client_prefix, server_prefix):
        assert environment[identity_prefix + "KMS_PROVIDER"] == "openbao-transit"
        assert environment[identity_prefix + "KMS_KEY_VERSION"] == "1"
        assert environment[identity_prefix + "KMS_ADDR"] == "https://127.0.0.1:8200"
        token_file = Path(environment[identity_prefix + "KMS_TOKEN_FILE"])
        assert token_file.read_text() != bao.token
        if fixture.os.name != "nt":
            assert token_file.stat().st_mode & 0o777 == 0o600
    assert Path(environment[
        f"MARTY_TEST_{prefix}_{client.upper()}_CLIENT_WRONG_URI_CERT_FILE"
    ]).read_text() == "public-certificate"


@pytest.mark.parametrize("unsafe_metadata", [
    {"exportable": True}, {"allow_plaintext_backup": True}, {"latest_version": 2},
])
def test_workload_profile_rejects_unsafe_signer_before_issuing_certificates(
    tmp_path, unsafe_metadata,
):
    bao = WorkloadBao(unsafe_metadata)
    with patch.object(fixture, "public_certificate") as issue:
        with pytest.raises(RuntimeError, match="unexpected workload signer metadata"):
            fixture.policy_workload_environment(
                bao, tmp_path, "https://127.0.0.1:8200", owner_inputs(tmp_path),
                profile="organization-auth",
            )
    issue.assert_not_called()
    assert not bao.policies
    assert not bao.sign_attempts


def test_unknown_profile_fails_before_starting_backend():
    with patch.object(fixture.subprocess, "Popen") as start:
        with pytest.raises(ValueError, match="unknown native workload fixture profile"):
            fixture.execute(Path("unused-bao"), ["unused-test"], profile="unknown")
    start.assert_not_called()


@pytest.mark.parametrize("profile", [None, "organization-auth"])
def test_native_lifecycle_preserves_default_and_selects_requested_profile(profile):
    server = Mock()
    server.wait.return_value = 0
    selected = profile or "policy-flow"
    with patch.object(fixture.subprocess, "Popen", return_value=server), \
            patch.object(fixture, "wait_for_openbao", return_value=Mock()), \
            patch.object(fixture, "owner_environment", return_value={"OWNER_FIXTURE": "1"}), \
            patch.object(fixture, "policy_workload_environment", return_value={"WORKLOAD_FIXTURE": "1"}) as workloads, \
            patch.object(fixture, "issuance_signing_environment", return_value={"ISSUANCE_FIXTURE": "1"}) as issuance, \
            patch.dict(fixture.os.environ, {"HTTP_PROXY": "http://127.0.0.1:1"}, clear=True), \
            patch.object(fixture.subprocess, "run", return_value=Mock(returncode=0)) as run:
        kwargs = {} if profile is None else {"profile": profile}
        assert fixture.execute(Path("verified-bao"), ["selected-test"], **kwargs) == 0
        assert workloads.call_args.kwargs == {"profile": selected}
        child_environment = run.call_args.kwargs["env"]
        assert child_environment["MARTY_TEST_NATIVE_WORKLOAD_PROFILE"] == selected
        assert child_environment["OWNER_FIXTURE"] == "1"
        assert child_environment["WORKLOAD_FIXTURE"] == "1"
        assert "HTTP_PROXY" not in child_environment
        assert "BAO_DEV_ROOT_TOKEN_ID" not in child_environment
        if profile is None:
            issuance.assert_called_once()
            assert child_environment["ISSUANCE_FIXTURE"] == "1"
        else:
            issuance.assert_not_called()
            assert "ISSUANCE_FIXTURE" not in child_environment
    server.terminate.assert_called_once()
    server.wait.assert_called_once_with(timeout=10)
