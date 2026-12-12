"""Native DIDComm Compose ownership guards; no deployment operations."""

from pathlib import Path
from copy import deepcopy
import runpy

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
AUTHCRYPT = "docker-compose.profile.issuance-native-authcrypt.yml"
CONFORMANCE = "docker-compose.profile.didcomm-native-conformance.yml"


@pytest.mark.parametrize(
    "options, expected",
    [({}, True), ({"create_host_path": False}, True),
     ({"create_host_path": True}, False), ({"create_host_path": None}, False),
     ({"create_host_path": "false"}, False), ({"create_host_path": 0}, False),
     (None, False)],
)
def test_bind_no_create_uses_typed_compose_false_default(options, expected):
    policy = runpy.run_path(
        str(ROOT / "scripts/validate_beta_didcomm_configuration.py")
    )
    mount = {"type": "bind", "bind": options}
    assert policy["bind_does_not_create_host_path"](mount) is expected
    mount["type"] = "volume"
    assert policy["bind_does_not_create_host_path"](mount) is False


def _native_source(beta):
    overlay = beta["services"]["issuance-native"]
    assert set(overlay) == {"extends", "environment", "secrets"}
    assert overlay["extends"] == {
        "file": "docker-compose.service.issuance-native.yml",
        "service": "issuance-native",
    }
    extraction = runpy.run_path(
        str(ROOT / "scripts/test_conformance_native_compose.py")
    )
    native = extraction["complete_common"](
        yaml.safe_load((ROOT / extraction["COMMON"]).read_text()),
        yaml.safe_load((ROOT / extraction["RUNTIME"]).read_text()),
    )["services"]["issuance-native"]
    native["environment"].update(overlay["environment"])
    native["secrets"].extend(overlay["secrets"])
    return native


def test_beta_native_inherits_existing_resolver_and_endpoint_policy() -> None:
    base = yaml.safe_load((ROOT / "docker-compose.base.yml").read_text())
    beta = yaml.safe_load((ROOT / "docker-compose.beta.yml").read_text())
    legacy = base["services"]["issuance"]["environment"]
    native = _native_source(beta)["environment"]
    for name in (
        "ISSUANCE_OFFER_TTL_MINUTES",
        "VCDM_RELATED_RESOURCE_URLS",
        "UNIVERSAL_RESOLVER_URL",
        "DIDCOMM_DID_WEB_INTERNAL_BASE_URL",
        "DIDCOMM_ALLOW_PRIVATE_IPS",
    ):
        assert native[name] == legacy[name]
    assert "CANVAS_CREDENTIALS_STATUS_SYNC_URL" not in native
    assert "CANVAS_CREDENTIALS_STATUS_SYNC_URL" not in legacy
    assert native["DIDCOMM_ALLOW_PRIVATE_IPS"] == "${DIDCOMM_ALLOW_PRIVATE_IPS:-false}"
    assert "DIDCOMM_ENCRYPTION_POLICY_FILE" not in native
    assert "DIDCOMM_TLS_CA_FILE" not in native


def _source_initiation_model():
    base = yaml.safe_load((ROOT / "docker-compose.base.yml").read_text())
    beta = yaml.safe_load((ROOT / "docker-compose.beta.yml").read_text())
    # Source-only guard; the explicit Compose gate checks the actual merge.
    services = deepcopy(base["services"])
    services["issuance-native"] = _native_source(beta)
    for name in ("flow", "issuance"):
        services[name]["environment"].update(beta["services"][name]["environment"])
    return base, beta, {"services": services}


def test_beta_initiation_consumer_selection_preserves_other_owners() -> None:
    base, beta, model = _source_initiation_model()
    gate = runpy.run_path(str(ROOT / "scripts/test_didcomm_native_compose.py"))
    gate["assert_initiation_consumer_bindings"](model)
    assert "ISSUANCE_SERVICE_URL" not in beta["services"]["flow"]["environment"]
    base_flow = base["services"]["flow"]["environment"]
    assert base_flow["ISSUANCE_GRPC_TARGET"] == "https://issuance-native:9005"
    assert base_flow["ISSUANCE_SERVICE_URL"] == "http://issuance:8005"
    assert base_flow["ISSUANCE_NATIVE_SERVICE_URL"] == "http://issuance-native:8005"
    production = yaml.safe_load((ROOT / "docker-compose.selfhost.prod.yml").read_text())
    assert production["services"]["flow"]["environment"]["ISSUANCE_GRPC_TARGET"] == (
        "https://issuance-native:9005"
    )
    assert production["services"]["flow"]["environment"]["ISSUANCE_SERVICE_URL"] == (
        "http://issuance:8005"
    )
    for key in ("ISSUANCE_API_KEY_FILE", "SIGNING_KEYS_INTERNAL_API_KEY_FILE"):
        assert (
            production["services"]["flow"]["environment"][key]
            == "/run/secrets/issuance_api_key"
        )
    assert production["services"]["flow"]["secrets"].count("issuance_api_key") == 1
    assert (
        production["services"]["gateway"]["environment"]["ISSUANCE_NATIVE_SERVICE_URL"]
        == "http://issuance-native:8005"
    )
    assert (
        production["services"]["gateway"]["environment"]["ISSUANCE_SERVICE_URL"]
        == "http://issuance:8005"
    )
    assert production["services"]["issuance-native"]["extends"] == {
        "file": "docker-compose.service.issuance-native-runtime.yml",
        "service": "issuance-native",
    }


@pytest.mark.parametrize(
    "service,key,value",
    (
        ("flow", "ISSUANCE_GRPC_TARGET", "issuance:9005"),
        ("flow", "ISSUANCE_SERVICE_URL", "http://issuance-native:8005"),
        ("flow", "GRPC_SERVICE_TOKEN", "wrong-synthetic-token"),
        ("issuance-native", "CT_GRPC_TARGET", "wrong-template:9003"),
        ("issuance-native", "ISSUANCE_GRPC_ENABLED", "false"),
    ),
)
def test_initiation_binding_guard_rejects_consumer_drift(service, key, value) -> None:
    _, _, model = _source_initiation_model()
    model["services"][service]["environment"][key] = value
    gate = runpy.run_path(str(ROOT / "scripts/test_didcomm_native_compose.py"))
    with pytest.raises(AssertionError):
        gate["assert_initiation_consumer_bindings"](model)


def test_native_authcrypt_mount_is_exact_read_only_and_explicit() -> None:
    overlay = yaml.safe_load((ROOT / AUTHCRYPT).read_text())
    base = yaml.safe_load((ROOT / "docker-compose.base.yml").read_text())
    native_profile = yaml.safe_load(
        (ROOT / "docker-compose.profile.issuance-native.yml").read_text()
    )
    assert set(overlay) == {"services", "x-native-issuance-policy"}
    assert set(overlay["services"]) == {"issuance-native"}
    native = overlay["services"]["issuance-native"]
    assert set(native) == {"environment", "volumes", "depends_on"}
    assert native["environment"] == {
        "DIDCOMM_ENCRYPTION_POLICY_FILE": "/run/secrets/didcomm-authcrypt/didcomm-encryption-policy.json",
    }
    assert [mount["target"] for mount in native["volumes"]] == [
        "/run/secrets/didcomm-authcrypt/didcomm-encryption-policy.json",
    ]
    assert native["volumes"][0]["read_only"] is True and native["volumes"][0][
        "bind"
    ] == {"create_host_path": False}
    assert (
        native["depends_on"]["openbao-init"]["condition"]
        == "service_completed_successfully"
    )
    selected = native_profile["services"]["issuance-native"]
    assert not {"DIDCOMM_KMS_ADDR", "DIDCOMM_KMS_CA_CERT_FILE", "DIDCOMM_KMS_TOKEN_FILE"} & set(selected["environment"])
    assert selected["environment"]["INTEGRATION_SECRET_KMS_URL"] == "https://signing-keys:8018/internal"
    assert selected["environment"]["ISSUANCE_CREDENTIAL_SIGN_GRANT_MINT_TOKEN_FILE"] == "/bao/issuance-credential-grant/token"
    signing = base["services"]["signing-keys"]
    assert signing["environment"]["DIDCOMM_KMS_TOKEN_FILE"] == "/bao/didcomm-issuance-token/token"
    assert "openbao_didcomm_issuance_token:/bao/didcomm-issuance-token:ro" in signing["volumes"]
    assert "openbao_didcomm_issuance_token:/bao/didcomm-issuance-token:ro" not in selected["volumes"]
    assert (
        base["services"]["openbao-init"]["environment"]["DIDCOMM_KMS_PLUGIN_REQUIRED"]
        == "true"
    )
    assert (
        base["services"]["openbao-init"]["environment"][
            "BAO_DIDCOMM_ISSUANCE_TOKEN_FILE"
        ]
        == "/bao/didcomm-issuance-token/token"
    )


def test_native_conformance_trust_and_host_access_are_explicit() -> None:
    overlay = yaml.safe_load((ROOT / CONFORMANCE).read_text())
    assert set(overlay) == {"services"}
    assert set(overlay["services"]) == {"issuance-native"}
    native = overlay["services"]["issuance-native"]
    assert set(native) == {"environment", "volumes", "extra_hosts"}
    assert native["environment"] == {
        "DIDCOMM_TLS_CA_FILE": "/run/secrets/didcomm-conformance-root-ca.pem",
        "DIDCOMM_ALLOW_PRIVATE_IPS": "true",
    }
    assert native["volumes"] == [
        {
            "type": "bind",
            "source": "${OIDF_TLS_CERT_DIR:?set OIDF_TLS_CERT_DIR to generated conformance material}/root-ca.pem",
            "target": "/run/secrets/didcomm-conformance-root-ca.pem",
            "read_only": True,
            "bind": {"create_host_path": False},
        }
    ]
    assert native["extra_hosts"] == ["host.docker.internal:host-gateway"]


def test_native_profiles_follow_the_explicit_conformance_owner() -> None:
    for path in (
        "docker-compose.base.yml",
        "docker-compose.selfhost.prod.yml",
        "docker-compose.ui-prod.yml",
        "docker-compose.ui-release.yml",
    ):
        source = (ROOT / path).read_text(encoding="utf-8")
        assert AUTHCRYPT not in source
        assert CONFORMANCE not in source
    stack = runpy.run_path(str(ROOT / "scripts/conformance_stack.py"))
    command = stack["compose_command"]("marty-conformance-reference")
    assert all(AUTHCRYPT not in part for part in command)
    assert sum(CONFORMANCE in part for part in command) == 1
    legacy_command = stack["compose_command"](
        "marty-conformance-reference",
        issuance_owner="legacy",
    )
    assert all(
        AUTHCRYPT not in part and CONFORMANCE not in part for part in legacy_command
    )
    with pytest.raises(ValueError, match="requires the native"):
        stack["compose_command"](
            "marty-conformance-reference",
            issuance_owner="legacy",
            include_didcomm_authcrypt=True,
        )


def test_native_compose_gate_is_required_before_image_builds() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    job = workflow["jobs"]["test-rust-service-images"]
    assert not job.get("continue-on-error", False)
    steps = job["steps"]
    names = [step.get("name", "") for step in steps]
    name = "Verify native DIDComm configuration ownership"
    assert names.count(name) == 1
    index = names.index(name)
    assert steps[index] == {
        "name": name,
        "env": {
            "CARGO_TARGET_DIR": "${{ runner.temp }}/compose-catalog-target",
            "PYTHONDONTWRITEBYTECODE": "1",
        },
        "run": 'python3 scripts/test_didcomm_native_compose.py --compose-command "$RUNNER_TEMP/compose-render-v5.4.0"',
    }
    assert names.index("Verify generated beta application image configuration") < index
    assert index < next(
        i
        for i, step in enumerate(steps)
        if "docker/build-push-action@" in step.get("uses", "")
    )


def test_configured_native_policy_retains_missing_issuer_fail_closed_guard() -> None:
    # Source registration guard only; Rust behavior is qualified by the existing
    # native policy tests, not by this Python assertion.
    source = (ROOT / "rust/services/issuance/src/initiation_didcomm.rs").read_text(
        encoding="utf-8"
    )
    loader = source.split("fn load_active_policy(", 1)[1].split(
        "fn preflight_plaintext(", 1
    )[0]
    assert "active.ok_or(NativeDidcommError::EncryptionPolicyUnavailable)" in loader
    assert "fn configured_policy_requires_the_active_issuer()" in source


@pytest.mark.parametrize(
    "mutation", ("policy", "source", "writable", "auto-create", "unrelated-service")
)
def test_native_kms_and_full_model_guards_reject_configuration_loss(mutation) -> None:
    gate = runpy.run_path(str(ROOT / "scripts/test_didcomm_native_compose.py"))
    # Use the existing typed fixture for the new two-service custody boundary;
    # the source ownership tests above and Compose gate cover actual merging.
    previous = runpy.run_path(str(ROOT / "tests/test_beta_didcomm_selector.py"))["model"](False)
    expected = gate["expected_model"](previous, authcrypt=True, conformance=False)
    gate["assert_native_kms_policy"](expected)
    actual = deepcopy(expected)
    native = actual["services"]["issuance-native"]
    policy_mount = next(
        item
        for item in native["volumes"]
        if item.get("target")
        == "/run/secrets/didcomm-authcrypt/didcomm-encryption-policy.json"
    )
    if mutation == "policy":
        native["environment"].pop("DIDCOMM_ENCRYPTION_POLICY_FILE")
    elif mutation == "source":
        policy_mount["source"] = "synthetic-wrong-policy-directory"
    elif mutation == "writable":
        policy_mount["read_only"] = False
    elif mutation == "auto-create":
        policy_mount["bind"]["create_host_path"] = True
    else:
        actual["services"]["gateway"]["volumes"] = [deepcopy(policy_mount)]
    with pytest.raises(AssertionError):
        gate["assert_model"](actual, expected)
    with pytest.raises(gate["DidcommConfigurationError"]):
        gate["assert_native_kms_policy"](actual)
