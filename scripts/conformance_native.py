"""Closed native conformance selection and release preflight; no legacy fallback."""

from __future__ import annotations

import json
import re
import runpy
import subprocess
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
POLICY = runpy.run_path(str(ROOT / "scripts/validate_beta_didcomm_configuration.py"))
RELEASE = runpy.run_path(str(ROOT / "scripts/prepare_official_beta_release.py"))
CA_TARGET = "/run/secrets/didcomm-conformance-root-ca.pem"
NATIVE_URL = "http://issuance-native:8005"
LEGACY_URL = "http://issuance:8005"
CAPABILITY_PATH = "contracts/issuance-native-coverage.json"
REQUIRED_OPERATIONS = {
    ("GET", "/v1/issuance/authorize"): (
        "authorize",
        "oid4vci_authorization_behavior_contract",
    ),
    ("POST", "/v1/issuance/par"): (
        "pushed_authorization_request",
        "oid4vci_authorization_behavior_contract",
    ),
    ("POST", "/v1/issuance/deferred-credential"): (
        "deferred_credential",
        "oid4vci_authorization_behavior_contract",
    ),
    ("POST", "/v1/issuance/notification"): (
        "notification_endpoint",
        "oid4vci_authorization_behavior_contract",
    ),
    ("PUT", "/v1/issuance/oid4vci-clients"): (
        "put_oid4vci_registered_client",
        "oid4vci_authorization_behavior_contract",
    ),
    ("POST", "/v1/issuance/transactions/{tx_id}/revoke"): (
        "revoke_transaction",
        "oid4vci_authorization_behavior_contract",
    ),
    ("GET", "/v1/issuance/credentials"): (
        "list_credentials",
        "oid4vci_authorization_behavior_contract",
    ),
    ("POST", "/v1/issuance/initiate"): (
        "initiate_issuance",
        "initiation_behavior_contract",
    ),
    ("POST", "/v1/issuance/didcomm/deliver"): (
        "didcomm_deliver",
        "didcomm_behavior_contract",
    ),
    ("POST", "/v1/issued-credentials/{credential_id}/renew"): (
        "renew_issued_credential",
        "renewal_behavior_contract",
    ),
    ("GET", "/v1/issued-credentials"): (
        "list_issued_credentials",
        "issued_credential_adapter_behavior_contract",
    ),
    ("GET", "/v1/issued-credentials/{credential_id}"): (
        "get_issued_credential",
        "issued_credential_adapter_behavior_contract",
    ),
    ("POST", "/v1/issued-credentials/{credential_id}/revoke"): (
        "revoke_issued_credential",
        "issued_credential_adapter_behavior_contract",
    ),
    ("POST", "/v1/issued-credentials/{credential_id}/suspend"): (
        "suspend_issued_credential",
        "issued_credential_adapter_behavior_contract",
    ),
    ("POST", "/v1/issued-credentials/{credential_id}/reinstate"): (
        "reinstate_issued_credential",
        "issued_credential_adapter_behavior_contract",
    ),
}
REQUIRED_ENVIRONMENT = (
    "TOKEN_RATE_LIMIT",
    "DATABASE_URL",
    "ISSUER_BASE_URL",
    "TOKEN_HMAC_KEY",
    "ISSUANCE_API_KEY",
    "SIGNING_KEYS_INTERNAL_URL",
    "SIGNING_KEYS_INTERNAL_API_KEY",
    "ORG_GRPC_TARGET",
    "CT_GRPC_TARGET",
    "RP_GRPC_TARGET",
    "CREDENTIAL_TEMPLATE_SERVICE_URL",
    "REVOCATION_PROFILE_SERVICE_URL",
)
CONTROL_PLANE_TARGETS = {
    "ORG_GRPC_TARGET": "https://organization:9002",
    "CT_GRPC_TARGET": "https://credential-template:9003",
    "RP_GRPC_TARGET": "https://revocation-profile:9013",
}
TOKEN_CONSUMERS = (
    "gateway",
    "auth",
    "organization",
    "credential-template",
    "trust-profile",
    "compliance-profile",
    "presentation-policy",
    "deployment-profile",
    "flow",
    "issuance",
    "revocation-profile",
    "device-registration",
    "verification",
)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def validate_capabilities(document: dict[str, Any]) -> None:
    """Source ownership floor only; runtime conformance is still mandatory."""
    try:
        require(
            document["schema"] == "marty.issuance-native-coverage/v1",
            "Unsupported native coverage schema",
        )
        selected = {}
        for row in document["native_http"]:
            key = (row["method"], row["path"])
            require(key not in selected, "Ambiguous native coverage operation")
            selected[key] = row
        for key, (operation, flag) in REQUIRED_OPERATIONS.items():
            row = selected.get(key, {})
            require(
                row.get("operation") == operation and row.get(flag) is True,
                "Required native conformance capability is not selected",
            )
    except (KeyError, TypeError, AttributeError):
        raise ValueError("Invalid native coverage model") from None


def validate_model(
    model: dict[str, Any], *, project: str, authcrypt: bool, local_build: bool
) -> None:
    """Validate actual Compose output, never a service name treated as proof."""
    try:
        services = model["services"]
        native, legacy, gateway = (
            services[name] for name in ("issuance-native", "issuance", "gateway")
        )
        env = POLICY["environment_mapping"](native["environment"])
        previous = POLICY["environment_mapping"](legacy["environment"])
        edge = POLICY["environment_mapping"](gateway["environment"])
        for owner in (env, previous):
            require(
                "INTEGRATION_SECRET_MASTER_KEY" not in owner
                and "INTEGRATION_SECRET_MASTER_KEY_FILE" not in owner,
                "Local integration-secret master-key custody is forbidden",
            )
        require(
            env.get("INTEGRATION_SECRET_KMS_URL")
            == "https://signing-keys:8018/internal",
            "Native remote integration-secret URL is incomplete",
        )
        require(
            env.get("INTEGRATION_SECRET_KMS_CA_FILE")
            == "/run/secrets/dev_integration_secret_ca",
            "Native remote integration-secret trust is incomplete",
        )
        require(
            isinstance(env.get("SIGNING_KEYS_INTEGRATION_SECRET_KEY"), str)
            and len(env["SIGNING_KEYS_INTEGRATION_SECRET_KEY"].strip()) >= 32
            and env["SIGNING_KEYS_INTEGRATION_SECRET_KEY"]
            != env.get("SIGNING_KEYS_INTERNAL_API_KEY")
            and env["SIGNING_KEYS_INTEGRATION_SECRET_KEY"]
            != env.get("ISSUANCE_API_KEY"),
            "Native remote integration-secret credential is incomplete",
        )
        require(
            isinstance(env.get("SIGNING_KEYS_ISSUER_SIGN_KEY"), str)
            and len(env["SIGNING_KEYS_ISSUER_SIGN_KEY"].strip()) >= 32
            and env["SIGNING_KEYS_ISSUER_SIGN_KEY"]
            not in {
                env.get("SIGNING_KEYS_INTEGRATION_SECRET_KEY"),
                env.get("SIGNING_KEYS_INTERNAL_API_KEY"),
                env.get("ISSUANCE_API_KEY"),
            },
            "Native remote issuer-sign credential is incomplete",
        )
        require(
            any(
                secret.get("source") == "dev_integration_secret_ca"
                and secret.get("target") == "/run/secrets/dev_integration_secret_ca"
                for secret in native.get("secrets", [])
            ),
            "Native remote integration-secret CA mount is incomplete",
        )
        require(
            edge.get("ISSUANCE_NATIVE_SERVICE_URL") == NATIVE_URL,
            "Native gateway selection must be explicit",
        )
        require(
            edge.get("ISSUANCE_SERVICE_URL") == LEGACY_URL,
            "Legacy HTTP owner must be retained",
        )
        require(
            previous.get("DIDCOMM_DELIVERY_OWNER") == "native",
            "DIDComm delivery owner must be native",
        )
        require(
            previous.get("ISSUANCE_NATIVE_SERVICE_URL") == NATIVE_URL,
            "DIDComm native service URL must be selected",
        )
        require(
            env.get("SERVICE_NAME") == "issuance_native",
            "Native executable selector is missing",
        )
        require(
            native.get("entrypoint") == ["/app/services/entrypoint.sh"]
            and native.get("command") == [],
            "Native entrypoint is incompatible",
        )
        require(
            not native.get("ports") and not native.get("container_name"),
            "Native owner must remain project isolated",
        )
        require(
            native["healthcheck"]["test"]
            == ["CMD", "curl", "--fail", "http://localhost:8005/health"],
            "Native readiness probe is missing",
        )
        for dependency, condition in (
            ("issuance-migrations", "service_completed_successfully"),
            ("postgres", "service_healthy"),
        ):
            require(
                native["depends_on"][dependency]["condition"] == condition,
                "Native database readiness is incomplete",
            )
        require(
            gateway["depends_on"]["issuance-native"]["condition"] == "service_healthy",
            "Gateway must wait for native readiness",
        )
        for key in (
            *REQUIRED_ENVIRONMENT,
            "ISSUANCE_OFFER_TTL_MINUTES",
            "ISSUANCE_AUTH_SESSION_TTL_MINUTES",
            "ALLOWED_REDIRECT_URIS",
            "VCDM_RELATED_RESOURCE_URLS",
            "UNIVERSAL_RESOLVER_URL",
            "DIDCOMM_DID_WEB_INTERNAL_BASE_URL",
        ):
            if key == "SIGNING_KEYS_INTERNAL_URL":
                require(
                    env.get(key) == "http://gateway:8000/internal/signing-keys"
                    and previous.get(key) == "http://gateway:8000/internal/signing-keys",
                    "Issuance managed signing route is not bound to Gateway",
                )
                continue
            require(
                env.get(key) == previous.get(key),
                f"Native and issuance alias configuration is not paired: {key}",
            )
        for key in REQUIRED_ENVIRONMENT:
            require(
                isinstance(env.get(key), str) and bool(env[key].strip()),
                "Mandatory native issuance configuration is missing",
            )
        for owner in (env, previous):
            require(
                owner.get("GRPC_TLS_CA_CERT") == "/run/secrets/workload_identity_ca_cert"
                and all(owner.get(key) == target for key, target in CONTROL_PLANE_TARGETS.items()),
                "Issuance control-plane TLS targets or public CA are incomplete",
            )
        token = env.get("GRPC_SERVICE_TOKEN")
        require(
            isinstance(token, str) and len(token.strip()) >= 32,
            "Native service authentication is missing or too short",
        )
        for name in ("issuance-native", *TOKEN_CONSUMERS):
            peer = POLICY["environment_mapping"](services[name]["environment"])
            require(
                peer.get("GRPC_SERVICE_TOKEN") == token
                and not peer.get("GRPC_SERVICE_TOKEN_FILE"),
                "Native service authentication is not paired",
            )
        require(
            env["ISSUANCE_API_KEY"] == edge.get("ISSUANCE_API_KEY"),
            "Gateway native management key is not paired",
        )
        require(
            env["SIGNING_KEYS_INTERNAL_API_KEY"]
            == edge.get("SIGNING_KEYS_INTERNAL_API_KEY"),
            "Native signing key is not paired",
        )
        require(
            env.get("DIDCOMM_ALLOW_PRIVATE_IPS")
            == previous.get("DIDCOMM_ALLOW_PRIVATE_IPS")
            == "true",
            "Conformance endpoint policy is not paired",
        )
        require(
            env.get("DIDCOMM_TLS_CA_FILE")
            == previous.get("DIDCOMM_TLS_CA_FILE")
            == CA_TARGET,
            "Conformance trust is not paired",
        )
        mounts = []
        for service in (legacy, native):
            items = [
                item
                for item in service.get("volumes", [])
                if item.get("target") == CA_TARGET
            ]
            require(len(items) == 1, "Conformance CA mount is missing or ambiguous")
            item = items[0]
            require(
                item.get("type") == "bind" and item.get("read_only") is True,
                "Conformance CA mount must be read-only",
            )
            mounts.append(item)
        require(
            mounts[0]["source"] == mounts[1]["source"]
            # Compose 2.38.2 serializes a false CreateHostPath as bind: {}
            # (including with --no-normalize). Omitted bools are false in its
            # typed model; an explicit true must still fail this guard.
            and POLICY["bind_does_not_create_host_path"](mounts[1]),
            "Native CA mount is not paired or may create a host path",
        )
        POLICY["validate_model"](
            model,
            authcrypt_enabled=authcrypt,
            base_https="openbao-tls-init" in model["services"],
        )
        image = native.get("image", "")
        if local_build:
            require(
                image == f"{project}-issuance-native",
                "Local native image must be project scoped",
            )
            require(
                native["build"]["dockerfile"] == "services/Dockerfile",
                "Local native build is missing",
            )
            require(
                native["build"]["args"]["SERVICE_NAME"] == "issuance-native",
                "Local native build selector is incompatible",
            )
        else:
            unbound_builds = sorted(
                name for name, service in services.items() if service.get("build")
            )
            require(
                not unbound_builds,
                "Released conformance contains source builds: " + ", ".join(unbound_builds),
            )
            require(
                not native.get("build") and native.get("pull_policy") == "always",
                "Released native mode must not build or reuse mutable images",
            )
            uri, digest = image.rsplit("@", 1)
            require(
                RELEASE["image_reference"]({"uri": uri, "digest": digest}, "services")[
                    "reference"
                ]
                == image,
                "Native image must use its exact services digest",
            )
            require(
                image == gateway.get("image"),
                "Gateway/native services artifacts must be paired",
            )
            bridge = services.get("envoy-issuance-bridge", {})
            require(
                bridge.get("image") == image
                and bridge.get("pull_policy") == "always"
                and bridge.get("entrypoint")
                == ["/usr/local/bin/marty-keyless-grpc-bridge"],
                "Envoy issuance bridge must use the exact services artifact and keyless entrypoint",
            )
    except (
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
        RELEASE["OfficialReleaseError"],
    ):
        raise ValueError("Invalid native conformance model") from None


class _CommandFailed(ValueError):
    def __init__(self, returncode: int):
        self.returncode = returncode
        super().__init__(f"Native conformance preflight command failed (exit {returncode})")


def _run(command: list[str], *, runner, capture: bool = False, timeout: int = 60):
    result = runner(
        command,
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode:
        raise _CommandFailed(result.returncode)
    return result.stdout if capture else None


def verify_release(
    manifest: Path, checksums: Path, revision: str, image: str, *, runner=subprocess.run
) -> dict[str, Any]:
    """Reuse authoritative release inputs plus the existing GitHub attestation trust."""
    stage = "manifest validation"
    try:
        plan = RELEASE["validate_release_inputs"](
            manifest, checksums, expected_ui_revision=revision, rust_only=True
        )
        require(
            plan["images"]["services"]["reference"] == image,
            "Native image differs from the authenticated release",
        )
        legacy, renamed = RELEASE["APPLICATION_PRODUCERS"]
        producer = plan.get("producer_repository", legacy)
        stage = "manifest attestation"
        verification = ["gh", "attestation", "verify", str(manifest.resolve()), "--repo", producer]
        if producer == renamed:
            stage = "application repository identity"
            identity = _run(["gh", "api", "repositories/1140864197", "--jq", ".full_name"],
                            runner=runner, capture=True)
            require(identity.strip() == producer, "Native release application repository identity differs")
            stage = "manifest attestation"
            verification.extend(["--signer-repo", producer, "--source-digest", revision])
        _run(verification, runner=runner)
        stage = "manifest revalidation"
        require(
            RELEASE["validate_release_inputs"](
                manifest, checksums, expected_ui_revision=revision, rust_only=True
            )
            == plan,
            "Release inputs changed during attestation verification",
        )
        stage = "native capability source"
        source = _run(
            ["git", "show", f"{revision}:{CAPABILITY_PATH}"],
            runner=runner,
            capture=True,
        )
        require(
            len(source) <= 2 * 1024 * 1024, "Native coverage source exceeds its bound"
        )
        validate_capabilities(json.loads(source))
        return plan
    except _CommandFailed as error:
        raise ValueError(
            f"Native release qualification failed at {stage} (exit {error.returncode})"
        ) from None
    except (
        OSError,
        subprocess.SubprocessError,
        RELEASE["OfficialReleaseError"],
        json.JSONDecodeError,
    ):
        raise ValueError(f"Native release qualification failed at {stage}") from None


def probe_image(
    image: str, project: str, *, plan: dict[str, Any] | None,
    cached_only: bool = False, runner=subprocess.run
) -> None:
    """Executable/linker preflight, NOT route/feature acceptance. No app launch."""
    owner = uuid.uuid4().hex
    name = f"{project}-native-probe-{owner}"
    created = None
    creation_attempted = False
    try:
        records = json.loads(
            _run(["docker", "image", "inspect", image], runner=runner, capture=True)
        )
        require(
            isinstance(records, list) and len(records) == 1,
            "Native artifact inspection is ambiguous",
        )
        record = records[0]
        require(record.get("Os") == "linux", "Native artifact platform is incompatible")
        if plan is not None:
            labels = record["Config"]["Labels"]
            require(
                image in record["RepoDigests"],
                "Native artifact digest is not the configured digest",
            )
            legacy, _ = RELEASE["APPLICATION_PRODUCERS"]
            producer = plan.get("producer_repository", legacy)
            require(
                producer in RELEASE["APPLICATION_PRODUCERS"]
                and labels.get("org.opencontainers.image.source") == f"https://github.com/{producer}",
                "Native artifact source label is incompatible",
            )
            require(
                labels.get("org.opencontainers.image.revision") == plan["marty_ui_sha"]
                and labels.get("org.opencontainers.image.version")
                == plan["release_version"],
                "Native artifact labels differ from the authenticated release",
            )
        creation_attempted = True
        returned_id = _run(
            [
                "docker",
                "create",
                *(["--pull", "never"] if cached_only else []),
                "--name",
                name,
                "--label",
                f"marty.conformance.native-probe={owner}",
                "--network",
                "none",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--entrypoint",
                "/bin/sh",
                image,
                "-ec",
                'test -x /app/services/entrypoint.sh; for binary in /usr/local/bin/marty-issuance-service /usr/local/bin/marty-keyless-grpc-bridge; do test -x "$binary"; native_linkage=$(ldd "$binary"); case "$native_linkage" in *"not found"*) exit 1;; esac; done',
            ],
            runner=runner,
            capture=True,
        ).strip()
        require(
            re.fullmatch(r"[0-9a-f]{64}", returned_id) is not None,
            "Native probe ownership is ambiguous",
        )
        created = returned_id
        _run(["docker", "start", "--attach", created], runner=runner)
    except (
        OSError,
        subprocess.SubprocessError,
        KeyError,
        TypeError,
        AttributeError,
        json.JSONDecodeError,
    ):
        raise ValueError("Native executable preflight failed") from None
    finally:
        # Resolve the unique label even if create timed out before returning its
        # ID. Never remove a name, an image, a project or an unverified ID.
        inspection = runner(
            ["docker", "container", "inspect", name],
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=30,
            check=False,
        )
        if inspection.returncode == 0:
            try:
                rows = json.loads(inspection.stdout)
                require(
                    isinstance(rows, list)
                    and len(rows) == 1
                    and rows[0]["Config"]["Labels"].get(
                        "marty.conformance.native-probe"
                    )
                    == owner,
                    "Native probe ownership verification failed",
                )
                exact_id = rows[0]["Id"]
                require(
                    re.fullmatch(r"[0-9a-f]{64}", exact_id) is not None
                    and (created is None or created == exact_id),
                    "Native probe ID verification failed",
                )
                _run(["docker", "rm", "--force", exact_id], runner=runner)
            except (
                KeyError,
                TypeError,
                AttributeError,
                IndexError,
                json.JSONDecodeError,
            ):
                raise ValueError(
                    "Native probe cleanup could not verify its owner"
                ) from None
        elif creation_attempted:
            raise ValueError(
                "Native probe cleanup could not verify whether creation left an owned container"
            )
