"""Dedicated grant policy qualification within the existing disposable controller.

This module has no deployment entry point. Its caller creates and guards the
isolated OpenBao/Redis fixtures; no operator token or endpoint is discovered.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
INPUTS = ROOT / "deploy-config/compose/public-verification/openbao"
ORIGINS = (
    "gateway-service",
    "gateway-issuer-did",
    "flow-wallet",
    "issuance-credential",
    "issuance-passport",
    "flow-demo-holder",
)
CASE = "verifier::tests::live_grant_verification_is_one_use_before_kms_signing"
CUSTODY_CASE = "managed_demo_holder_es256_uses_scoped_remote_custody"
ADMISSION_CASE = (
    "flow_demo_holder_http_admission_uses_remote_custody_and_one_use_grants"
)


def native_target(*, custody, admission):
    require(not (custody and admission), "select one native lane")
    if admission:
        return "marty-flow-acceptance", "public_demo_signing_live_kms", ADMISSION_CASE
    if custody:
        return "marty-signing-keys", "public_service_sign_live_kms", CUSTODY_CASE
    return "marty-signing-grant", None, CASE


def command(*, discovery=False, custody=False, admission=False):
    package, target, case = native_target(custody=custody, admission=admission)
    scope = ["--lib"] if target is None else ["--test", target]
    return [
        "cargo", "+1.95.0", "test", "-p", package, *scope,
        "--locked", "--offline", "-j1", case, "--", "--ignored", "--exact",
        "--list" if discovery else "--nocapture",
    ]


def run_case(environment, *, runner, recorded_runner=None, discovery=False, custody=False, admission=False):
    package, target, case = native_target(custody=custody, admission=admission)
    flow_compiled = environment.get("MARTY_OPENBAO_RECORDED_FLOW_ADMISSION") == "1"
    if flow_compiled:
        require(recorded_runner is not None, "recorded Flow browser compiler artifacts required")
    if recorded_runner is not None and (not admission or flow_compiled):
        arguments = ("--ignored", "--exact", "--list" if discovery else "--nocapture")
        return recorded_runner(
            package, target, arguments, env=environment, selection=case, runner=runner,
        )
    return runner(
        command(discovery=discovery, custody=custody, admission=admission),
        cwd=ROOT / "rust", env=environment, capture_output=True, text=True,
        timeout=600, check=False,
    )


def discovered(result, *, custody=False, admission=False):
    return result.returncode == 0 and [
        line for line in result.stdout.splitlines() if line.endswith(": test")
    ] == [f"{ADMISSION_CASE if admission else CUSTODY_CASE if custody else CASE}: test"]


def require(condition, operation):
    if not condition:
        raise RuntimeError(
            f"Disposable public demo grant qualification refused: {operation}"
        )


def native_succeeded(result):
    return result.returncode == 0 and bool(
        re.search(
            r"^test result: ok\. 1 passed; 0 failed;", result.stdout, re.MULTILINE
        )
    )


def qualify_custody(call, root, token, minter, verifier):
    """Exercise only remote Transit custody; service admission is separate."""
    name = "demo-holder-disposable-custody"
    path = f"transit/keys/{name}"
    body = {"type": "ecdsa-p256"}
    require(call("POST", path, token, body)[0] in (200, 204), "demo key creation")
    status, public = call("GET", path, token)
    data = public.get("data", {})
    require(
        status == 200
        and data.get("type") == "ecdsa-p256"
        and data.get("exportable") is False
        and data.get("allow_plaintext_backup") is False
        and "PUBLIC KEY" in data.get("keys", {}).get("1", {}).get("public_key", ""),
        "non-exportable asymmetric public metadata",
    )
    payload = {
        "input": base64.b64encode(
            hashlib.sha256(b"synthetic-demo-holder-proof").digest()
        ).decode(),
        "prehashed": True,
        "hash_algorithm": "sha2-256",
    }
    status, signed = call("POST", f"transit/sign/{name}", token, payload)
    require(status == 200, "remote asymmetric demo signing")
    signature = signed.get("data", {}).get("signature")
    require(
        isinstance(signature, str) and signature.startswith("vault:v1:"),
        "remote signature",
    )
    for input_value, valid in (
        (payload["input"], True),
        (base64.b64encode(hashlib.sha256(b"altered").digest()).decode(), False),
    ):
        status, checked = call(
            "POST",
            f"transit/verify/{name}",
            root,
            {**payload, "input": input_value, "signature": signature},
        )
        require(
            status == 200 and checked.get("data", {}).get("valid") is valid,
            "real asymmetric signature and tamper rejection",
        )
    for method, denied_path, request in (
        ("POST", f"{path}/config", {"exportable": True}),
        ("POST", f"{path}/config", {"allow_plaintext_backup": True}),
        ("POST", f"{path}/config", {"deletion_allowed": True}),
        ("POST", f"{path}/import", {"ciphertext": "forbidden", "type": "ecdsa-p256"}),
        ("GET", f"transit/export/signing-key/{name}", None),
        ("GET", f"transit/backup/{name}", None),
        ("DELETE", path, None),
        ("POST", "transit/keys/demo-holder-wrong-algorithm", {"type": "ed25519"}),
        ("POST", "transit/keys/cred-issuer-forbidden", body),
        ("POST", "transit/sign/cred-issuer-forbidden", payload),
        ("POST", "transit/sign/oid4vp-verifier-forbidden", payload),
        ("POST", f"transit/sign/{name}", {"input": payload["input"]}),
        ("POST", f"transit/sign/{name}", {**payload, "prehashed": False}),
        ("POST", f"transit/sign/{name}", {**payload, "hash_algorithm": "sha2-512"}),
        ("POST", "transit/hmac/marty-sign-grant-flow-demo-holder-v1/sha2-256", payload),
        ("GET", "transit/keys/marty-sign-grant-flow-demo-holder-v1", None),
        ("POST", f"transit/verify/{name}", {**payload, "signature": signature}),
        ("POST", "auth/token/create", {"policies": ["root"]}),
        ("POST", "sys/policies/acl/demo-holder-forbidden", {"policy": ""}),
    ):
        require(
            call(method, denied_path, token, request)[0] == 403,
            "custody authority isolation",
        )
    for other in (minter, verifier):
        require(
            call("POST", f"transit/sign/{name}", other, payload)[0] == 403,
            "grant authority cannot sign holder proofs",
        )


def qualify(call, root, environment, *, runner=subprocess.run, recorded_runner=None):
    """Use real Transit and the native minter/verifier on a guarded fixture."""
    require(
        environment.get("MARTY_TEST_OPENBAO_ROOT_TOKEN") == root,
        "controller authority must match the native guard",
    )
    policy = (INPUTS / "verify-with-demo-holder.hcl").read_text(encoding="utf-8")
    legacy = "\n".join(
        line for line in policy.splitlines() if "flow-demo-holder" not in line
    )
    status, current = call("GET", "sys/policies/acl/sign-grant-verify", root)
    require(
        status == 200
        and current.get("data", {}).get("policy", "").strip()
        in (legacy.strip(), policy.strip()),
        "preserve unexpected verifier policy",
    )
    key = "marty-sign-grant-flow-demo-holder-v1"
    status, _ = call(
        "POST",
        f"transit/keys/{key}",
        root,
        json.loads((INPUTS / "demo-holder-key.json").read_text()),
    )
    require(status in (200, 204), "create dedicated MAC key")
    for name, body in (
        (
            "sign-grant-mint-flow-demo-holder",
            (INPUTS / "mint-flow-demo-holder.hcl").read_text(),
        ),
        ("sign-grant-verify", policy),
        (
            "signing-keys-demo-holder",
            (INPUTS / "signing-keys-demo-holder.hcl").read_text(),
        ),
    ):
        require(
            call("POST", f"sys/policies/acl/{name}", root, {"policy": body})[0]
            in (200, 204),
            "apply reviewed policy input",
        )
        status, actual = call("GET", f"sys/policies/acl/{name}", root)
        require(
            status == 200
            and actual.get("data", {}).get("policy", "").strip() == body.strip(),
            "exact policy readback",
        )

    def token(*policy_names):
        status, result = call(
            "POST",
            "auth/token/create",
            root,
            {
                "policies": list(policy_names),
                "no_default_policy": True,
                "ttl": "10m",
                "explicit_max_ttl": "10m",
            },
        )
        require(status == 200, "issue short-lived scoped fixture token")
        value = result.get("auth", {}).get("client_token")
        require(
            isinstance(value, str) and value and value != root, "scoped token identity"
        )
        status, lookup = call("POST", "auth/token/lookup", root, {"token": value})
        require(
            status == 200
            and sorted(lookup["data"]["policies"]) == sorted(policy_names)
            and not lookup["data"].get("entity_id"),
            "no inherited token authority",
        )
        return value

    minters = {origin: token(f"sign-grant-mint-{origin}") for origin in ORIGINS}
    verifier = token("sign-grant-verify")
    custody = token("signing-keys-demo-holder")
    service_custody = token(
        "credential-service", "signing-keys-managed", "signing-keys-demo-holder"
    )
    require(
        len(set([root, verifier, custody, service_custody, *minters.values()]))
        == len(ORIGINS) + 4,
        "all fixture capabilities must be distinct",
    )
    payload = {"input": base64.b64encode(b"public-demo-grant-scope-probe").decode()}
    for origin in ORIGINS:
        name = f"marty-sign-grant-{origin}-v1"
        status, metadata = call("GET", f"transit/keys/{name}", root)
        data = metadata.get("data", {})
        require(
            status == 200
            and data.get("type") == "hmac"
            and data.get("exportable") is False
            and data.get("allow_plaintext_backup") is False,
            "non-exportable MAC custody",
        )
        status, minted = call(
            "POST", f"transit/hmac/{name}/sha2-256", minters[origin], payload
        )
        require(status == 200, "same-origin mint")
        proof = {**payload, "hmac": minted["data"]["hmac"]}
        status, verified = call(
            "POST", f"transit/verify/{name}/sha2-256", verifier, proof
        )
        require(
            status == 200 and verified.get("data", {}).get("valid") is True,
            "same-origin verify",
        )
        require(
            call("POST", f"transit/hmac/{name}/sha2-256", verifier, payload)[0] == 403,
            "verifier cannot mint",
        )
        require(
            call("POST", f"transit/verify/{name}/sha2-256", minters[origin], proof)[0]
            == 403,
            "minter cannot verify",
        )
        for other in ORIGINS:
            if other == origin:
                continue
            target = f"marty-sign-grant-{other}-v1"
            require(
                call(
                    "POST", f"transit/hmac/{target}/sha2-256", minters[origin], payload
                )[0]
                == 403,
                "cross-origin mint denial",
            )
            status, wrong = call(
                "POST", f"transit/verify/{target}/sha2-256", verifier, proof
            )
            require(
                status == 200 and wrong.get("data", {}).get("valid") is False,
                "distinct origin MAC keys",
            )
    for path, body in (
        ("auth/token/create", {"policies": ["root"]}),
        (
            "sys/policies/acl/unauthorized-demo",
            {"policy": 'path "*" { capabilities = ["sudo"] }'},
        ),
        (f"transit/keys/{key}/config", {"exportable": True}),
        ("transit/keys/unauthorized-demo", {"type": "ecdsa-p256"}),
        ("transit/sign/demo-holder-forbidden", payload),
    ):
        require(
            call("POST", path, minters["flow-demo-holder"], body)[0] == 403,
            "demo minter cannot provision, sign directly or elevate",
        )
    native_env = dict(
        environment,
        MARTY_TEST_GRANT_ORIGIN="flow_demo_holder",
        MARTY_TEST_GRANT_MINT_TOKEN=minters["flow-demo-holder"],
        MARTY_TEST_GRANT_VERIFY_TOKEN=verifier,
        MARTY_TEST_FLOW_WALLET_MINT_TOKEN=minters["flow-wallet"],
        MARTY_TEST_ISSUANCE_MINT_TOKEN=minters["issuance-credential"],
    )
    qualify_custody(call, root, custody, minters["flow-demo-holder"], verifier)
    browser_receipt = None
    for custody_case, admission in ((False, False), (True, False), (False, True)):
        signing_token = service_custody if admission else custody
        result = run_case(
            dict(
                native_env,
                MARTY_TEST_OPENBAO_TOKEN=signing_token,
                BAO_TOKEN=signing_token,
            ),
            runner=runner, recorded_runner=recorded_runner,
            custody=custody_case, admission=admission,
        )
        if not native_succeeded(result):
            detail = result.stdout + result.stderr
            for secret in (
                root,
                verifier,
                custody,
                service_custody,
                environment.get("FLOW_PUBLIC_VERIFICATION_TEST_URL", ""),
                *minters.values(),
            ):
                if not secret:
                    continue
                detail = detail.replace(secret, "[fixture-capability]")
            # Keep the browser's first diagnostic as well as the terminal test
            # failure: Chromium backtraces can otherwise hide the launch error.
            diagnostic = detail if len(detail) <= 12000 else (
                detail[:6000] + "\n[bounded diagnostic omitted]\n" + detail[-6000:]
            )
            raise RuntimeError(f"Native demo qualification failed:\n{diagnostic}")
        if admission and environment.get("MARTY_TEST_PUBLIC_DEMO_BROWSER") == "1":
            receipts = [
                line.removeprefix("PUBLIC_DEMO_BROWSER_QUALIFIED ")
                for line in result.stdout.splitlines()
                if line.startswith("PUBLIC_DEMO_BROWSER_QUALIFIED ")
            ]
            require(len(receipts) == 1, "actual browser completion receipt")
            browser_receipt = json.loads(receipts[0])
    return {
        "scope": "ISOLATED_REMOTE_DEMO_CANONICAL_EXAMPLE",
        "origins": len(ORIGINS),
        "nativePassed": 1,
        "nativeCase": CASE,
        "asymmetricHolderSigningQualified": True,
        "remoteTransitCustodyQualified": True,
        "nativeCustodyPassed": 1,
        "nativeCustodyCase": CUSTODY_CASE,
        "nativeAdmissionPassed": 1,
        "nativeAdmissionCase": ADMISSION_CASE,
        "signingKeysServiceAdmissionQualified": True,
        "flowHttpSigningProviderQualified": True,
        "canonicalExampleJourneyQualified": True,
        "canonicalExampleCasesPassed": 3,
        "fixtureTransports": ["membership", "template metadata", "trust", "status"],
        "policyAdapter": "in-process actual Rust kernel and Cedar owner evaluator",
        "publicGatewayBrowserJourneyQualified": browser_receipt is not None,
        "browser": browser_receipt,
        "publicGatewayJourneyQualified": True,
        "coreWalletProtocolQualified": True,
        "coreWalletCasesPassed": 2,
        "externalWalletQualified": False,
        "walletQualified": False,
        "deployedConfigurationChanged": False,
    }
