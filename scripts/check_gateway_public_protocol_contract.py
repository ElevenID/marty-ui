#!/usr/bin/env python3
"""Verify the Rust gateway boundary against the pinned Marty Protocol schemas."""

from __future__ import annotations

import argparse
import json
import re
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import tomllib

try:
    from scripts.check_generated_protocol_bindings import (
        assert_generated_bindings_current,
    )
    from scripts.check_public_protocol_documentation import (
        assert_documented_public_boundary,
    )
except ModuleNotFoundError:  # Direct `python scripts/...` execution.
    from check_generated_protocol_bindings import assert_generated_bindings_current
    from check_public_protocol_documentation import assert_documented_public_boundary


REPO_ROOT = Path(__file__).resolve().parents[1]
DTO_SHAPES = REPO_ROOT / "contracts" / "gateway-public-dto-shapes.json"
DISCOVERY_CONTRACT = REPO_ROOT / "contracts" / "gateway-discovery-behavior.json"
TRUST_BEHAVIOR_CONTRACT = REPO_ROOT / "contracts" / "gateway-trust-behavior.json"
ISSUED_CREDENTIAL_ADAPTERS = (
    REPO_ROOT / "contracts" / "issuance-issued-credential-adapters.json"
)
TRUST_CONFIGURATION_UI_PATHS = (
    "ui/src/components/console/trust/TrustProfileWizard.jsx",
    "ui/src/components/console/trust/steps/TrustSourcesStep.jsx",
)
FORBIDDEN_TRUST_CONFIGURATION_TOKENS = {
    "issuer_profile_id",
    "issuer_key_id",
    "kms_key_id",
    "kms_provider",
    "signing_key_reference",
    "signing_service_id",
    "verification_keys",
}
FORBIDDEN_PUBLIC_FIELDS = {
    "auto_generate_artifacts",
    "issuer_algorithm",
    "issuer_certificate_chain_pem",
    "issuer_key_id",
    "issuer_profile_id",
    "key_access_mode",
    "key_binding",
    "key_management",
    "key_name",
    "key_reference",
    "key_version",
    "kms_arn",
    "kms_provider",
    "kms_region",
    "managed_key_id",
    "provider",
    "remote_key_binding",
    "remote_signing_config",
    "resolver_url",
    "service_id",
    "signing_agent_auth",
    "signing_agent_url",
    "signing_key_reference",
    "signing_service_id",
    "transit_mount",
    "universal_resolver_url",
    "verification_method_id",
}
FORBIDDEN_ORGANIZATION_FIELDS = FORBIDDEN_PUBLIC_FIELDS | {
    "plan",
    "plan_expires_at",
    "settings",
}
FORBIDDEN_FLOW_FIELDS = FORBIDDEN_PUBLIC_FIELDS | {
    "access_token",
    "api_key",
    "client_secret",
    "pre-auth_code",
    "pre-authorized_code",
    "pre_auth_code",
    "private_key",
    "private_key_jwk",
    "refresh_token",
    "session_token",
}
ELEVENID_PROTOCOL_RUNTIME_EXTENSIONS = {
    "issuance-response.json": {"verification_prerequisite"},
    "credential-template.json": {"verification_prerequisite"},
    "presentation-policy.json": {"policy_revision", "prerequisite_evidence_profile"},
    "presentation-policy-create-request.json": {"prerequisite_evidence_profile"},
    "presentation-policy-update-request.json": {"prerequisite_evidence_profile"},
    "trust-profile.json": {"trust_purposes", "trusted_assertion_formats"},
    "issued-credential-lifecycle-request.json": {"comments"},
}
ELEVENID_PROTOCOL_RUNTIME_OPTIONAL_FIELDS = {
    "trust-profile.json": {"supported_formats"},
}


@dataclass(frozen=True)
class VectorTestOwner:
    source: str
    test: str
    loader: str | None = None


# One declared Rust test owner per public vector. Some vectors have additional
# consumers; this static inventory is not an exhaustive list of all uses.
VECTOR_TEST_OWNERS = {
    "credential-metadata-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/credential_metadata.rs",
        "language_neutral_credential_metadata_contract",
    ),
    "gateway-authorization-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/authorization.rs",
        "language_neutral_authorization_contract",
        "contract",
    ),
    "gateway-credential-template-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/credential_template_contract.rs",
        "language_neutral_credential_template_contract",
    ),
    "gateway-deployment-behavior.json": VectorTestOwner(
        "rust/services/deployment-profile/src/gateway_contract.rs",
        "language_neutral_deployment_contract",
    ),
    "gateway-did-web-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/did_web.rs", "shared_did_web_behavior_contract"
    ),
    "gateway-didcomm-delivery-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/didcomm_contract.rs",
        "language_neutral_didcomm_delivery_contract",
    ),
    "gateway-discovery-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/discovery.rs",
        "language_neutral_gateway_discovery_contract",
    ),
    "gateway-flow-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/flow_contract.rs", "language_neutral_flow_contract"
    ),
    "gateway-internal-signing-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/signing_compat.rs",
        "shared_internal_signing_route_contract",
    ),
    "gateway-issuance-create-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/issuance_create.rs",
        "language_neutral_issuance_create_contract",
    ),
    "gateway-issued-credential-lifecycle-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/issuance_lifecycle_contract.rs",
        "language_neutral_lifecycle_request_contract",
    ),
    "gateway-issuer-context-behavior.json": VectorTestOwner(
        "rust/services/signing-keys/src/compat.rs",
        "issuer_context_selects_one_did_and_includes_profile_certificate_chain",
    ),
    "gateway-issuer-identity-behavior.json": VectorTestOwner(
        "rust/services/signing-keys/src/compat.rs",
        "issuer_identity_matches_language_neutral_behavior",
    ),
    "gateway-middleware-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/middleware.rs",
        "language_neutral_gateway_middleware_contract",
        "contract",
    ),
    "gateway-organization-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/organization_contract.rs",
        "language_neutral_organization_contract",
    ),
    "gateway-organization-composition-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/organization_composition.rs",
        "language_neutral_organization_composition_contract",
    ),
    "gateway-presentation-policy-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/presentation_policy_contract.rs",
        "language_neutral_presentation_policy_contract",
    ),
    "gateway-signing-authorization-behavior.json": VectorTestOwner(
        "rust/services/signing-keys/src/compat.rs",
        "service_signing_authorization_matches_language_neutral_behavior",
    ),
    "gateway-sse-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/runtime.rs",
        "language_neutral_sse_contract_filters_tenants_and_preserves_frames",
    ),
    "gateway-trust-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/trust_contract.rs",
        "language_neutral_trust_contract",
    ),
    "gateway-verification-flow-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/verification_flow_contract.rs",
        "language_neutral_verification_flow_contract",
    ),
    "vc-api-adapter-behavior.json": VectorTestOwner(
        "rust/services/gateway/src/vc_api.rs",
        "language_neutral_vc_api_adapter_contract",
        "contract",
    ),
}


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _property_names(value: object) -> set[str]:
    if isinstance(value, dict):
        result = set(value.get("properties", {}))
        for child in value.values():
            result.update(_property_names(child))
        return result
    if isinstance(value, list):
        result: set[str] = set()
        for child in value:
            result.update(_property_names(child))
        return result
    return set()


def _assert_protocol_version(protocol_root: Path) -> None:
    metadata = tomllib.loads(
        (protocol_root / "pyproject.toml").read_text(encoding="utf-8")
    )
    protocol_version = metadata["project"]["version"]
    discovery = _load_json(DISCOVERY_CONTRACT)["mip_configuration"]
    if discovery.get("mip_version") != protocol_version:
        raise AssertionError(
            "Rust gateway MIP version drifted from the pinned public contract: "
            f"runtime={discovery.get('mip_version')}, protocol={protocol_version}"
        )
    if discovery.get("supported_versions") != [protocol_version]:
        raise AssertionError(
            "pre-1.0 gateway must advertise only the exact pinned MIP version"
        )
    conformance = _load_json(
        protocol_root / "conformance" / "valid" / "mip-configuration.json"
    )
    if conformance.get("mip_version") != protocol_version or conformance.get(
        "supported_versions"
    ) != [protocol_version]:
        raise AssertionError(
            "public MIP discovery fixture does not declare the pinned release only"
        )


def _assert_issued_credential_extension_contract(
    protocol_root: Path,
    adapter_contract_path: Path = ISSUED_CREDENTIAL_ADAPTERS,
) -> None:
    lifecycle = _load_json(
        protocol_root / "schemas" / "issued-credential-lifecycle-request.json"
    )
    properties = lifecycle.get("properties", {})
    if lifecycle.get("additionalProperties") is not False or set(properties) != {
        "reason"
    }:
        raise AssertionError(
            "public issued-credential lifecycle request must remain a closed reason schema"
        )
    reason = properties.get("reason", {})
    if reason.get("type") != ["string", "null"] or reason.get("maxLength") != 2_000:
        raise AssertionError(
            "public issued-credential lifecycle reason contract drifted"
        )

    adapter_contract = _load_json(adapter_contract_path)
    extension = adapter_contract.get("lifecycle_request", {})
    if extension.get("extra_fields") != "forbidden":
        raise AssertionError("issued-credential lifecycle extension must remain closed")
    for field, limit in (("reason", 2_000), ("comments", 4_000)):
        definition = extension.get(field, {})
        if (
            definition.get("nullable") is not True
            or definition.get("max_unicode_scalars") != limit
        ):
            raise AssertionError(
                f"issued-credential lifecycle {field} extension drifted"
            )
    if extension.get("comments", {}).get("blank_normalized_to_null") is not True:
        raise AssertionError(
            "issued-credential lifecycle comments normalization drifted"
        )

    trust_behavior = _load_json(TRUST_BEHAVIOR_CONTRACT)
    machine_case = next(
        (
            case
            for case in trust_behavior.get("request_cases", [])
            if case.get("name")
            == "machine_trust_profile_preserves_purposes_without_credential_defaults"
        ),
        None,
    )
    if (
        machine_case is None
        or not {"trust_purposes", "trusted_assertion_formats"}.issubset(
            machine_case.get("input", {})
        )
        or not {"trust_purposes", "trusted_assertion_formats"}.issubset(
            machine_case.get("expected", {})
        )
        or "supported_formats" in machine_case.get("expected", {})
    ):
        raise AssertionError("machine trust-profile runtime extensions are not frozen")

    formats = _load_json(protocol_root / "enums" / "credential-formats.json")
    definitions = formats.get("$defs", {})
    if (
        "VDS_NC" not in formats.get("enum", [])
        or definitions.get("wire_format_mapping", {}).get("VDS_NC") != "vds_nc"
        or "VDS_NC" not in definitions.get("values", {})
    ):
        raise AssertionError("canonical VDS_NC protocol metadata is incomplete")


def _assert_trust_ui_boundary() -> None:
    for relative_path in TRUST_CONFIGURATION_UI_PATHS:
        source = (REPO_ROOT / relative_path).read_text(encoding="utf-8")
        leaked = FORBIDDEN_TRUST_CONFIGURATION_TOKENS & {
            token for token in FORBIDDEN_TRUST_CONFIGURATION_TOKENS if token in source
        }
        if leaked:
            raise AssertionError(
                f"{relative_path} bypasses the DID-only trust boundary with: {sorted(leaked)}"
            )


def _assert_dto_shapes(protocol_root: Path) -> None:
    manifest = _load_json(DTO_SHAPES)
    if manifest.get("schema_version") != 1:
        raise AssertionError("gateway public DTO shape contract has an unknown version")
    seen: set[str] = set()
    for model in manifest.get("models", []):
        name = model["model"]
        if name in seen:
            raise AssertionError(f"duplicate gateway public DTO shape: {name}")
        seen.add(name)
        schema_path = protocol_root / "schemas" / model["schema"]
        schema = _load_json(schema_path)
        schema_fields = set(schema.get("properties", {}))
        runtime_fields = set(model["fields"])
        extension_fields = ELEVENID_PROTOCOL_RUNTIME_EXTENSIONS.get(
            model["schema"], set()
        )
        if runtime_fields != schema_fields | extension_fields:
            raise AssertionError(
                f"{name} fields drifted from marty-protocol: "
                f"schema_only={sorted(schema_fields - runtime_fields)}, "
                "unapproved_runtime_only="
                f"{sorted(runtime_fields - schema_fields - extension_fields)}"
            )
        schema_required = set(schema.get("required", []))
        runtime_required = set(model["required"])
        optional_fields = ELEVENID_PROTOCOL_RUNTIME_OPTIONAL_FIELDS.get(
            model["schema"], set()
        )
        if runtime_required != schema_required - optional_fields:
            raise AssertionError(
                f"{name} required fields drifted from marty-protocol: "
                f"schema_only={sorted(schema_required - runtime_required)}, "
                f"runtime_only={sorted(runtime_required - schema_required)}"
            )
        forbidden = FORBIDDEN_PUBLIC_FIELDS
        if model["schema"].startswith("organization"):
            forbidden = FORBIDDEN_ORGANIZATION_FIELDS
        if model["schema"].startswith(
            (
                "flow",
                "issuance",
                "issued-credential",
                "credential-renewal",
                "didcomm",
                "verification-result",
            )
        ):
            forbidden = FORBIDDEN_FLOW_FIELDS
        leaked = forbidden & _property_names(schema)
        if leaked:
            raise AssertionError(
                f"marty-protocol {model['schema']} exposes private state: {sorted(leaked)}"
            )


def _rust_function_body(source: str, declaration: re.Match[str]) -> str:
    # These owned functions are rustfmt-formatted. A closing brace at the
    # declaration's indentation closes the function, not a nested block.
    line_start = source.rfind("\n", 0, declaration.start()) + 1
    indentation = re.match(r"[ \t]*", source[line_start:]).group()
    code = _without_rust_comments(source, mask_strings=True)
    closing = re.search(
        rf"(?m)^{re.escape(indentation)}\}}[ \t]*$", code[declaration.end() :]
    )
    if closing is None:
        raise AssertionError("Rust vector test/helper has no function boundary")
    return source[declaration.end() : declaration.end() + closing.start()]


def _test_section(source: str, test_name: str) -> str:
    code = _without_rust_comments(source, mask_strings=True)
    attributes_and_function = re.search(
        rf"(?m)((?:^[ \t]*#\[[^\n]+\]\r?\n)+)[ \t]*(?:async[ \t]+)?"
        rf"fn[ \t]+{re.escape(test_name)}[ \t]*\(",
        code,
    )
    if attributes_and_function is None:
        raise AssertionError(
            f"Rust vector test is missing or not annotated: {test_name}"
        )
    attributes = attributes_and_function.group(1)
    if not re.search(r"(?m)^[ \t]*#\[(?:tokio::)?test\][ \t]*$", attributes):
        raise AssertionError(f"Rust vector test is not executable: {test_name}")
    # Rust accepts bare `#[ignore]` and valued `#[ignore = "reason"]` (and
    # rustc may accept other attribute payloads). Any ignore token is unsafe
    # for a test promised to run in the default workspace command.
    if re.search(r"(?m)^[ \t]*#\[[ \t]*ignore\b", attributes):
        raise AssertionError(f"Rust vector test is ignored: {test_name}")
    if re.search(r"(?m)^[ \t]*#\[cfg(?:_attr)?\(", attributes):
        raise AssertionError(f"Rust vector test is conditionally compiled: {test_name}")
    if not re.search(
        r"(?m)^[ \t]*#\[cfg\(test\)\]", code[: attributes_and_function.start()]
    ):
        raise AssertionError(f"Rust vector test has no test-only module: {test_name}")
    return _rust_function_body(source, attributes_and_function)


def _without_rust_comments(source: str, *, mask_strings: bool = False) -> str:
    """Mask comments, optionally strings, without treating URL slashes as comments."""

    def masked(value: str) -> str:
        return "".join("\n" if char == "\n" else " " for char in value)

    output: list[str] = []
    index = 0
    while index < len(source):
        if source.startswith("//", index):
            end = source.find("\n", index)
            if end < 0:
                end = len(source)
            output.append(" " * (end - index))
            index = end
            continue
        if source.startswith("/*", index):
            start = index
            depth = 1
            index += 2
            while index < len(source) and depth:
                if source.startswith("/*", index):
                    depth += 1
                    index += 2
                elif source.startswith("*/", index):
                    depth -= 1
                    index += 2
                else:
                    index += 1
            output.append(masked(source[start:index]))
            continue
        raw = re.match(r'r(#{0,16})"', source[index:])
        if raw:
            end_marker = '"' + raw.group(1)
            end = source.find(end_marker, index + len(raw.group()))
            end = len(source) if end < 0 else end + len(end_marker)
            output.append(
                masked(source[index:end]) if mask_strings else source[index:end]
            )
            index = end
            continue
        if source[index] == '"':
            start = index
            index += 1
            while index < len(source):
                if source[index] == "\\":
                    index += 2
                elif source[index] == '"':
                    index += 1
                    break
                else:
                    index += 1
            output.append(
                masked(source[start:index]) if mask_strings else source[start:index]
            )
            continue
        output.append(source[index])
        index += 1
    return "".join(output)


def _loads_vector(source: str, vector_name: str) -> bool:
    clean = _without_rust_comments(source)
    code = _without_rust_comments(source, mask_strings=True)
    for macro in re.finditer(r"\binclude_str!\s*\(", code):
        argument = re.match(r'\s*"([^"\n]+)"\s*\)', clean[macro.end() :])
        if argument and argument.group(1).endswith("/" + vector_name):
            return True
    return False


def _assert_full_workspace_ci_owner(workflow: str) -> None:
    """Require both workspace execution and the protected full matrix plan."""

    def job(name: str) -> str:
        match = re.search(
            rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)",
            workflow,
        )
        if match is None:
            raise AssertionError(
                "the full Rust workspace test owner is not registered in CI"
            )
        return match.group(1)

    changes = job("changes")
    service = job("test-rust-services")
    gate = job("ci-gate")
    classifier_path = REPO_ROOT / "scripts/ci/affected_components.sh"
    if not classifier_path.is_file() or classifier_path.is_symlink():
        raise AssertionError(
            "the full Rust workspace test owner is not registered in CI: "
            "the extracted classifier is missing or not a regular file"
        )
    classifier = classifier_path.read_text(encoding="utf-8")
    strategy_match = re.search(
        r"(?ms)^    strategy:\n(.*?)(?=^    [a-z][a-z0-9-]*:\n|\Z)", service
    )
    matrix_match = (
        re.search(
            r"(?ms)^      matrix:\n(.*?)(?=^      [a-z][a-z0-9-]*:\n|\Z)",
            strategy_match.group(1),
        )
        if strategy_match
        else None
    )
    matrix_body = (
        re.sub(r"(?m)^        #.*\n", "", matrix_match.group(1)).strip("\n")
        if matrix_match
        else ""
    )
    workspace_step = "      - name: Run safe Rust contract groups concurrently\n"
    vector_step = (
        "      - name: Require public protocol vector test execution\n"
        "        if: matrix.lane == 'contracts'\n"
        "        shell: bash\n"
        "        run: python3 -m scripts.ci.check_public_vector_execution "
        '"$RUNNER_TEMP/rust-workspace.log"\n'
    )
    diagnostic_matrix = (
        '        lane: >-\n'
        "          ${{ fromJSON(github.event_name == 'pull_request' &&\n"
        "          contains(github.event.pull_request.labels.*.name, 'ci-renewal-unit-diagnostic') &&\n"
        "          needs.changes.outputs.rust_runtime == 'true' &&\n"
        '          \'["contracts","flow","selfhost","renewal-unit"]\' ||\n'
        "          github.event_name == 'pull_request' &&\n"
        "          contains(github.event.pull_request.labels.*.name, 'ci-selfhost-diagnostic') &&\n"
        "          needs.changes.outputs.rust_runtime == 'true' &&\n"
        '          \'["contracts","flow","selfhost"]\' || needs.changes.outputs.rust_matrix) }}'
        "\n        exclude:\n"
        "          - lane: ${{ needs.changes.outputs.shared_cold_images == 'true' && 'selfhost' || 'unused' }}"
    )
    required = (
        # Matrix ownership moved into a checked-out helper. Verify its exact
        # invocation and output wiring, then inspect the authoritative source
        # rather than requiring stale copies of the old inline classifier.
        "        id: classify\n" in changes
        and "        run: |\n          source scripts/ci/affected_components.sh\n" in changes
        and "      rust_matrix: ${{ steps.classify.outputs.rust_matrix }}\n" in changes
        and "      plan: ${{ steps.classify.outputs.plan }}\n" in changes
        and 'rust_matrix=\'["contracts","flow","selfhost"]\'' in classifier
        and "rust_matrix='[\"contracts\"]'" in classifier
        and (
            'if [[ "$EVENT_NAME" != pull_request ]]; then\n'
            '  all=true\nelse\n'
        ) in classifier
        and 'if [[ "$all" == true ]]; then\n  ui=true\n  python=true\n  rust=true\n' in classifier
        and "python3 scripts/ci/affected_components.py emit\n" in classifier
        and re.search(r"(?m)^    needs: \[changes\]$", service)
        and "acme_fixture_only=false" in classifier
        and "service_packages_only=false" in classifier
        and "      service_packages_only: ${{ steps.classify.outputs.service_packages_only }}\n" in changes
        and '      SERVICE_PACKAGES_ONLY: ${{ needs.changes.outputs.service_packages_only }}\n' in gate
        and (
            "if: needs.changes.outputs.rust == 'true' && "
            "needs.changes.outputs.acme_fixture_only != 'true' && needs.changes.outputs.service_packages_only == 'false'"
        ) in service
        and matrix_body == diagnostic_matrix
        and "cargo test --locked --workspace --no-run" in service
        and "cargo test --locked --workspace --exclude marty-flow-acceptance"
        in service
        and service.count(workspace_step) == 1
        and service.count(vector_step) == 1
        and service.index(workspace_step) < service.index(vector_step)
        and "RUST_MATRIX: ${{ needs.changes.outputs.rust_matrix }}" in gate
        and 'case "$RUST_SELECTED:$RUST_RUNTIME_SELECTED:$RUST_MATRIX" in' in gate
        and '\'true:true:["contracts","flow","selfhost"]\'' in gate
        and "'true:false:[\"contracts\"]'" in gate
        and '[[ "$RUST_SELECTED" == true && "$RUST_RUNTIME_SELECTED" == true &&' in gate
        and '"$RUST_MATRIX" == \'["contracts","flow","selfhost"]\' ]]' in gate
        and (
            '            general_rust_selected="$RUST_SELECTED"\n'
            '            if [[ "$ACME_FIXTURE_ONLY" == true || "$SERVICE_PACKAGES_ONLY" == true ]]; then\n'
            '              general_rust_selected=false\n'
            '            fi\n'
            '            require_selected test-rust-services "$RUST_SERVICES_RESULT" "$general_rust_selected"'
        ) in gate
        and '[[ "$WEBSITE_ONLY" == false ]]' in gate
        and 'if [[ "${{ github.event_name }}" == merge_group ]]; then' in gate
        and "          CI_PLAN: ${{ needs.changes.outputs.plan }}\n" in gate
        and "          CI_NEEDS_JSON: ${{ toJSON(needs) }}\n" in gate
        and "        run: python3 scripts/ci/affected_components.py gate\n" in gate
    )
    if not required:
        raise AssertionError(
            "the full Rust workspace test owner is not registered in CI"
        )


def _rust_vector_test_source(source_path: Path) -> str:
    """Follow an explicitly registered sibling test module without changing its owner."""
    source = _without_rust_comments(source_path.read_text(encoding="utf-8"))
    code = _without_rust_comments(source, mask_strings=True)
    modules = list(re.finditer(r"(?m)^mod[ \t]+tests[ \t]*;[ \t]*$", code))
    if not modules:
        return source
    if len(modules) != 1:
        raise AssertionError("Rust vector test module has ambiguous registration")
    module = modules[0]
    attributes: list[str] = []
    attribute_start = module.start()
    # Outer attributes still apply across blank lines and comments. Collect the
    # complete sequence, including multiline payloads, before accepting it.
    while True:
        end = len(code[:attribute_start].rstrip())
        if not end or code[end - 1] != "]":
            break
        opening, depth = end - 1, 1
        while opening and depth:
            opening -= 1
            if code[opening] == "]":
                depth += 1
            elif code[opening] == "[":
                depth -= 1
        if depth or not opening or code[opening - 1] != "#":
            raise AssertionError("Rust vector test module has malformed outer attributes")
        attribute_start = opening - 1
        attributes.append(source[attribute_start:end])
    path_attributes = [
        match
        for attribute in attributes
        if (match := re.fullmatch(r'#\[path = "([A-Za-z0-9_]+\.rs)"\]', attribute))
    ]
    if (
        len(attributes) != 2
        or "#[cfg(test)]" not in attributes
        or len(path_attributes) != 1
    ):
        raise AssertionError(
            "Rust vector external test module requires only cfg(test) and a sibling path"
        )
    test_path = source_path.with_name(path_attributes[0].group(1))
    if not test_path.is_file() or test_path.is_symlink() or test_path == source_path:
        raise AssertionError("Rust vector external test module is not a sibling source")
    test_source = _without_rust_comments(test_path.read_text(encoding="utf-8"))
    if re.search(
        r"#\s*!\s*\[\s*(?:r#)?cfg(?:_attr)?\b",
        _without_rust_comments(test_source, mask_strings=True),
    ):
        raise AssertionError("Rust vector external test module is conditionally compiled")

    # Keep the owning library module (and therefore its libtest name) unchanged.
    # Reuse the existing annotation, ignore, helper and fixture checks on the
    # registered module body; do not search unregistered files for matching tests.
    return (
        source[:attribute_start]
        + "#[cfg(test)]\nmod tests {\n"
        + textwrap.indent(test_source, "    ")
        + "\n}\n"
        + source[module.end() :]
    )


def _assert_rust_behavior_vector_test_owners() -> None:
    """Check static owner/reference prerequisites for the workspace test lane.

    This does not prove Cargo discovery, per-case execution, or dynamic vector
    coverage. The unchanged Rust workspace test job is the execution authority.
    """
    vectors = {
        path.name for path in (REPO_ROOT / "contracts").glob("gateway-*-behavior.json")
    } | {"credential-metadata-behavior.json", "vc-api-adapter-behavior.json"}
    if vectors != VECTOR_TEST_OWNERS.keys():
        raise AssertionError(
            "public vector test-owner inventory drifted: "
            f"unowned={sorted(vectors - VECTOR_TEST_OWNERS.keys())}, "
            f"stale={sorted(VECTOR_TEST_OWNERS.keys() - vectors)}"
        )
    missing_vectors = [
        name for name in vectors if not (REPO_ROOT / "contracts" / name).is_file()
    ]
    if missing_vectors:
        raise AssertionError(f"public vectors are missing: {sorted(missing_vectors)}")

    workflow = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    _assert_full_workspace_ci_owner(workflow)

    for vector_name, owner in sorted(VECTOR_TEST_OWNERS.items()):
        source_path = REPO_ROOT / owner.source
        if not source_path.is_file() or source_path.parent.name != "src":
            raise AssertionError(
                f"public vector test source is not a library module: {vector_name}"
            )
        crate = source_path.parent.parent
        manifest = tomllib.loads((crate / "Cargo.toml").read_text(encoding="utf-8"))
        if (
            manifest.get("package", {}).get("autolib") is False
            or manifest.get("lib", {}).get("test") is False
            or not (crate / "src/lib.rs").is_file()
        ):
            raise AssertionError(
                f"public vector library tests are disabled: {vector_name}"
            )
        lib_source = _without_rust_comments(
            (crate / "src/lib.rs").read_text(encoding="utf-8")
        )
        module = re.search(
            rf"(?m)^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?mod[ \t]+"
            rf"{re.escape(source_path.stem)}[ \t]*;",
            lib_source,
        )
        if module is None:
            raise AssertionError(
                f"public vector test module is not registered: {vector_name}"
            )
        adjacent_attributes = re.search(
            r"(?m)(?:^[ \t]*#\[[^\n]+\]\r?\n)+\Z", lib_source[: module.start()]
        )
        if adjacent_attributes and re.search(
            r"(?m)^[ \t]*#\[[ \t]*cfg(?:_attr)?\b", adjacent_attributes.group()
        ):
            raise AssertionError(
                f"public vector test module is conditionally registered: {vector_name}"
            )

        source = _rust_vector_test_source(source_path)
        code = _without_rust_comments(source, mask_strings=True)
        test_section = _test_section(source, owner.test)
        if owner.loader is None:
            loaded = _loads_vector(test_section, vector_name)
        else:
            loader = re.search(
                rf"(?m)^[ \t]*fn[ \t]+{re.escape(owner.loader)}[ \t]*\(",
                code,
            )
            if loader is None or loader.start() > code.index(f"fn {owner.test}("):
                raise AssertionError(
                    f"public vector test helper is missing: {vector_name}"
                )
            helper_section = _rust_function_body(source, loader)
            loaded = _loads_vector(helper_section, vector_name) and bool(
                re.search(
                    rf"\b{re.escape(owner.loader)}\s*\(\s*\)",
                    _without_rust_comments(test_section, mask_strings=True),
                )
            )
        if not loaded:
            raise AssertionError(
                f"public vector is not loaded by its Rust test: {vector_name}"
            )


def check_contract(protocol_root: Path) -> None:
    _assert_protocol_version(protocol_root)
    _assert_issued_credential_extension_contract(protocol_root)
    assert_generated_bindings_current(protocol_root)
    assert_documented_public_boundary()
    _assert_trust_ui_boundary()
    _assert_dto_shapes(protocol_root)
    _assert_rust_behavior_vector_test_owners()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--protocol-root", type=Path, required=True)
    args = parser.parse_args()
    protocol_root = args.protocol_root.resolve()
    check_contract(protocol_root)
    print("Rust gateway operations match the pinned public marty-protocol schemas.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
