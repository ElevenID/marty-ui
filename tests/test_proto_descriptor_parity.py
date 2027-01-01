"""Keep Envoy's checked-in descriptor aligned with canonical service schemas."""

import json
from pathlib import Path
import subprocess
import sys

from google.api import annotations_pb2
from google.protobuf.descriptor_pb2 import FileDescriptorSet

ROOT = Path(__file__).resolve().parents[1]


def descriptors(path):
    return {
        item.name: item for item in FileDescriptorSet.FromString(path.read_bytes()).file
    }


def test_envoy_descriptor_matches_canonical_protos(tmp_path):
    generated = tmp_path / "descriptor.pb"
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/compile_protos.py"),
            "--output",
            str(generated),
        ],
        check=True,
    )
    actual = descriptors(ROOT / "config/envoy/proto_descriptor.pb")
    expected = descriptors(generated)
    service_names = {path.name for path in (ROOT / "proto/v1").glob("*.proto")}
    assert service_names <= actual.keys()
    for name in service_names:
        # Compare complete service schemas, including RPCs and HTTP annotations.
        # Imported Google definitions can vary with the installed compiler version.
        assert actual[name] == expected[name], name


def test_flow_verification_starts_only_through_the_internal_bound_rpc():
    files = descriptors(ROOT / "config/envoy/proto_descriptor.pb")
    flow = next(svc for svc in files["flow_service.proto"].service if svc.name == "FlowService")
    methods = {method.name: method for method in flow.method}
    contract = json.loads((ROOT / "contracts/flow-grpc-behavior.json").read_text())
    assert set(methods) == set(contract["operations"])
    assert "StartVerification" not in methods
    standalone = next(svc for svc in files["verification_service.proto"].service if svc.name == "VerificationService")
    assert "StartVerification" not in {method.name for method in standalone.method}
    bound = methods["StartBoundVerification"]
    assert bound.input_type == ".marty.ui.flow.v1.StartBoundVerificationRequest"
    assert not bound.options.HasExtension(annotations_pb2.http)
    oidc = methods["ConsumeBoundOidcAuthentication"]
    assert oidc.input_type == ".marty.ui.flow.v1.ConsumeBoundOidcAuthenticationRequest"
    assert not oidc.options.HasExtension(annotations_pb2.http)
    for name in ("StartBoundExternalOidcAuthentication", "CompleteBoundExternalOidcAuthentication"):
        method = methods[name]
        assert method.input_type == f".marty.ui.flow.v1.{name}Request"
        assert method.output_type == ".marty.ui.flow.v1.BoundOidcAuthenticationResponse"
        assert not method.options.HasExtension(annotations_pb2.http)

    validate = methods["ValidateBoundOidcAuthentication"]
    assert validate.input_type == ".marty.ui.flow.v1.ValidateBoundOidcAuthenticationRequest"
    assert validate.output_type == ".marty.ui.flow.v1.ValidateBoundOidcAuthenticationResponse"
    assert not validate.options.HasExtension(annotations_pb2.http)

    resolve = methods["ResolveBoundOidcProvider"]
    assert resolve.input_type == ".marty.ui.flow.v1.ResolveBoundOidcProviderRequest"
    assert resolve.output_type == ".marty.ui.flow.v1.ResolveBoundOidcProviderResponse"
    assert not resolve.options.HasExtension(annotations_pb2.http)
    for action in ("Start", "Get", "Advance", "Consume", "Cancel"):
        method = methods[f"{action}BoundOidcComposition"]
        assert method.input_type == ".marty.ui.flow.v1.BoundOidcCompositionRequest"
        output = "BoundOidcAuthenticationResponse" if action == "Consume" else "BoundOidcCompositionProgress"
        assert method.output_type == f".marty.ui.flow.v1.{output}"
        assert not method.options.HasExtension(annotations_pb2.http)


def test_public_field_numbers_remain_wire_compatible():
    files = descriptors(ROOT / "config/envoy/proto_descriptor.pb")

    def fields(filename, message):
        definition = next(
            item for item in files[filename].message_type if item.name == message
        )
        return {field.name: field.number for field in definition.field}

    auth = fields("auth_service.proto", "ValidateSessionResponse")
    assert auth["authentication_time_unix"] == 4
    assert auth["non_impersonated_session"] == 5
    policy = fields("presentation_policy_service.proto", "EvaluatePresentationRequest")
    assert policy["oid4vp_transport"] == 7
    assert policy["expected_policy_revision"] == 8
    assert (
        fields("presentation_policy_service.proto", "PolicyResponse")["policy_revision"]
        == 13
    )
    assert (
        fields("presentation_policy_service.proto", "PolicyResponse")[
            "holder_binding_required"
        ]
        == 16
    )
    assert (
        fields("presentation_policy_service.proto", "PolicyEvaluationResponse")[
            "policy_revision"
        ]
        == 15
    )
    assert (
        fields("presentation_policy_service.proto", "PolicyEvaluationResponse")[
            "evaluation_validity_json"
        ]
        == 16
    )
    assert (
        fields("presentation_policy_service.proto", "PolicyEvaluationResponse")[
            "managed_policy_evidence_json"
        ] == 17
    )
    assert (
        fields("presentation_policy_service.proto", "PolicyEvaluationResponse")[
            "certificate_policy_bindings_json"
        ] == 18
    )
    assert fields("flow_service.proto", "FlowResultResponse")["canonical_evidence_digest"] == 8
    assert fields("presentation_policy_service.proto", "PolicyRevision") == {
        "organization_id": 1,
        "id": 2,
        "version": 3,
        "content_digest": 4,
    }
    transport = fields("presentation_policy_service.proto", "Oid4vpEvaluationTransport")
    assert transport["vp_token_raw"] == 5
    assert transport["verifier_client_id"] == 6
    assert transport["request_nonce"] == 7
    assert transport["credential_authority_snapshot_json"] == 8
    assert transport["certificate_policy_bindings_json"] == 9
    created = fields("presentation_policy_service.proto", "CreatePolicyRequest")
    assert {name: created[name] for name in (
        "prerequisite_evidence_profile", "trust_profile_id", "holder_binding_json", "freshness_json"
    )} == {
        "prerequisite_evidence_profile": 10,
        "trust_profile_id": 11,
        "holder_binding_json": 12,
        "freshness_json": 13,
    }
    assert fields("presentation_policy_service.proto", "UpdatePolicyRequest")["prerequisite_evidence_profile"] == 5
    returned = fields("presentation_policy_service.proto", "PolicyResponse")
    assert returned["prerequisite_evidence_profile"] == 14
    assert returned["credential_authority_snapshot_json"] == 15
    assert returned["certificate_policy_bindings_json"] == 17
    credential = fields("credential_template_service.proto", "CreateTemplateRequest")
    assert credential["compliance_profile_id"] == 22
    assert credential["derived_attributes"] == 26
    assert credential["jwt_vc_profile_json"] == 28
    assert credential["verification_prerequisite_json"] == 29
    assert (
        fields("credential_template_service.proto", "UpdateTemplateRequest")[
            "jwt_vc_profile_json"
        ]
        == 24
    )
    assert (
        fields("credential_template_service.proto", "TemplateResponse")[
            "jwt_vc_profile_json"
        ]
        == 34
    )
    assert (
        fields("credential_template_service.proto", "UpdateTemplateRequest")[
            "verification_prerequisite_json"
        ]
        == 25
    )
    assert (
        fields("credential_template_service.proto", "TemplateResponse")[
            "verification_prerequisite_json"
        ]
        == 35
    )
    initiation = fields("issuance_service.proto", "InitiateIssuanceRequest")
    assert {
        name: initiation[name]
        for name in (
            "authorized_client_id",
            "application_id",
            "issuer_did",
            "delivery_mode",
            "idempotency_key",
            "claims_json",
        )
    } == {
        "authorized_client_id": 7,
        "application_id": 8,
        "issuer_did": 9,
        "delivery_mode": 10,
        "idempotency_key": 11,
        "claims_json": 12,
    }
    assert initiation["offer_ttl_seconds"] == 13
    assert (
        fields("issuance_service.proto", "IssuanceResponse")[
            "verification_prerequisite_json"
        ]
        == 10
    )
    token = fields("issuance_service.proto", "ExchangeTokenRequest")
    assert token["client_assertion_type"] == 7
    assert token["client_assertion"] == 8


def test_organization_service_surface_and_retired_admission_fields():
    proto = descriptors(ROOT / "config/envoy/proto_descriptor.pb")["organization_service.proto"]
    surface = json.loads((ROOT / "contracts/organization-service-surface.json").read_text())
    service = next(s for s in proto.service if s.name == "OrganizationService")
    assert [method.name for method in service.method] == surface["grpc_methods"]
    response = next(m for m in proto.message_type if m.name == "OrganizationResponse")
    assert any(r.start <= 11 and r.end >= 14 for r in response.reserved_range)
    assert {"join_mechanism", "requires_approval", "is_discoverable"} <= set(response.reserved_name)


def test_external_oidc_principal_lookup_is_private():
    files = descriptors(ROOT / "config/envoy/proto_descriptor.pb")
    organization = next(s for s in files["organization_service.proto"].service
                        if s.name == "OrganizationService")
    for name in ("ResolveExternalOidcPrincipal", "RecordExternalOidcOwnershipEvidence"):
        method = next(m for m in organization.method if m.name == name)
        assert method.input_type == f".marty.ui.organization.v1.{name}Request"
        assert method.output_type == f".marty.ui.organization.v1.{name}Response"
        assert not method.options.HasExtension(annotations_pb2.http)
