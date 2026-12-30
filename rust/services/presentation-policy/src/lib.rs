pub mod application;
pub mod catalog;
mod certificate_policy;
mod certificate_revocation;
pub mod config;
pub mod control_plane;
pub mod domain;
mod evaluation_validity;
mod external_status;
mod mdoc_external_status;
pub use mdoc_external_status::AuthenticatedMdocPresentationEvidence;
pub mod grpc_security;
pub mod grpc_service;
pub mod http_service;
pub mod native_kernel;
mod oid4vcgo_proof;
mod owner_channel;
pub mod persistence;
mod policy_contract;
pub mod policy_revision;
pub mod postgres;
mod prerequisite_authority;
mod profiled_jwt_vc;
#[cfg(test)]
mod profiled_jwt_vc_tests;
mod response_association;
pub mod runtime;
mod sd_jwt_query;
pub mod verification;

pub use application::{
    PolicyApplication, PolicyApplicationError, PolicyAuthorization, PolicyRepository,
};
pub use catalog::{built_in_presentation_policies, reconcile_builtin_policies};
pub use config::{
    PresentationPolicyConfigError, PresentationPolicyServiceConfig, RuntimeEnvironment,
    WorkloadServerTlsFiles,
};
pub use control_plane::NativePresentationControlPlane;
pub use domain::{
    evaluate_verified_facts_json, normalize_credential_format, policy_configuration_digest,
    AlternativeRequirement, ClaimConstraint, ConstraintType, CredentialRequirement,
    DisplayMetadata, FreshnessPolicy, HolderBinding, IssuerConstraints, PolicyDomainError,
    PolicyStatus, PrerequisiteEvidenceProfile, PresentationPolicy, RequestPurpose, RequestedClaim,
};
pub use external_status::ExternalStatusFixtureTransport;
pub use grpc_security::PresentationGrpcSecurity;
pub use grpc_service::PresentationPolicyGrpcService;
pub use http_service::{
    evaluate_verified_facts_for_policy, evaluate_verified_material_for_policy,
    presentation_policy_router, EvaluatePresentationRequest, PresentationPolicyHttpState,
    PresentationVerificationError, PresentationVerificationOrchestrator, VerifiedPolicyMaterial,
};
pub use native_kernel::{ResolvingCredentialKernel, RustCredentialKernel};
pub use owner_channel::{AuthenticatedOwnerResponse, ManagedOwnerChannelConfig};
pub use persistence::{PolicyRecord, PolicyRecordError, PRESENTATION_POLICY_MIGRATION};
pub use policy_revision::policy_revision;
pub use postgres::{
    migrate_presentation_policy_schema, validate_presentation_policy_schema, PostgresPolicyStore,
    PostgresPolicyStoreError,
};
pub use prerequisite_authority::VerifiedManagedCredentialAuthority;
pub use profiled_jwt_vc::{AuthenticatedProfiledJwtVcEvidence, ProfiledJwtVcRequest};
pub use runtime::{PresentationPolicyDependency, PresentationPolicyRuntime};
pub use sd_jwt_query::{
    AuthenticatedSdJwtPresentationEvidence, AuthenticatedSdJwtQueryEvidence, SdJwtDcqlRequest,
};
pub use verification::{
    AuthenticatedIssuerEvidence, CredentialStatusEvidence, CredentialStatusResolver,
    CredentialVerificationContext, CredentialVerificationEvidence, CredentialVerificationKernel,
    IssuerKeyMechanism, IssuerKeyProvenance, IssuerTrustEvidence, PresentationTrustResolver,
    ResolvedCredentialTemplate, ResolvedIssuerKey, ResolvedTrustProfile,
    ResolvedVerificationPolicy, VerifiedFactsOrchestrator,
};

pub mod presentation_policy_proto {
    tonic::include_proto!("marty.ui.presentation_policy.v1");
}

pub mod organization_proto {
    tonic::include_proto!("marty.ui.organization.v1");
}

pub const HTTP_OPERATIONS: [(&str, &str); 10] = [
    ("POST", "/v1/presentation-policies"),
    ("GET", "/v1/presentation-policies"),
    ("GET", "/v1/presentation-policies/{policy_id}"),
    ("PATCH", "/v1/presentation-policies/{policy_id}"),
    ("POST", "/v1/presentation-policies/{policy_id}/activate"),
    ("POST", "/v1/presentation-policies/{policy_id}/suspend"),
    ("POST", "/v1/presentation-policies/{policy_id}/new-version"),
    ("DELETE", "/v1/presentation-policies/{policy_id}"),
    ("POST", "/v1/presentation-policies/{policy_id}/evaluate"),
    ("POST", "/v1/presentation-policies/evaluate"),
];

pub const GRPC_METHODS: [&str; 10] = [
    "GetPolicy",
    "ListPolicies",
    "CreatePolicy",
    "UpdatePolicy",
    "ActivatePolicy",
    "SuspendPolicy",
    "NewVersionPolicy",
    "DeletePolicy",
    "EvaluatePresentation",
    "HealthCheck",
];

#[cfg(test)]
mod verification_tests;
