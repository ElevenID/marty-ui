#![forbid(unsafe_code)]

pub mod agent_directory;
pub mod agent_directory_http;
pub mod api_keys;
pub mod application;
pub mod audit;
pub mod authorization;
pub mod cache;
pub mod catalog;
pub mod config;
pub mod delegation_use_policy;
pub mod domain;
pub mod event_stream_transport;
pub mod events;
pub mod grpc_service;
pub mod http_security;
pub mod http_service;
pub mod identity_lifecycle;
pub mod identity_lifecycle_http;
pub mod installer_auth_bootstrap;
mod installer_auth_status;
#[cfg(target_os = "linux")]
pub mod installer_bootstrap;
mod locked_membership;
pub mod machine_authorization;
pub mod machine_registry;
pub mod machine_use_access;
pub mod migration;
pub mod offline_audit;
mod offline_audit_http;
mod offline_audit_store;
pub mod oidc_bootstrap_inspect;
pub mod oidc_bootstrap_status;
pub mod oidc_identity_links;
pub mod policy_audit_http;
pub mod policy_sets;
pub mod postgres;
pub mod preferences;
pub mod rbac_http;
pub mod roles;
pub mod runtime;
pub mod scim;
pub mod scim_http;
pub mod startup;

pub mod organization_proto {
    tonic::include_proto!("marty.ui.organization.v1");
}

pub mod event_stream_proto {
    tonic::include_proto!("marty.ui.event_stream.v1");
}

pub use api_keys::{
    validate_create_api_key, ApiKeyCreation, ApiKeyScopeType, CreateApiKeyCommand,
    RevokeApiKeyCommand, MIP_API_KEY_SCOPES,
};
pub use application::{
    evaluate_join_code, plan_direct_member_roles, plan_organization_creation,
    plan_organization_update, AcceptInvitationCommand, AddMemberDirectCommand, ApplicationWarning,
    ApplicationWarningCode, ApproveMemberCommand, CreateOrganizationCommand,
    CreateScimMemberCommand, InviteMemberCommand, JoinByCodeCommand, JoinCodeEvaluation,
    JoinCodeState, JoinCodeValidation, JoinOrganizationCommand, MembershipPolicy, MutationResult,
    OrganizationApplication, OrganizationApplicationError, OrganizationCreationPlan,
    RemoveMemberCommand, SetMemberRolesCommand, UpdateOrganizationCommand, UpdateOrganizationPatch,
    UpdateScimMemberCommand,
};
pub use audit::{
    normalize_audit_query, normalize_pagination, start_from_time_range, AuditEventPage,
    AuditQueryInput, NormalizedAuditQuery,
};
pub use authorization::{
    authenticate_forwarded_principal, authorize_forwarded_principal, ForwardedPrincipal,
    OrganizationAuthorizationContext, PrincipalSource,
};
pub use cache::{OrganizationCache, OrganizationCacheError, OrganizationCacheKeys};
pub use config::*;
pub use domain::{
    ApiKey, ApiKeySpec, ApiKeyStatus, AuditEvent, AuditEventQuery, ConsoleContextPreference,
    DomainError, JoinCode, JoinMechanism, Member, MemberStatus, Organization, OrganizationCreate,
    OrganizationStatus, OrganizationType, Permission, PolicySet, PolicySetSpec, PolicySetStatus,
    PolicySetType, Role, ViewMode, APPLICANT_PERMISSION_KEYS,
};
pub use event_stream_transport::EventStreamTransport;
pub use events::{
    OrganizationAuditSink, OrganizationEvent, OrganizationEventError, OrganizationEventKind,
    OrganizationEventPublisher, OrganizationEventPublisherError,
};
pub use grpc_service::*;
pub use http_security::*;
pub use http_service::*;
pub use installer_auth_status::{InstallerAuthBootstrapState, InstallerAuthBootstrapStatus};
pub use policy_audit_http::*;
pub use policy_sets::{
    deserialize_policy_documents, policy_set_ids_to_archive, validate_policy_documents,
    CedarPolicyDocument, CreatePolicySetCommand, UpdatePolicySetCommand, UpdatePolicySetPatch,
    ORGANIZATION_CEDAR_SCHEMA,
};
pub use preferences::{
    apply_console_preference_patch, UpdateConsolePreferenceCommand, UpdateConsolePreferencePatch,
};
pub use rbac_http::*;
pub use roles::{
    resolve_replacement_role, AddMemberRoleCommand, CreateRoleCommand, CreateScimGroupCommand,
    DeleteRoleCommand, RemoveMemberRoleCommand, UpdateRoleCommand, UpdateRolePatch,
    UpdateScimGroupCommand,
};
pub use runtime::*;
pub use scim_http::*;
pub use startup::*;
