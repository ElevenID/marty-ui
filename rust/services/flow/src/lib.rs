//! Marty credential flow orchestration.
//!
//! Protocol and cryptographic decisions come from `marty-core`; generic
//! workflow, outbox, retry, and delivery behavior comes from MMF. This crate
//! owns only Marty Flow domain composition and service adapters.

#![forbid(unsafe_code)]

mod api;
mod application_approval;
mod application_binding;
pub mod authentication_approval;
mod authentication_composition;
mod authentication_credential;
mod callback;
mod callback_delivery;
mod canonical_evidence;
mod config;
mod connections;
mod contract;
mod defined_verification;
mod definition_mutation;
mod delegation_challenge;
mod delegation_start;
mod delegation_use;
mod delegation_use_ingress;
mod demo_holder;
mod domain;
mod grpc_providers;
mod grpc_security;
mod grpc_service;
mod http_application;
mod http_authentication_approval;
mod http_providers;
mod http_public_verification;
mod http_read;
mod http_verification;
mod installer_auth_bootstrap;
#[cfg(test)]
mod installer_auth_postgres_tests;
mod instance_execution;
mod instance_side_effects;
mod issuance_prerequisite;
mod migration;
mod oid4vcgo_response;
mod oidc_authentication;
mod oidc_credential;
mod oidc_issuer;
mod physical_start;
mod postgres;
mod presentation_request;
mod projection;
mod providers;
mod public_verification_catalog;
mod public_verification_example;
mod public_verification_preview;
mod public_verification_retention;
mod public_verification_session;
mod records;
mod reference_validation;
mod registered_verification;
mod repository;
mod request_object;
mod runtime;
mod siop_submission;
mod verification_receipt;
mod verification_request;
mod verification_start;
mod verification_submission;
mod wallet_verifier_request;

#[cfg(test)]
#[path = "../tests/support/flow_schema.rs"]
mod test_flow_schema;

pub mod credential_template_proto {
    tonic::include_proto!("marty.ui.credential_template.v1");
}
pub mod flow_proto {
    tonic::include_proto!("marty.ui.flow.v1");
}
pub mod issuance_proto {
    tonic::include_proto!("marty.ui.issuance.v1");
}
pub mod organization_proto {
    tonic::include_proto!("marty.ui.organization.v1");
}
pub mod presentation_policy_proto {
    tonic::include_proto!("marty.ui.presentation_policy.v1");
}

pub use api::*;
pub use application_approval::*;
pub use application_binding::*;
pub use authentication_composition::{
    AuthenticationCompositionReference, AuthenticationCredentialRequirement,
};
pub use callback::*;
pub use callback_delivery::*;
pub use canonical_evidence::AuthenticatedOid4vpEvidenceV2;
pub use config::*;
pub use connections::*;
pub use contract::*;
pub use defined_verification::*;
pub use definition_mutation::*;
pub use delegation_challenge::*;
pub use delegation_start::*;
pub use delegation_use::*;
pub use delegation_use_ingress::*;
pub use demo_holder::*;
pub use domain::*;
pub use grpc_providers::*;
pub use grpc_security::*;
pub use grpc_service::*;
pub use http_application::*;
pub use http_providers::*;
pub use http_public_verification::*;
pub use http_read::*;
pub use http_verification::*;
pub use installer_auth_bootstrap::*;
pub use instance_execution::*;
pub use instance_side_effects::*;
pub use migration::*;
pub use oidc_authentication::{
    flow_oidc_authority_router, OidcApplicationConfiguration, OIDC_AUTHENTICATION_EXTENSION,
};
pub use physical_start::*;
pub use postgres::*;
pub use presentation_request::*;
pub use projection::*;
pub use providers::*;
pub use public_verification_catalog::*;
pub use public_verification_example::*;
pub use public_verification_preview::*;
pub use public_verification_retention::*;
pub use public_verification_session::*;
pub use records::*;
pub use reference_validation::*;
pub use repository::*;
pub use request_object::*;
pub use runtime::*;
pub use siop_submission::*;
pub use verification_receipt::CommittedVerificationFinalization;
pub use verification_request::*;
pub use verification_start::*;
pub use verification_submission::*;
pub use wallet_verifier_request::*;
