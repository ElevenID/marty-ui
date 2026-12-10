#![forbid(unsafe_code)]

pub mod application;
pub mod cache_repository;
pub mod config;
pub mod connections;
pub mod credential_callback;
pub mod credential_http;
pub mod credential_login;
pub mod credential_page;
pub mod credential_state;
pub mod domain;
pub mod event_transport;
pub mod grpc_service;
pub mod http_kernel;
pub mod http_service;
pub mod identity_enrollment;
pub mod managed_authentication;
pub mod managed_credential;
pub mod migration;
pub mod oidc;
pub mod oidc_policy;
pub mod oidc_proof;
mod oidc_assurance;
pub mod provider_registry;
pub mod postgres;
pub mod rate_limit;
pub mod runtime;
pub mod service_transports;
pub mod supabase;
pub mod wallet;

pub use application::*;
pub use cache_repository::*;
pub use config::*;
pub use connections::*;
pub use credential_callback::*;
pub use credential_http::*;
pub use credential_login::*;
pub use credential_page::*;
pub use credential_state::*;
pub use domain::{
    generate_pkce_pair, pkce_s256_challenge, AuthenticatedUser, ImpersonationContext, OidcUserInfo,
    OidcValidatedIdentity, PasskeyEnrollmentBinding, PkcePair, PkceState, Session, SessionSpec,
    SessionStatus, UserType,
};
pub use event_transport::*;
pub use grpc_service::*;
pub use http_kernel::*;
pub use http_service::*;
pub use identity_enrollment::*;
pub use managed_authentication::*;
pub use managed_credential::*;
pub use migration::*;
pub use oidc::*;
pub use oidc_policy::*;
pub use oidc_proof::*;
pub use provider_registry::*;
pub use postgres::*;
pub use rate_limit::*;
pub use runtime::*;
pub use service_transports::*;
pub use supabase::*;
pub use wallet::*;

pub mod auth_proto {
    tonic::include_proto!("marty.ui.auth.v1");
}

pub mod event_stream_proto {
    tonic::include_proto!("marty.ui.event_stream.v1");
}

pub mod flow_proto {
    tonic::include_proto!("marty.ui.flow.v1");
}

pub mod organization_proto {
    tonic::include_proto!("marty.ui.organization.v1");
}
