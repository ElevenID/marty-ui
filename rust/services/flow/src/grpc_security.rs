use std::collections::{BTreeMap, BTreeSet};

use marty_service_runtime::workload::peer_uri_sans;
use mmf_platform::KeylessGrpcTlsAcceptor;
use mmf_security::{constant_time_secret_eq, WorkloadIdentityPolicy};
use thiserror::Error;
use tonic::{Request, Status};

use crate::{FlowServiceConfig, WorkloadServerTlsFiles};

pub const START_VERIFICATION_METHOD: &str = "/marty.ui.flow.v1.FlowService/StartVerification";
pub const START_BOUND_VERIFICATION_METHOD: &str =
    "/marty.ui.flow.v1.FlowService/StartBoundVerification";
pub const CONSUME_BOUND_OIDC_AUTHENTICATION_METHOD: &str =
    "/marty.ui.flow.v1.FlowService/ConsumeBoundOidcAuthentication";
pub const START_BOUND_EXTERNAL_OIDC_AUTHENTICATION_METHOD: &str =
    "/marty.ui.flow.v1.FlowService/StartBoundExternalOidcAuthentication";
pub const COMPLETE_BOUND_EXTERNAL_OIDC_AUTHENTICATION_METHOD: &str =
    "/marty.ui.flow.v1.FlowService/CompleteBoundExternalOidcAuthentication";
pub const VALIDATE_BOUND_OIDC_AUTHENTICATION_METHOD: &str =
    "/marty.ui.flow.v1.FlowService/ValidateBoundOidcAuthentication";
pub const RESOLVE_BOUND_OIDC_PROVIDER_METHOD: &str =
    "/marty.ui.flow.v1.FlowService/ResolveBoundOidcProvider";
pub const START_BOUND_OIDC_COMPOSITION_METHOD: &str =
    "/marty.ui.flow.v1.FlowService/StartBoundOidcComposition";
pub const GET_BOUND_OIDC_COMPOSITION_METHOD: &str =
    "/marty.ui.flow.v1.FlowService/GetBoundOidcComposition";
pub const ADVANCE_BOUND_OIDC_COMPOSITION_METHOD: &str =
    "/marty.ui.flow.v1.FlowService/AdvanceBoundOidcComposition";
pub const CONSUME_BOUND_OIDC_COMPOSITION_METHOD: &str =
    "/marty.ui.flow.v1.FlowService/ConsumeBoundOidcComposition";
pub const CANCEL_BOUND_OIDC_COMPOSITION_METHOD: &str =
    "/marty.ui.flow.v1.FlowService/CancelBoundOidcComposition";
pub const APPLICATION_APPROVED_METHOD: &str = "/marty.ui.flow.v1.FlowService/ApplicationApproved";
pub const AUTH_WORKLOAD_IDENTITY: &str = "spiffe://marty.internal/service/auth";
pub const APPLICANT_WORKLOAD_IDENTITY: &str = "spiffe://marty.internal/service/applicant";

#[derive(Debug, Error)]
pub enum FlowGrpcSecurityError {
    #[error("FLOW.GRPC_SECURITY_CONFIGURATION: {0}")]
    Configuration(String),
    #[error("FLOW.GRPC_TLS_CONFIGURATION: {0}")]
    Tls(#[from] mmf_platform::PlatformError),
    #[error("FLOW.GRPC_WORKLOAD_POLICY: {0}")]
    Policy(#[from] mmf_security::SecurityError),
}

pub struct FlowGrpcSecurity {
    service_token: Option<Vec<u8>>,
    workload_policy: WorkloadIdentityPolicy,
    server_tls: Option<WorkloadServerTlsFiles>,
}

impl FlowGrpcSecurity {
    pub fn from_config(config: &FlowServiceConfig) -> Result<Self, FlowGrpcSecurityError> {
        let service_token = config
            .service_token
            .as_deref()
            .map(|value| value.as_bytes().to_vec());
        if config.environment.is_deployed() && service_token.is_none() {
            return Err(FlowGrpcSecurityError::Configuration(
                "service token is missing".into(),
            ));
        }
        let server_tls = config.workload_server_tls.clone();
        if config.environment.is_deployed() && server_tls.is_none() {
            return Err(FlowGrpcSecurityError::Configuration(
                "workload server TLS is missing".into(),
            ));
        }
        let workload_policy = WorkloadIdentityPolicy::new(BTreeMap::from([
            (
                START_BOUND_OIDC_COMPOSITION_METHOD.into(),
                BTreeSet::from([AUTH_WORKLOAD_IDENTITY.into()]),
            ),
            (
                GET_BOUND_OIDC_COMPOSITION_METHOD.into(),
                BTreeSet::from([AUTH_WORKLOAD_IDENTITY.into()]),
            ),
            (
                ADVANCE_BOUND_OIDC_COMPOSITION_METHOD.into(),
                BTreeSet::from([AUTH_WORKLOAD_IDENTITY.into()]),
            ),
            (
                CONSUME_BOUND_OIDC_COMPOSITION_METHOD.into(),
                BTreeSet::from([AUTH_WORKLOAD_IDENTITY.into()]),
            ),
            (
                CANCEL_BOUND_OIDC_COMPOSITION_METHOD.into(),
                BTreeSet::from([AUTH_WORKLOAD_IDENTITY.into()]),
            ),
            (
                RESOLVE_BOUND_OIDC_PROVIDER_METHOD.into(),
                BTreeSet::from([AUTH_WORKLOAD_IDENTITY.into()]),
            ),
            (
                CONSUME_BOUND_OIDC_AUTHENTICATION_METHOD.into(),
                BTreeSet::from([AUTH_WORKLOAD_IDENTITY.into()]),
            ),
            (
                START_BOUND_EXTERNAL_OIDC_AUTHENTICATION_METHOD.into(),
                BTreeSet::from([AUTH_WORKLOAD_IDENTITY.into()]),
            ),
            (
                COMPLETE_BOUND_EXTERNAL_OIDC_AUTHENTICATION_METHOD.into(),
                BTreeSet::from([AUTH_WORKLOAD_IDENTITY.into()]),
            ),
            (
                VALIDATE_BOUND_OIDC_AUTHENTICATION_METHOD.into(),
                BTreeSet::from([AUTH_WORKLOAD_IDENTITY.into()]),
            ),
            (
                START_BOUND_VERIFICATION_METHOD.into(),
                BTreeSet::from([AUTH_WORKLOAD_IDENTITY.into()]),
            ),
            (
                APPLICATION_APPROVED_METHOD.into(),
                BTreeSet::from([APPLICANT_WORKLOAD_IDENTITY.into()]),
            ),
        ]))?;
        Ok(Self {
            service_token,
            workload_policy,
            server_tls,
        })
    }

    pub async fn server_tls_acceptor(
        &self,
    ) -> Result<Option<KeylessGrpcTlsAcceptor>, FlowGrpcSecurityError> {
        Ok(marty_service_runtime::workload_server_acceptor(
            self.server_tls.as_ref(),
            64,
            std::time::Duration::from_secs(15),
        )
        .await?)
    }

    pub fn authenticate_service<T>(&self, request: &Request<T>) -> Result<(), Status> {
        let Some(expected) = self.service_token.as_deref() else {
            return Ok(());
        };
        let candidate = request
            .metadata()
            .get("x-service-token")
            .and_then(|value| value.to_str().ok())
            .map(str::as_bytes)
            .unwrap_or_default();
        if constant_time_secret_eq(expected, candidate) {
            Ok(())
        } else {
            Err(Status::unauthenticated("service authentication failed"))
        }
    }

    pub fn authorize_workload<T>(&self, request: &Request<T>, method: &str) -> Result<(), Status> {
        self.authenticate_service(request)?;
        let identities = peer_uri_sans(request);
        self.authorize_evidence(method, identities.iter().map(String::as_str))
    }

    fn authorize_evidence<'a>(
        &self,
        method: &str,
        identities: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), Status> {
        marty_service_runtime::workload::authorize_evidence(
            &self.workload_policy,
            method,
            identities,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn security() -> FlowGrpcSecurity {
        let config = FlowServiceConfig::from_values([
            ("ENVIRONMENT".into(), "development".into()),
            ("DATABASE_URL".into(), "postgresql://db/flow".into()),
            ("REDIS_URL".into(), "redis://redis".into()),
            (
                "GRPC_SERVICE_TOKEN".into(),
                "0123456789abcdef0123456789abcdef".into(),
            ),
        ])
        .unwrap();
        FlowGrpcSecurity::from_config(&config).unwrap()
    }

    #[test]
    fn sensitive_methods_require_the_exact_workload_identity() {
        let security = security();
        for method in [
            START_BOUND_VERIFICATION_METHOD,
            CONSUME_BOUND_OIDC_AUTHENTICATION_METHOD,
            START_BOUND_EXTERNAL_OIDC_AUTHENTICATION_METHOD,
            COMPLETE_BOUND_EXTERNAL_OIDC_AUTHENTICATION_METHOD,
            VALIDATE_BOUND_OIDC_AUTHENTICATION_METHOD,
        ] {
            assert!(security
                .authorize_evidence(method, [AUTH_WORKLOAD_IDENTITY])
                .is_ok());
            assert_eq!(
                security.authorize_evidence(method, []).unwrap_err().code(),
                tonic::Code::Unauthenticated
            );
            assert_eq!(
                security
                    .authorize_evidence(method, [APPLICANT_WORKLOAD_IDENTITY])
                    .unwrap_err()
                    .code(),
                tonic::Code::PermissionDenied
            );
        }
        assert!(security
            .authorize_evidence(APPLICATION_APPROVED_METHOD, [APPLICANT_WORKLOAD_IDENTITY])
            .is_ok());
    }

    #[test]
    fn auth_cannot_start_verification_without_an_application_binding() {
        let security = security();
        for identity in [AUTH_WORKLOAD_IDENTITY, APPLICANT_WORKLOAD_IDENTITY] {
            assert_eq!(
                security
                    .authorize_evidence(START_VERIFICATION_METHOD, [identity])
                    .unwrap_err()
                    .code(),
                tonic::Code::PermissionDenied
            );
        }
    }

    #[test]
    fn service_token_cannot_replace_certificate_identity() {
        let security = security();
        let mut valid = Request::new(());
        valid.metadata_mut().insert(
            "x-service-token",
            "0123456789abcdef0123456789abcdef".parse().unwrap(),
        );
        assert!(security.authenticate_service(&valid).is_ok());
        valid.metadata_mut().insert(
            "x-workload-identity",
            AUTH_WORKLOAD_IDENTITY.parse().unwrap(),
        );
        valid
            .metadata_mut()
            .insert("x-user-id", AUTH_WORKLOAD_IDENTITY.parse().unwrap());
        for method in [
            START_VERIFICATION_METHOD,
            START_BOUND_VERIFICATION_METHOD,
            CONSUME_BOUND_OIDC_AUTHENTICATION_METHOD,
            START_BOUND_EXTERNAL_OIDC_AUTHENTICATION_METHOD,
            COMPLETE_BOUND_EXTERNAL_OIDC_AUTHENTICATION_METHOD,
            VALIDATE_BOUND_OIDC_AUTHENTICATION_METHOD,
        ] {
            assert_eq!(
                security
                    .authorize_workload(&valid, method)
                    .unwrap_err()
                    .code(),
                tonic::Code::Unauthenticated
            );
        }

        let mut invalid = Request::new(());
        invalid
            .metadata_mut()
            .insert("x-service-token", "wrong".parse().unwrap());
        assert_eq!(
            security.authenticate_service(&invalid).unwrap_err().code(),
            tonic::Code::Unauthenticated
        );
    }

    #[test]
    fn development_can_bind_plaintext_but_sensitive_methods_still_require_mtls() {
        let config = FlowServiceConfig::from_values([
            ("ENVIRONMENT".into(), "development".into()),
            ("DATABASE_URL".into(), "postgresql://db/flow".into()),
            ("REDIS_URL".into(), "redis://redis".into()),
        ])
        .unwrap();
        let security = FlowGrpcSecurity::from_config(&config).unwrap();
        assert!(security.server_tls.is_none());
        assert!(security.authenticate_service(&Request::new(())).is_ok());
        for method in [
            START_VERIFICATION_METHOD,
            START_BOUND_VERIFICATION_METHOD,
            CONSUME_BOUND_OIDC_AUTHENTICATION_METHOD,
            START_BOUND_EXTERNAL_OIDC_AUTHENTICATION_METHOD,
            COMPLETE_BOUND_EXTERNAL_OIDC_AUTHENTICATION_METHOD,
            VALIDATE_BOUND_OIDC_AUTHENTICATION_METHOD,
        ] {
            assert_eq!(
                security
                    .authorize_workload(&Request::new(()), method)
                    .unwrap_err()
                    .code(),
                tonic::Code::Unauthenticated
            );
        }
    }
}
