//! Organization transport shared by service consumers. MMF remains the
//! authorization owner; this adapter only resolves the existing wire contract.

use std::{collections::BTreeSet, time::Duration};

use async_trait::async_trait;
use mmf_platform::{
    GrpcChannelConfig, GrpcChannelFactory, GrpcTlsMaterial, GrpcTransportSecurity, GrpcTrustMode,
    KeylessGrpcTransportOptions,
};
use mmf_security::{SecurityError, TenantMembership, TenantMembershipProvider};
use tonic::{metadata::AsciiMetadataValue, transport::Channel, Code, Request, Status};

use crate::WorkloadTlsFiles;

pub mod organization_proto {
    tonic::include_proto!("marty.ui.organization.v1");
}

use organization_proto::{
    organization_service_client::OrganizationServiceClient, GetMemberRequest, MemberResponse,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MembershipClientError {
    InvalidToken,
    KeylessConnection,
    Configuration,
    Channel,
}

#[derive(Clone)]
pub struct GrpcTenantMembershipProvider {
    client: OrganizationServiceClient<Channel>,
    service_token: Option<AsciiMetadataValue>,
}

impl GrpcTenantMembershipProvider {
    pub fn new(
        client: OrganizationServiceClient<Channel>,
        token: Option<&str>,
    ) -> Result<Self, MembershipClientError> {
        let service_token = token
            .filter(|value| !value.trim().is_empty())
            .map(str::parse)
            .transpose()
            .map_err(|_| MembershipClientError::InvalidToken)?;
        Ok(Self {
            client,
            service_token,
        })
    }

    /// Single-target consumers share the same connection configuration and
    /// never fall back from failed keyless workload TLS to plaintext.
    pub async fn connect(
        target: &str,
        workload_tls: Option<&WorkloadTlsFiles>,
        timeout: Duration,
        token: Option<&str>,
    ) -> Result<Self, MembershipClientError> {
        let channel = if let Some(files) = workload_tls {
            files
                .identity
                .clone()
                .with_request_timeout(timeout)
                .grpc_channel_connected(
                    target,
                    &files.ca_certificate,
                    KeylessGrpcTransportOptions {
                        connect_timeout: timeout,
                        request_timeout: timeout,
                        ..KeylessGrpcTransportOptions::default()
                    },
                )
                .await
                .map_err(|_| MembershipClientError::KeylessConnection)?
        } else {
            let security = if target.starts_with("https://") {
                GrpcTransportSecurity::ServerTls
            } else {
                GrpcTransportSecurity::Plaintext
            };
            GrpcChannelFactory::new(
                GrpcChannelConfig {
                    target: target.into(),
                    security,
                    trust: GrpcTrustMode::NativeRoots,
                    connect_timeout_ms: timeout.as_millis() as u64,
                    request_timeout_ms: timeout.as_millis() as u64,
                    ..GrpcChannelConfig::default()
                },
                GrpcTlsMaterial::default(),
            )
            .map_err(|_| MembershipClientError::Configuration)?
            .connect_lazy()
            .map_err(|_| MembershipClientError::Channel)?
        };
        Self::new(OrganizationServiceClient::new(channel), token)
    }

    fn request(&self, principal_id: &str, tenant_id: &str) -> Request<GetMemberRequest> {
        let mut request = Request::new(GetMemberRequest {
            organization_id: tenant_id.into(),
            user_id: principal_id.into(),
        });
        if let Some(token) = &self.service_token {
            request
                .metadata_mut()
                .insert("x-service-token", token.clone());
        }
        request
    }
}

fn decode_membership(
    result: Result<tonic::Response<MemberResponse>, Status>,
) -> Result<Option<TenantMembership>, SecurityError> {
    let response = match result {
        Ok(response) => response.into_inner(),
        Err(status) if status.code() == Code::NotFound => return Ok(None),
        Err(_) => {
            return Err(SecurityError::ProviderUnavailable(
                "organization membership provider".into(),
            ))
        }
    };
    if response.user_id.is_empty() || response.organization_id.is_empty() {
        return Err(SecurityError::InvalidAuthenticationResult);
    }
    Ok(Some(TenantMembership {
        principal_id: response.user_id,
        tenant_id: response.organization_id,
        status: response.status,
        role_names: response.roles.into_iter().map(|role| role.name).collect(),
        permissions: response.permissions.into_iter().collect::<BTreeSet<_>>(),
        is_owner: response.is_owner,
    }))
}

#[async_trait]
impl TenantMembershipProvider for GrpcTenantMembershipProvider {
    async fn membership(
        &self,
        principal_id: &str,
        tenant_id: &str,
    ) -> Result<Option<TenantMembership>, SecurityError> {
        let mut client = self.client.clone();
        decode_membership(
            client
                .get_member(self.request(principal_id, tenant_id))
                .await,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organization_proto::RoleSummary;

    #[test]
    fn preserves_membership_facts_and_distinguishes_absence_from_failure() {
        let membership = decode_membership(Ok(tonic::Response::new(MemberResponse {
            user_id: "principal".into(),
            organization_id: "tenant".into(),
            status: "active".into(),
            roles: vec![RoleSummary {
                name: "admin".into(),
                ..Default::default()
            }],
            permissions: vec!["manage".into(), "manage".into()],
            is_owner: true,
            ..Default::default()
        })))
        .unwrap()
        .unwrap();
        assert_eq!(membership.principal_id, "principal");
        assert_eq!(membership.tenant_id, "tenant");
        assert_eq!(membership.status, "active");
        assert!(membership.role_names.iter().any(|role| role == "admin"));
        assert_eq!(membership.permissions.len(), 1);
        assert!(membership.is_owner);
        assert!(decode_membership(Err(Status::not_found("missing")))
            .unwrap()
            .is_none());
        assert!(matches!(
            decode_membership(Err(Status::unavailable("offline"))),
            Err(SecurityError::ProviderUnavailable(_))
        ));
        assert!(matches!(
            decode_membership(Ok(tonic::Response::new(MemberResponse::default()))),
            Err(SecurityError::InvalidAuthenticationResult)
        ));
    }

    #[tokio::test]
    async fn request_retains_exact_scope_and_prevalidated_service_token() {
        let client = || {
            OrganizationServiceClient::new(
                Channel::from_static("http://127.0.0.1:9002").connect_lazy(),
            )
        };
        let provider = GrpcTenantMembershipProvider::new(client(), Some("service-token")).unwrap();
        let request = provider.request("principal", "tenant");
        assert_eq!(request.get_ref().user_id, "principal");
        assert_eq!(request.get_ref().organization_id, "tenant");
        assert_eq!(
            request.metadata().get("x-service-token").unwrap(),
            "service-token"
        );
        let provider = GrpcTenantMembershipProvider::new(client(), Some("  ")).unwrap();
        assert!(provider
            .request("p", "t")
            .metadata()
            .get("x-service-token")
            .is_none());
        assert!(matches!(
            GrpcTenantMembershipProvider::new(client(), Some("invalid\ntoken")),
            Err(MembershipClientError::InvalidToken)
        ));
    }
}
