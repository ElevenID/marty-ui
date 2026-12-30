use std::sync::Arc;

use marty_service_runtime::tenant_membership::{
    GrpcTenantMembershipProvider, MembershipClientError,
};
use mmf_security::TenantMembershipProvider;

use crate::{DeploymentError, DeploymentServiceConfig};

pub async fn tenant_membership_provider(
    config: &DeploymentServiceConfig,
) -> Result<Arc<dyn TenantMembershipProvider>, DeploymentError> {
    Ok(Arc::new(
        GrpcTenantMembershipProvider::connect(
            &config.organization_grpc_target,
            config.workload_tls.as_ref(),
            config.dependency_timeout,
            config.service_token.as_deref(),
        )
        .await
        .map_err(|error| {
            let message = match error {
                MembershipClientError::KeylessConnection => {
                    "Organization keyless gRPC connection is unavailable"
                }
                MembershipClientError::Configuration => {
                    "Organization gRPC configuration is invalid"
                }
                MembershipClientError::Channel => "Organization gRPC channel is invalid",
                MembershipClientError::InvalidToken => {
                    "Organization service authentication is invalid"
                }
            };
            DeploymentError::Dependency(message.into())
        })?,
    ))
}
