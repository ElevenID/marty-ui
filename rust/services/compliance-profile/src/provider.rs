use crate::{ComplianceError, ComplianceServiceConfig};
use marty_service_runtime::tenant_membership::GrpcTenantMembershipProvider;
use mmf_security::TenantMembershipProvider;
use std::sync::Arc;

pub async fn tenant_membership_provider(
    c: &ComplianceServiceConfig,
) -> Result<Arc<dyn TenantMembershipProvider>, ComplianceError> {
    Ok(Arc::new(
        GrpcTenantMembershipProvider::connect(
            &c.organization_grpc_target,
            c.workload_tls.as_ref(),
            c.dependency_timeout,
            c.service_token.as_deref(),
        )
        .await
        .map_err(|_| {
            ComplianceError::Dependency("Organization service configuration is invalid".into())
        })?,
    ))
}
