use std::sync::Arc;

use async_trait::async_trait;
use marty_oid4vci::issuer::create_credential_offer;
use serde::Serialize;
use serde_json::Value;
use thiserror::Error;
use time::OffsetDateTime;

use crate::{
    credential::credential_configuration_id_for_format, management_security::ManagementSecurity,
    python_datetime::isoformat,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionStatus {
    Pending,
    Authorized,
    Signing,
    Issued,
    Failed,
    Expired,
    Revoked,
}

impl TryFrom<&str> for TransactionStatus {
    type Error = TransactionReadError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "pending" => Ok(Self::Pending),
            "authorized" => Ok(Self::Authorized),
            "signing" => Ok(Self::Signing),
            "issued" => Ok(Self::Issued),
            "failed" => Ok(Self::Failed),
            "expired" => Ok(Self::Expired),
            "revoked" => Ok(Self::Revoked),
            _ => Err(TransactionReadError::RepositoryUnavailable),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssuanceTransactionRecord {
    pub id: String,
    pub organization_id: String,
    pub credential_template_id: String,
    pub applicant_id: Option<String>,
    pub application_id: Option<String>,
    pub subject_did: Option<String>,
    pub status: TransactionStatus,
    pub pre_auth_code: String,
    pub credential_type: Option<String>,
    pub credential_payload_format: String,
    pub jwt_vc_profile: Option<marty_jwt_vc_issuance::JwtVcIssuanceSelection>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub issued_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
    pub revocation_reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssuanceTransactionResponse {
    pub id: String,
    pub organization_id: String,
    pub credential_template_id: String,
    pub applicant_id: Option<String>,
    pub application_id: Option<String>,
    pub subject_did: Option<String>,
    pub status: TransactionStatus,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub issued_at: Option<String>,
    pub revoked_at: Option<String>,
    pub revocation_reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TransactionRevocationStatus {
    pub id: String,
    pub revoked: bool,
    pub status: TransactionStatus,
    pub revoked_at: Option<String>,
    pub revocation_reason: Option<String>,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum TransactionReadError {
    #[error("issuance transaction repository is unavailable")]
    RepositoryUnavailable,
    #[error("credential offer could not be constructed")]
    OfferUnavailable,
    #[error("offer was not found")]
    OfferNotFound,
    #[error("offer has expired")]
    OfferExpired,
    #[error("transaction was not found")]
    TransactionNotFound,
    #[error("resource was not found")]
    ResourceNotFound,
    #[error("management API key is not configured")]
    ApiKeyNotConfigured,
    #[error("management API key is missing")]
    ApiKeyMissing,
    #[error("management API key is invalid")]
    InvalidApiKey,
    #[error("trusted organization context is required")]
    TrustedOrganizationRequired,
    #[error("organization context does not match")]
    OrganizationMismatch,
    #[error("organization_id query parameter is required")]
    OrganizationIdRequired,
}

#[async_trait]
pub trait TransactionReadRepository: Send + Sync {
    async fn get(
        &self,
        transaction_id: &str,
    ) -> Result<Option<IssuanceTransactionRecord>, TransactionReadError>;

    async fn list(
        &self,
        organization_id: &str,
    ) -> Result<Vec<IssuanceTransactionRecord>, TransactionReadError>;
}

#[derive(Clone)]
pub struct TransactionReadService {
    repository: Arc<dyn TransactionReadRepository>,
    security: ManagementSecurity,
    issuer_base_url: Arc<str>,
}

impl std::fmt::Debug for TransactionReadService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TransactionReadService")
            .field("security", &self.security)
            .field("issuer_base_url", &self.issuer_base_url)
            .finish_non_exhaustive()
    }
}

impl TransactionReadService {
    #[must_use]
    pub fn new(
        repository: Arc<dyn TransactionReadRepository>,
        management_api_key: Option<&str>,
        issuer_base_url: &str,
    ) -> Self {
        Self {
            repository,
            security: ManagementSecurity::new(management_api_key),
            issuer_base_url: Arc::from(issuer_base_url),
        }
    }

    pub async fn offer(&self, transaction_id: &str) -> Result<Value, TransactionReadError> {
        let transaction = self
            .repository
            .get(transaction_id)
            .await?
            .ok_or(TransactionReadError::OfferNotFound)?;
        if OffsetDateTime::now_utc() > transaction.expires_at {
            return Err(TransactionReadError::OfferExpired);
        }
        let credential_type = transaction
            .credential_type
            .as_deref()
            .filter(|value| !value.is_empty())
            .unwrap_or("default");
        marty_jwt_vc_issuance::validate_selection(
            &transaction.credential_payload_format,
            &transaction.credential_template_id,
            transaction.credential_type.as_deref(),
            transaction.jwt_vc_profile.as_ref(),
            None,
        )
        .map_err(|_| TransactionReadError::OfferUnavailable)?;
        let configuration_id = transaction
            .jwt_vc_profile
            .as_ref()
            .map(|selection| selection.configuration_id().to_owned())
            .unwrap_or_else(|| {
                credential_configuration_id_for_format(
                    credential_type,
                    &transaction.credential_payload_format,
                )
            });
        let issuer_url = format!(
            "{}/org/{}",
            self.issuer_base_url, transaction.organization_id
        );
        let offer = create_credential_offer(
            &issuer_url,
            &[configuration_id],
            Some(&transaction.pre_auth_code),
            false,
        )
        .map_err(|_| TransactionReadError::OfferUnavailable)?;
        serde_json::from_str(&offer).map_err(|_| TransactionReadError::OfferUnavailable)
    }

    pub async fn list(
        &self,
        organization_id: Option<&str>,
        api_key: Option<&str>,
        trusted_organization: Option<&str>,
    ) -> Result<Vec<IssuanceTransactionResponse>, TransactionReadError> {
        self.security.authorize(api_key)?;
        let organization_id =
            organization_id.ok_or(TransactionReadError::OrganizationIdRequired)?;
        self.security
            .require_organization(trusted_organization, organization_id, false)?;
        self.list_authorized(organization_id).await
    }

    /// Lists transactions after the caller has authenticated an internal
    /// transport and established the organization boundary.
    pub async fn list_authorized(
        &self,
        organization_id: &str,
    ) -> Result<Vec<IssuanceTransactionResponse>, TransactionReadError> {
        if organization_id.is_empty() {
            return Err(TransactionReadError::OrganizationIdRequired);
        }
        Ok(self
            .repository
            .list(organization_id)
            .await?
            .into_iter()
            .map(IssuanceTransactionResponse::summary)
            .collect())
    }

    pub async fn get(
        &self,
        transaction_id: &str,
        api_key: Option<&str>,
        trusted_organization: Option<&str>,
    ) -> Result<IssuanceTransactionResponse, TransactionReadError> {
        self.security.authorize(api_key)?;
        let transaction = self.get_authorized(transaction_id).await?;
        self.security.require_organization(
            trusted_organization,
            &transaction.organization_id,
            true,
        )?;
        Ok(transaction)
    }

    /// Gets a transaction after the caller has authenticated an internal
    /// transport. Transport adapters remain responsible for tenant policy.
    pub async fn get_authorized(
        &self,
        transaction_id: &str,
    ) -> Result<IssuanceTransactionResponse, TransactionReadError> {
        let transaction = self
            .repository
            .get(transaction_id)
            .await?
            .ok_or(TransactionReadError::TransactionNotFound)?;
        Ok(IssuanceTransactionResponse::detail(transaction))
    }

    pub async fn revocation_status(
        &self,
        transaction_id: &str,
        api_key: Option<&str>,
        trusted_organization: Option<&str>,
    ) -> Result<TransactionRevocationStatus, TransactionReadError> {
        self.security.authorize(api_key)?;
        let transaction = self
            .repository
            .get(transaction_id)
            .await?
            .ok_or(TransactionReadError::TransactionNotFound)?;
        self.security.require_organization(
            trusted_organization,
            &transaction.organization_id,
            true,
        )?;
        Ok(TransactionRevocationStatus {
            id: transaction.id,
            revoked: transaction.status == TransactionStatus::Revoked,
            status: transaction.status,
            revoked_at: transaction.revoked_at.map(isoformat),
            revocation_reason: transaction.revocation_reason,
        })
    }
}

impl IssuanceTransactionResponse {
    fn summary(transaction: IssuanceTransactionRecord) -> Self {
        Self {
            id: transaction.id,
            organization_id: transaction.organization_id,
            credential_template_id: transaction.credential_template_id,
            applicant_id: transaction.applicant_id,
            application_id: transaction.application_id,
            subject_did: transaction.subject_did,
            status: transaction.status,
            created_at: isoformat(transaction.created_at),
            expires_at: None,
            issued_at: None,
            revoked_at: None,
            revocation_reason: None,
        }
    }

    fn detail(transaction: IssuanceTransactionRecord) -> Self {
        Self {
            id: transaction.id,
            organization_id: transaction.organization_id,
            credential_template_id: transaction.credential_template_id,
            applicant_id: transaction.applicant_id,
            application_id: transaction.application_id,
            subject_did: transaction.subject_did,
            status: transaction.status,
            created_at: isoformat(transaction.created_at),
            expires_at: Some(isoformat(transaction.expires_at)),
            issued_at: transaction.issued_at.map(isoformat),
            revoked_at: transaction.revoked_at.map(isoformat),
            revocation_reason: transaction.revocation_reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        IssuanceTransactionRecord, TransactionReadError, TransactionReadRepository,
        TransactionReadService, TransactionStatus,
    };
    use async_trait::async_trait;
    use std::sync::Arc;
    use time::{Duration as TimeDelta, OffsetDateTime};

    struct OneTransaction(IssuanceTransactionRecord);

    #[async_trait]
    impl TransactionReadRepository for OneTransaction {
        async fn get(
            &self,
            transaction_id: &str,
        ) -> Result<Option<IssuanceTransactionRecord>, TransactionReadError> {
            Ok((transaction_id == self.0.id).then(|| self.0.clone()))
        }

        async fn list(
            &self,
            _organization_id: &str,
        ) -> Result<Vec<IssuanceTransactionRecord>, TransactionReadError> {
            Ok(vec![self.0.clone()])
        }
    }

    #[tokio::test]
    async fn public_offer_uses_the_same_format_specific_configuration_id_as_application_offers() {
        for (format, expected) in [
            ("w3c_vcdm_v2_sd_jwt", "OpenBadgeCredential#sd-jwt"),
            ("w3c_vcdm_v2_jwt_vc", "OpenBadgeCredential"),
            ("mso_mdoc", "OpenBadgeCredential#mdoc"),
        ] {
            let now = OffsetDateTime::now_utc();
            let transaction = IssuanceTransactionRecord {
                jwt_vc_profile: None,

                id: "owned-tx".to_owned(),
                organization_id: "owned-org".to_owned(),
                credential_template_id: "owned-template".to_owned(),
                applicant_id: None,
                application_id: Some("owned-application".to_owned()),
                subject_did: None,
                status: TransactionStatus::Pending,
                pre_auth_code: "owned-code".to_owned(),
                credential_type: Some("OpenBadgeCredential".to_owned()),
                credential_payload_format: format.to_owned(),
                created_at: now,
                expires_at: now + TimeDelta::minutes(5),
                issued_at: None,
                revoked_at: None,
                revocation_reason: None,
            };
            let service = TransactionReadService::new(
                Arc::new(OneTransaction(transaction)),
                None,
                "https://issuer.example",
            );
            let offer = service
                .offer("owned-tx")
                .await
                .expect("current public offer");
            assert_eq!(
                offer["credential_configuration_ids"],
                serde_json::json!([expected])
            );
        }
    }

    #[test]
    fn statuses_fail_closed() {
        for status in [
            "pending",
            "authorized",
            "signing",
            "issued",
            "failed",
            "expired",
            "revoked",
        ] {
            TransactionStatus::try_from(status).expect("released status");
        }
        assert_eq!(
            TransactionStatus::try_from("unknown"),
            Err(TransactionReadError::RepositoryUnavailable)
        );
    }
}
