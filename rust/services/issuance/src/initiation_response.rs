use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use marty_oid4vci::issuer::create_credential_offer;
use serde::Serialize;
use thiserror::Error;
use tracing::warn;

use crate::{
    credential::{
        credential_configuration_id_for_format, CredentialTransaction, CredentialTransactionStatus,
    },
    initiation::{InitiationRequest, InitiationReservation},
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InitiationOfferResponse {
    pub id: String,
    pub organization_id: String,
    pub credential_template_id: String,
    pub status: String,
    pub credential_offer_uri: String,
    pub credential_offer_uris: BTreeMap<String, String>,
    pub credential_offer_labels: BTreeMap<String, String>,
    pub pre_auth_code: String,
    pub expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_prerequisite:
        Option<marty_oid4vp_contract::issuance_prerequisite::IssuancePrerequisiteStartResponseV1>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Public projection of a completed attempt. A failed receipt may carry only
/// the staged endpoint and a fixed status bit; remote diagnostics stay private.
pub struct InitiationDidcommDeliveryReceipt {
    pub service_endpoint: String,
    /// True only after durable delivery completion. A false value preserves
    /// the legacy endpoint projection for a failed attempt without promoting
    /// the issuance response to `issued`.
    pub delivered: bool,
}

#[async_trait]
pub trait InitiationDidcommDelivery: Send + Sync {
    async fn deliver(
        &self,
        transaction: &CredentialTransaction,
        holder_did: &str,
    ) -> Result<InitiationDidcommDeliveryReceipt, InitiationDidcommDeliveryError>;
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum InitiationDidcommDeliveryError {
    #[error("DIDComm delivery failed")]
    Unavailable,
    #[error("DIDComm authcrypt capability is unavailable")]
    CapabilityUnavailable,
}

#[derive(Clone)]
pub struct InitiationOfferProjector {
    issuer_base_url: Arc<str>,
    didcomm: Arc<dyn InitiationDidcommDelivery>,
    prerequisites: Option<Arc<crate::verification_prerequisite_client::FlowPrerequisiteClient>>,
}

impl std::fmt::Debug for InitiationOfferProjector {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InitiationOfferProjector")
            .field("issuer_base_url", &self.issuer_base_url)
            .finish_non_exhaustive()
    }
}

impl InitiationOfferProjector {
    pub fn new(
        issuer_base_url: impl Into<Arc<str>>,
        didcomm: Arc<dyn InitiationDidcommDelivery>,
    ) -> Result<Self, InitiationOfferProjectionError> {
        let issuer_base_url = issuer_base_url.into();
        if issuer_base_url.trim().is_empty() {
            return Err(InitiationOfferProjectionError::InvalidIssuerBaseUrl);
        }
        Ok(Self {
            issuer_base_url: Arc::from(issuer_base_url.trim_end_matches('/')),
            didcomm,
            prerequisites: None,
        })
    }

    #[must_use]
    pub fn with_prerequisites(
        mut self,
        client: Option<Arc<crate::verification_prerequisite_client::FlowPrerequisiteClient>>,
    ) -> Self {
        self.prerequisites = client;
        self
    }

    pub async fn project(
        &self,
        reservation: InitiationReservation,
        request: &InitiationRequest,
    ) -> Result<InitiationOfferResponse, InitiationOfferProjectionError> {
        let transaction = reservation.transaction;
        transaction
            .validate_jwt_vc_profile()
            .map_err(|_| InitiationOfferProjectionError::OfferUnavailable)?;
        let verification_prerequisite = match transaction.issuance_intent.as_ref() {
            Some(intent) => Some(
                self.prerequisites
                    .as_ref()
                    .ok_or(InitiationOfferProjectionError::OfferUnavailable)?
                    .start(intent)
                    .await
                    .map_err(|_| InitiationOfferProjectionError::OfferUnavailable)?,
            ),
            None => None,
        };
        let mut response_status = transaction.status;
        let credential_type = transaction
            .credential_type
            .as_deref()
            .filter(|value| !value.is_empty())
            .unwrap_or("default");
        let default_configuration_id = transaction
            .jwt_vc_profile
            .as_ref()
            .map(|selection| selection.configuration_id().to_owned())
            .unwrap_or_else(|| {
                credential_configuration_id_for_format(
                    credential_type,
                    &transaction.credential_payload_format,
                )
            });
        let offer = self.offer_json(
            &transaction.organization_id,
            None,
            &default_configuration_id,
            &transaction.pre_authorized_code,
        )?;
        let credential_offer_uri = format!(
            "openid-credential-offer://?credential_offer={}",
            python_quote(&offer)
        );
        let mut credential_offer_uris = BTreeMap::new();
        let mut credential_offer_labels = BTreeMap::new();
        for wallet in &transaction.wallet_configs {
            let Some(wallet) = wallet.as_object() else {
                continue;
            };
            let Some(wallet_id) = wallet
                .get("wallet_id")
                .and_then(serde_json::Value::as_str)
                .filter(|value| !value.is_empty())
            else {
                continue;
            };
            let variant = wallet
                .get("format_variant")
                .and_then(serde_json::Value::as_str);
            let uri = if variant == Some("didcomm_v2") {
                self.didcomm_uri(&transaction, request, &mut response_status)
                    .await?
            } else {
                let configuration_id = credential_configuration_id_for_format(
                    credential_type,
                    variant.unwrap_or_default(),
                );
                let offer = self.offer_json(
                    &transaction.organization_id,
                    variant,
                    &configuration_id,
                    &transaction.pre_authorized_code,
                )?;
                let scheme = wallet
                    .get("deep_link_scheme")
                    .and_then(serde_json::Value::as_str)
                    .filter(|value| !value.is_empty())
                    .unwrap_or("openid-credential-offer://");
                let separator = if scheme.contains('?') { '&' } else { '?' };
                format!(
                    "{scheme}{separator}credential_offer={}",
                    python_quote(&offer)
                )
            };
            credential_offer_uris.insert(wallet_id.to_owned(), uri);
            if let Some(label) = wallet
                .get("display_name")
                .and_then(serde_json::Value::as_str)
                .filter(|value| !value.is_empty())
            {
                credential_offer_labels.insert(wallet_id.to_owned(), label.to_owned());
            }
        }
        Ok(InitiationOfferResponse {
            id: transaction.id,
            organization_id: transaction.organization_id,
            credential_template_id: transaction.credential_template_id,
            status: response_status.as_str().to_owned(),
            credential_offer_uri,
            credential_offer_uris,
            credential_offer_labels,
            pre_auth_code: transaction.pre_authorized_code,
            expires_at: marty_service_contracts::utc_timestamp::format_with_offset(
                transaction.expires_at,
            ),
            verification_prerequisite,
        })
    }

    fn offer_json(
        &self,
        organization_id: &str,
        variant: Option<&str>,
        configuration_id: &str,
        pre_authorized_code: &str,
    ) -> Result<String, InitiationOfferProjectionError> {
        let suffix = match variant {
            Some("credential-manager") => "/credential-manager",
            Some("apple-wallet") => "/apple-wallet",
            _ => "",
        };
        let issuer_url = format!("{}/org/{organization_id}{suffix}", self.issuer_base_url);
        create_credential_offer(
            &issuer_url,
            &[configuration_id.to_owned()],
            Some(pre_authorized_code),
            false,
        )
        .map_err(|_| InitiationOfferProjectionError::OfferUnavailable)
    }

    async fn didcomm_uri(
        &self,
        transaction: &CredentialTransaction,
        request: &InitiationRequest,
        response_status: &mut CredentialTransactionStatus,
    ) -> Result<String, InitiationOfferProjectionError> {
        let holder_did = request
            .holder_did
            .as_deref()
            .filter(|value| !value.is_empty())
            .or_else(|| {
                request
                    .subject_did
                    .as_deref()
                    .filter(|value| !value.is_empty())
            });
        if let Some(holder_did) = holder_did {
            match self.didcomm.deliver(transaction, holder_did).await {
                Ok(receipt) if !receipt.service_endpoint.is_empty() => {
                    if receipt.delivered {
                        tracing::info!(
                            didcomm_owner = "automatic",
                            didcomm_outcome = "delivered",
                            "DIDComm automatic delivery completed"
                        );
                    } else {
                        warn!(
                            didcomm_owner = "automatic",
                            didcomm_outcome = "delivery_failed",
                            "DIDComm automatic delivery failed"
                        );
                    }
                    // The shared owner returns both delivered and legacy-compatible
                    // failed receipts. Only durable delivery completion may promote
                    // the transaction; either receipt retains the resolved endpoint.
                    if receipt.delivered
                        && matches!(
                            *response_status,
                            CredentialTransactionStatus::Pending
                                | CredentialTransactionStatus::Authorized
                        )
                    {
                        *response_status = CredentialTransactionStatus::Issued;
                    }
                    return Ok(format!("didcomm://{}", receipt.service_endpoint));
                }
                Ok(_) => {
                    warn!(
                        didcomm_owner = "automatic",
                        didcomm_outcome = "invalid_receipt",
                        "DIDComm auto-delivery failed"
                    );
                }
                Err(InitiationDidcommDeliveryError::CapabilityUnavailable) => {
                    return Err(InitiationOfferProjectionError::DidcommCapabilityUnavailable);
                }
                Err(InitiationDidcommDeliveryError::Unavailable) => {
                    warn!(
                        didcomm_owner = "automatic",
                        didcomm_outcome = "unavailable",
                        "DIDComm auto-delivery failed"
                    );
                }
            }
        }
        Ok(format!(
            "didcomm://pending?transaction_id={}",
            transaction.id
        ))
    }
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum InitiationOfferProjectionError {
    #[error("DIDComm authcrypt requires a registered OpenBao extension")]
    DidcommCapabilityUnavailable,
    #[error("issuer base URL is required")]
    InvalidIssuerBaseUrl,
    #[error("credential offer is unavailable")]
    OfferUnavailable,
}

pub(crate) fn python_quote(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'~' | b'/') {
            output.push(char::from(byte));
        } else {
            use std::fmt::Write;
            let _ = write!(output, "%{byte:02X}");
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[derive(Clone)]
    struct TestDidcomm {
        receipt: Result<InitiationDidcommDeliveryReceipt, InitiationDidcommDeliveryError>,
    }

    #[async_trait]
    impl InitiationDidcommDelivery for TestDidcomm {
        async fn deliver(
            &self,
            _transaction: &CredentialTransaction,
            holder_did: &str,
        ) -> Result<InitiationDidcommDeliveryReceipt, InitiationDidcommDeliveryError> {
            assert_eq!(holder_did, "did:key:holder");
            self.receipt.clone()
        }
    }

    fn reservation(wallet_configs: Vec<serde_json::Value>) -> InitiationReservation {
        InitiationReservation {
            created: true,
            transaction: CredentialTransaction {
                issuer_key_binding: None,
                jwt_vc_profile: None,
                jwt_vc_signing_timing: None,
                issuance_intent: None,

                id: "transaction-1".into(),
                organization_id: "org-1".into(),
                credential_template_id: "template-1".into(),
                revocation_profile_id: Some("profile-1".into()),
                renewal_of_credential_id: None,
                applicant_id: None,
                application_id: None,
                subject_did: Some("did:key:holder".into()),
                idempotency_key_hash: None,
                idempotency_request_hash: None,
                status: CredentialTransactionStatus::Pending,
                pre_authorized_code: "pre-auth-code".into(),
                nonce: None,
                claims: Default::default(),
                credential_type: Some("EmployeeCredential".into()),
                selective_disclosure_claims: Vec::new(),
                zk_predicate_claims: Vec::new(),
                credential_payload_format: "w3c_vcdm_v2_sd_jwt".into(),
                wallet_configs,
                validity_days: 365,
                renewable: false,
                renewal_window_days: 30,
                delivery_mode: "wallet_only".into(),
                issuer_profile_id: Some("issuer-profile-1".into()),
                issuer_mode: "org_managed".into(),
                issuer_did: Some("did:web:issuer.example".into()),
                issuer_algorithm: Some("ES256".into()),
                signing_service_id: Some("signer-1".into()),
                reserved_credential_id: None,
                oid4vci_client_id: None,
                created_at: time::macros::datetime!(2026-08-30 12:00:00 UTC),
                expires_at: time::macros::datetime!(2026-09-06 12:00:00 UTC),
            },
        }
    }

    fn request() -> InitiationRequest {
        serde_json::from_value(json!({
            "organization_id": "org-1",
            "credential_template_id": "template-1",
            "subject_did": "did:key:holder",
            "issuer_did": "did:web:issuer.example"
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn projects_wallet_variants_from_the_committed_snapshot() {
        let projector = InitiationOfferProjector::new(
            "https://issuer.example/",
            Arc::new(TestDidcomm {
                receipt: Ok(InitiationDidcommDeliveryReceipt {
                    service_endpoint: "agent.example/inbox".into(),
                    delivered: true,
                }),
            }),
        )
        .unwrap();
        let response = projector
            .project(
                reservation(vec![
                    json!({
                        "wallet_id":"credential-manager",
                        "display_name":"Android",
                        "deep_link_scheme":"openid4vp://launch?source=marty",
                        "format_variant":"credential-manager"
                    }),
                    json!({
                        "wallet_id":"apple",
                        "format_variant":"apple-wallet"
                    }),
                    json!({
                        "wallet_id":"didcomm",
                        "format_variant":"didcomm_v2"
                    }),
                ]),
                &request(),
            )
            .await
            .unwrap();

        assert_eq!(response.status, "issued");
        assert_eq!(response.expires_at, "2026-09-06T12:00:00+00:00");
        assert!(response.credential_offer_uri.starts_with(
            "openid-credential-offer://?credential_offer=%7B%22credential_issuer%22%3A%22https%3A//issuer.example/org/org-1%22"
        ));
        assert!(response.credential_offer_uris["credential-manager"]
            .starts_with("openid4vp://launch?source=marty&credential_offer="));
        assert!(
            response.credential_offer_uris["credential-manager"].contains("/credential-manager")
        );
        assert!(response.credential_offer_uris["apple"].contains("/apple-wallet"));
        assert_eq!(
            response.credential_offer_uris["didcomm"],
            "didcomm://agent.example/inbox"
        );
        assert_eq!(
            response.credential_offer_labels["credential-manager"],
            "Android"
        );
    }

    #[tokio::test]
    async fn didcomm_failure_and_missing_holder_use_the_stable_pending_uri() {
        let projector = InitiationOfferProjector::new(
            "https://issuer.example",
            Arc::new(TestDidcomm {
                receipt: Err(InitiationDidcommDeliveryError::Unavailable),
            }),
        )
        .unwrap();
        let response = projector
            .project(
                reservation(vec![json!({
                    "wallet_id":"didcomm",
                    "format_variant":"didcomm_v2"
                })]),
                &request(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.credential_offer_uris["didcomm"],
            "didcomm://pending?transaction_id=transaction-1"
        );
        assert_eq!(response.status, "pending");
    }

    #[tokio::test]
    async fn unsupported_authcrypt_is_not_projected_as_a_successful_pending_offer() {
        let projector = InitiationOfferProjector::new(
            "https://issuer.example",
            Arc::new(TestDidcomm {
                receipt: Err(InitiationDidcommDeliveryError::CapabilityUnavailable),
            }),
        )
        .unwrap();
        let result = projector
            .project(
                reservation(vec![
                    json!({"wallet_id":"didcomm", "format_variant":"didcomm_v2"}),
                ]),
                &request(),
            )
            .await;
        assert_eq!(
            result,
            Err(InitiationOfferProjectionError::DidcommCapabilityUnavailable)
        );
    }

    #[tokio::test]
    async fn failed_transport_receipt_preserves_endpoint_uri_without_promoting_status() {
        let projector = InitiationOfferProjector::new(
            "https://issuer.example",
            Arc::new(TestDidcomm {
                receipt: Ok(InitiationDidcommDeliveryReceipt {
                    service_endpoint: "https://agent.example/inbox".into(),
                    delivered: false,
                }),
            }),
        )
        .unwrap();
        let response = projector
            .project(
                reservation(vec![json!({
                    "wallet_id":"didcomm",
                    "format_variant":"didcomm_v2"
                })]),
                &request(),
            )
            .await
            .unwrap();

        assert_eq!(response.status, "pending");
        assert_eq!(
            response.credential_offer_uris["didcomm"],
            "didcomm://https://agent.example/inbox"
        );
    }

    #[tokio::test]
    async fn empty_endpoint_and_missing_holder_never_promote_response_status() {
        for missing_holder in [false, true] {
            let projector = InitiationOfferProjector::new(
                "https://issuer.example",
                Arc::new(TestDidcomm {
                    receipt: Ok(InitiationDidcommDeliveryReceipt {
                        service_endpoint: if missing_holder {
                            "https://unused.example"
                        } else {
                            ""
                        }
                        .into(),
                        delivered: false,
                    }),
                }),
            )
            .unwrap();
            let mut request = request();
            if missing_holder {
                request.holder_did = None;
                request.subject_did = None;
            }
            let response = projector
                .project(
                    reservation(vec![json!({
                        "wallet_id":"didcomm", "format_variant":"didcomm_v2"
                    })]),
                    &request,
                )
                .await
                .unwrap();
            assert_eq!(response.status, "pending");
            assert_eq!(
                response.credential_offer_uris["didcomm"],
                "didcomm://pending?transaction_id=transaction-1"
            );
        }
    }

    #[test]
    fn percent_encoding_matches_python_quote_safe_slash_behavior() {
        assert_eq!(
            python_quote(r#"{"issuer":"https://issuer.example/org/1","value":"a b"}"#),
            "%7B%22issuer%22%3A%22https%3A//issuer.example/org/1%22%2C%22value%22%3A%22a%20b%22%7D"
        );
    }
    #[tokio::test]
    async fn explicit_profile_offer_uses_exact_frozen_config_and_has_no_legacy_wallet_variant() {
        let projector = InitiationOfferProjector::new(
            "https://issuer.example",
            Arc::new(TestDidcomm {
                receipt: Ok(InitiationDidcommDeliveryReceipt {
                    service_endpoint: "unused.example".into(),
                    delivered: true,
                }),
            }),
        )
        .unwrap();
        let mut reserved = reservation(vec![]);
        reserved.transaction.credential_payload_format = "VC_JWT_DIRECT_V1".into();
        let credential_type = reserved.transaction.credential_type.clone().unwrap();
        reserved.transaction.jwt_vc_profile = Some(
            marty_jwt_vc_issuance::JwtVcIssuanceSelection::new(
                marty_jwt_vc_issuance::JwtVcTemplatePolicy::new(3600).unwrap(),
                &credential_type,
                &reserved.transaction.credential_template_id,
                4,
                86400,
                -30,
            )
            .unwrap(),
        );
        let expected = reserved
            .transaction
            .jwt_vc_profile
            .as_ref()
            .unwrap()
            .configuration_id()
            .to_owned();
        let response = projector.project(reserved, &request()).await.unwrap();
        let uri = url::Url::parse(&response.credential_offer_uri).unwrap();
        let offer: serde_json::Value = serde_json::from_str(
            &uri.query_pairs()
                .find(|(name, _)| name == "credential_offer")
                .unwrap()
                .1,
        )
        .unwrap();
        assert_eq!(offer["credential_configuration_ids"], json!([expected]));
        assert_eq!(
            offer["credential_issuer"],
            "https://issuer.example/org/org-1"
        );
        assert!(response.credential_offer_uris.is_empty());
        assert!(response.credential_offer_labels.is_empty());
    }
}
