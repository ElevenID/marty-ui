use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::File,
    io::{Read, Take},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
#[cfg(test)]
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use marty_didcomm::{
    encrypt_for_recipient, pack_credential_for_holder, unpack_didcomm_message, DidDocument,
    DidResolver,
};
use marty_signing_grant::didcomm::{
    public_key_bytes, DidcommKeyReference, DidcommOperationBinding, DidcommPackPhase,
    DidcommPackRequest, RemoteRecipientPublic,
};
use reqwest::{redirect::Policy, Certificate, Client, Url};
use serde::{
    de::{self, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::json;
use thiserror::Error;
use url::Host;

use crate::{
    credential::{
        apply_issuer_context, didcomm_format_policy, materialize_credential, validate_bound_issuer,
        reject_retired_open_badge, reserved_credential_id, CredentialBuilder,
        CredentialIssuanceError, CredentialLifecycle, CredentialMaterializationContext,
        CredentialTransaction, CredentialTransactionStatus, IssuedCredential,
        IssuerContextResolver, VerifiedCredentialProof,
    },
    didcomm_kms::RegisteredDidcommKms,
    initiation_response::{
        InitiationDidcommDelivery, InitiationDidcommDeliveryError, InitiationDidcommDeliveryReceipt,
    },
    network_policy::is_public_ip,
};

const MAX_ENDPOINT_LENGTH: usize = 2_048;
const MAX_POLICY_BYTES: u64 = 64 * 1_024;
const MAX_POLICY_ISSUERS: usize = 1_000;
const MAX_TLS_CA_BYTES: u64 = 1024 * 1024;
const DEFAULT_DELIVERY_TIMEOUT: Duration = Duration::from_secs(30);
const DIDCOMM_CONTENT_TYPE: &str = "application/didcomm-encrypted+json";
pub const DIDCOMM_TRANSPORT_CLAIM_LEASE_SECONDS: i32 = 60;
/// A delivery staged by a claim-aware writer and safe for a first transport attempt.
pub const DIDCOMM_TRANSPORT_READY_STATUS: &str = "transport_ready";
/// A claim-aware transport failure proven to have occurred before any request was sent.
pub const DIDCOMM_TRANSPORT_RETRYABLE_STATUS: &str = "transport_retryable";

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum NativeDidcommError {
    #[error("DID resolution is unavailable")]
    ResolutionUnavailable,
    #[error("DID resolution returned a mismatched document")]
    MismatchedDocument,
    #[error("holder DID has no DIDComm service endpoint")]
    MissingEndpoint,
    #[error("DIDComm service endpoint is invalid")]
    InvalidEndpoint,
    #[error("DIDComm service endpoint must use HTTPS")]
    HttpsRequired,
    #[error("DIDComm service endpoint could not be resolved")]
    EndpointUnresolvable,
    #[error("DIDComm service endpoint is not publicly routable")]
    EndpointNotPublic,
    #[error("DIDComm encryption policy is unavailable")]
    EncryptionPolicyUnavailable,
    #[error("DIDComm authcrypt requires a registered OpenBao extension")]
    CapabilityUnavailable,
    #[error("DIDComm sender authentication is unavailable")]
    SenderAuthenticationUnavailable,
    #[error("holder DID has no compatible DIDComm key agreement")]
    IncompatibleKeyAgreement,
    #[error("DIDComm message packing failed")]
    PackUnavailable,
    #[error("DIDComm TLS trust configuration is unavailable")]
    TlsUnavailable,
    #[error("DIDComm transport is unavailable")]
    TransportUnavailable,
}

#[derive(Clone, Debug)]
pub struct InitiationDidcommClaim {
    pub transaction: CredentialTransaction,
    pub previous_status: CredentialTransactionStatus,
}

#[derive(Clone, Eq, PartialEq)]
pub struct StagedInitiationDidcommDelivery {
    pub holder_did: String,
    pub service_endpoint: String,
    pub message_id: String,
    pub encrypted_message: String,
}

impl fmt::Debug for StagedInitiationDidcommDelivery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StagedInitiationDidcommDelivery")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq)]
pub struct PendingInitiationDidcommDelivery {
    pub transaction: CredentialTransaction,
    pub credential: IssuedCredential,
    pub delivery: StagedInitiationDidcommDelivery,
    pub transported: bool,
}

impl fmt::Debug for PendingInitiationDidcommDelivery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingInitiationDidcommDelivery")
            .field("transported", &self.transported)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct DeliveredInitiationDidcommDelivery {
    pub transaction_id: String,
    pub organization_id: String,
    pub credential_id: String,
    pub holder_did: String,
    pub service_endpoint: String,
    pub message_id: String,
}

impl fmt::Debug for DeliveredInitiationDidcommDelivery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeliveredInitiationDidcommDelivery")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq)]
pub enum InitiationDidcommDeliveryState {
    Pending(Box<PendingInitiationDidcommDelivery>),
    Delivered(DeliveredInitiationDidcommDelivery),
}

impl fmt::Debug for InitiationDidcommDeliveryState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending(_) => formatter.write_str("InitiationDidcommDeliveryState::Pending(..)"),
            Self::Delivered(_) => {
                formatter.write_str("InitiationDidcommDeliveryState::Delivered(..)")
            }
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct InitiationDidcommTransportClaim {
    pending: Box<PendingInitiationDidcommDelivery>,
    delivery_id: Arc<str>,
    attempt_id: Arc<str>,
}

impl InitiationDidcommTransportClaim {
    /// Creates a repository-owned send fence.
    ///
    /// This fence prevents competing automatic sends, but cannot guarantee recipient-side
    /// exactly-once processing when a process or network fails after the request is sent.
    pub(crate) fn new(
        pending: PendingInitiationDidcommDelivery,
        delivery_id: impl Into<Arc<str>>,
        attempt_id: impl Into<Arc<str>>,
    ) -> Self {
        Self {
            pending: Box::new(pending),
            delivery_id: delivery_id.into(),
            attempt_id: attempt_id.into(),
        }
    }

    pub(crate) fn pending(&self) -> &PendingInitiationDidcommDelivery {
        &self.pending
    }

    pub(crate) fn delivery_id(&self) -> &str {
        &self.delivery_id
    }

    pub(crate) fn attempt_id(&self) -> &str {
        &self.attempt_id
    }

    fn into_pending(self) -> PendingInitiationDidcommDelivery {
        *self.pending
    }
}

impl fmt::Debug for InitiationDidcommTransportClaim {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InitiationDidcommTransportClaim")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq)]
pub enum InitiationDidcommTransportClaimOutcome {
    Claimed(InitiationDidcommTransportClaim),
    Transported(Box<PendingInitiationDidcommDelivery>),
    Delivered(DeliveredInitiationDidcommDelivery),
    Busy,
    OutcomeUnknown(
        Box<PendingInitiationDidcommDelivery>,
        DidcommTransportFailure,
    ),
    BindingMismatch,
    Absent,
}

impl fmt::Debug for InitiationDidcommTransportClaimOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match self {
            Self::Claimed(_) => "Claimed(..)",
            Self::Transported(_) => "Transported(..)",
            Self::Delivered(_) => "Delivered(..)",
            Self::Busy => "Busy",
            Self::OutcomeUnknown(_, _) => "OutcomeUnknown(..)",
            Self::BindingMismatch => "BindingMismatch",
            Self::Absent => "Absent",
        };
        formatter.write_str("InitiationDidcommTransportClaimOutcome::")?;
        formatter.write_str(state)
    }
}

#[async_trait]
pub trait InitiationDidcommRepository: Send + Sync {
    async fn pending_delivery(
        &self,
        organization_id: &str,
        transaction_id: &str,
    ) -> Result<Option<PendingInitiationDidcommDelivery>, CredentialIssuanceError>;

    async fn delivery_state(
        &self,
        organization_id: &str,
        transaction_id: &str,
    ) -> Result<Option<InitiationDidcommDeliveryState>, CredentialIssuanceError> {
        self.pending_delivery(organization_id, transaction_id)
            .await
            .map(|pending| {
                pending.map(|pending| InitiationDidcommDeliveryState::Pending(Box::new(pending)))
            })
    }

    async fn claim_transport(
        &self,
        _organization_id: &str,
        _transaction_id: &str,
        _holder_did: &str,
    ) -> Result<InitiationDidcommTransportClaimOutcome, CredentialIssuanceError> {
        Err(CredentialIssuanceError::RepositoryUnavailable)
    }

    async fn transaction_for_delivery(
        &self,
        organization_id: &str,
        transaction_id: &str,
    ) -> Result<Option<CredentialTransaction>, CredentialIssuanceError>;

    async fn claim_retryably(
        &self,
        transaction: &CredentialTransaction,
        credential_id: &str,
    ) -> Result<Option<InitiationDidcommClaim>, CredentialIssuanceError>;

    async fn release_retryably(
        &self,
        claim: &InitiationDidcommClaim,
    ) -> Result<(), CredentialIssuanceError>;

    async fn finalize_delivered(
        &self,
        transaction: &CredentialTransaction,
        credential: &IssuedCredential,
    ) -> Result<(), CredentialIssuanceError>;

    async fn stage_delivery(
        &self,
        transaction: &CredentialTransaction,
        credential: &IssuedCredential,
        delivery: &StagedInitiationDidcommDelivery,
    ) -> Result<(), CredentialIssuanceError>;

    async fn mark_transport_succeeded(
        &self,
        _claim: &InitiationDidcommTransportClaim,
    ) -> Result<(), CredentialIssuanceError> {
        Err(CredentialIssuanceError::RepositoryUnavailable)
    }

    async fn mark_transport_unattempted(
        &self,
        _claim: &InitiationDidcommTransportClaim,
    ) -> Result<(), CredentialIssuanceError> {
        Err(CredentialIssuanceError::RepositoryUnavailable)
    }

    async fn mark_transport_outcome_unknown(
        &self,
        _claim: &InitiationDidcommTransportClaim,
        _failure: DidcommTransportFailure,
    ) -> Result<(), CredentialIssuanceError> {
        Err(CredentialIssuanceError::RepositoryUnavailable)
    }
}

fn pending_delivery_matches_request(
    pending: &PendingInitiationDidcommDelivery,
    organization_id: &str,
    transaction_id: &str,
    holder_did: &str,
) -> bool {
    let required = [
        pending.credential.id.as_str(),
        pending.delivery.holder_did.as_str(),
        pending.delivery.service_endpoint.as_str(),
        pending.delivery.message_id.as_str(),
        pending.delivery.encrypted_message.as_str(),
    ];
    required.iter().all(|value| !value.trim().is_empty())
        && pending.transaction.id == transaction_id
        && pending.transaction.organization_id == organization_id
        && pending.credential.transaction_id == transaction_id
        && pending.credential.organization_id == organization_id
        && pending.credential.id == reserved_credential_id(&pending.transaction)
        && pending.delivery.holder_did == holder_did
}

#[async_trait]
pub trait DidcommEnvelopePort: Send + Sync {
    async fn resolve_recipient(
        &self,
        holder_did: &str,
    ) -> Result<ResolvedDidcommRecipient, NativeDidcommError>;

    async fn prepare_encryption(
        &self,
        organization_id: &str,
        operation_id: &str,
        issuer_did: &str,
        recipient_document: DidDocument,
    ) -> Result<PreparedDidcommEncryption, NativeDidcommError>;

    fn pack_credential(
        &self,
        credential: &str,
        credential_format: &str,
        issuer_did: &str,
        holder_did: &str,
        transaction_id: &str,
        credential_id: &str,
    ) -> Result<PackedDidcommCredential, NativeDidcommError>;

    async fn encrypt_prepared(
        &self,
        plaintext: &str,
        prepared: &PreparedDidcommEncryption,
    ) -> Result<String, NativeDidcommError>;
}

#[async_trait]
pub trait DidcommEndpointPort: Send + Sync {
    async fn validate(
        &self,
        endpoint: &str,
    ) -> Result<ValidatedDidcommEndpoint, NativeDidcommError>;
}

#[async_trait]
pub trait DidcommTransportPort: Send + Sync {
    async fn deliver(
        &self,
        endpoint: &ValidatedDidcommEndpoint,
        encrypted_message: String,
    ) -> DidcommTransportOutcome;
}

#[derive(Clone)]
pub struct NativeDidcommEnvelope {
    resolver: Arc<DidResolver>,
    policy_file: Option<Arc<PathBuf>>,
    remote_kms: Option<Arc<RegisteredDidcommKms>>,
}

impl fmt::Debug for NativeDidcommEnvelope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeDidcommEnvelope")
            .field("policy_configured", &self.policy_file.is_some())
            .finish_non_exhaustive()
    }
}

impl NativeDidcommEnvelope {
    #[must_use]
    pub fn new(
        universal_resolver_url: Option<&str>,
        did_web_internal_base_url: Option<&str>,
        policy_file: Option<&str>,
    ) -> Self {
        let mut resolver = universal_resolver_url.map_or_else(DidResolver::new, |url| {
            DidResolver::with_universal_resolver(url.to_owned())
        });
        if let Some(base_url) = did_web_internal_base_url {
            resolver = resolver.with_did_web_internal_base_urls([base_url]);
        }
        Self {
            resolver: Arc::new(resolver),
            policy_file: policy_file.map(PathBuf::from).map(Arc::new),
            remote_kms: None,
        }
    }

    #[must_use]
    pub fn with_registered_kms(mut self, remote_kms: RegisteredDidcommKms) -> Self {
        self.remote_kms = Some(Arc::new(remote_kms));
        self
    }

    pub async fn resolve_recipient(
        &self,
        holder_did: &str,
    ) -> Result<ResolvedDidcommRecipient, NativeDidcommError> {
        let result = self
            .resolver
            .resolve_with_metadata(holder_did)
            .await
            .map_err(|_| NativeDidcommError::ResolutionUnavailable)?;
        if result.document.id != holder_did {
            return Err(NativeDidcommError::MismatchedDocument);
        }
        let endpoint = result
            .document
            .didcomm_endpoint()
            .filter(|value| !value.is_empty())
            .ok_or(NativeDidcommError::MissingEndpoint)?
            .to_owned();
        Ok(ResolvedDidcommRecipient {
            document: result.document,
            endpoint,
        })
    }

    pub async fn prepare_encryption(
        &self,
        organization_id: &str,
        operation_id: &str,
        issuer_did: &str,
        recipient_document: DidDocument,
    ) -> Result<PreparedDidcommEncryption, NativeDidcommError> {
        let mode = load_active_policy(
            self.policy_file.as_deref().map(PathBuf::as_path),
            issuer_did,
        )?;
        let plaintext = preflight_plaintext(issuer_did, &recipient_document)?;
        let mode = match mode {
            ActiveEncryptionPolicy::Anoncrypt => {
                encrypt_for_recipient(&plaintext, &recipient_document)
                    .map_err(|_| NativeDidcommError::IncompatibleKeyAgreement)?;
                PreparedEncryptionMode::Anoncrypt
            }
            ActiveEncryptionPolicy::Authcrypt(legacy_reference) => {
                if legacy_reference
                    .as_ref()
                    .is_some_and(|reference| reference.tenant() != organization_id)
                {
                    return Err(NativeDidcommError::SenderAuthenticationUnavailable);
                }
                let kms = self
                    .remote_kms
                    .as_ref()
                    .ok_or(NativeDidcommError::CapabilityUnavailable)?;
                let binding = kms.resolve(organization_id, issuer_did).await?;
                if legacy_reference
                    .as_ref()
                    .is_some_and(|reference| reference.to_string() != binding.key_reference)
                {
                    return Err(NativeDidcommError::SenderAuthenticationUnavailable);
                }
                let sender_document = self
                    .resolver
                    .resolve(issuer_did)
                    .await
                    .map_err(|_| NativeDidcommError::SenderAuthenticationUnavailable)?;
                let public = public_key_bytes(&binding.public_key)
                    .map_err(|_| NativeDidcommError::SenderAuthenticationUnavailable)?;
                if sender_document.id != issuer_did
                    || !sender_document
                        .x25519_key_agreement_methods()
                        .map_err(|_| NativeDidcommError::SenderAuthenticationUnavailable)?
                        .iter()
                        .any(|(kid, key)| kid == &binding.sender_key_id && key == &public)
                {
                    return Err(NativeDidcommError::SenderAuthenticationUnavailable);
                }
                let recipients: Vec<_> = recipient_document
                    .x25519_key_agreement_methods()
                    .map_err(|_| NativeDidcommError::IncompatibleKeyAgreement)?
                    .into_iter()
                    .map(|(kid, public)| RemoteRecipientPublic::new(kid, &public))
                    .collect();
                if recipients.is_empty() || recipients.len() > 32 {
                    return Err(NativeDidcommError::IncompatibleKeyAgreement);
                }
                kms.pack(&DidcommPackRequest {
                    organization_id: organization_id.into(),
                    issuer_did: issuer_did.into(),
                    operation_id: operation_id.into(),
                    phase: DidcommPackPhase::Preflight,
                    binding: binding.clone(),
                    recipient_did: recipient_document.id.clone(),
                    recipients: recipients.clone(),
                    plaintext,
                })
                .await?;
                PreparedEncryptionMode::Authcrypt {
                    organization_id: organization_id.into(),
                    operation_id: operation_id.into(),
                    binding,
                    recipients,
                }
            }
        };
        Ok(PreparedDidcommEncryption {
            issuer_did: issuer_did.to_owned(),
            recipient_document,
            mode,
        })
    }

    pub fn pack_credential(
        &self,
        credential: &str,
        credential_format: &str,
        issuer_did: &str,
        holder_did: &str,
        transaction_id: &str,
        credential_id: &str,
    ) -> Result<PackedDidcommCredential, NativeDidcommError> {
        let plaintext = pack_credential_for_holder(
            credential,
            credential_format,
            issuer_did,
            holder_did,
            Some(transaction_id),
            Some(credential_id),
        )
        .map_err(|_| NativeDidcommError::PackUnavailable)?;
        let message =
            unpack_didcomm_message(&plaintext).map_err(|_| NativeDidcommError::PackUnavailable)?;
        if message.id.is_empty() {
            return Err(NativeDidcommError::PackUnavailable);
        }
        Ok(PackedDidcommCredential {
            plaintext,
            message_id: message.id,
        })
    }

    pub async fn encrypt_prepared(
        &self,
        plaintext: &str,
        prepared: &PreparedDidcommEncryption,
    ) -> Result<String, NativeDidcommError> {
        match &prepared.mode {
            PreparedEncryptionMode::Anoncrypt => {
                encrypt_for_recipient(plaintext, &prepared.recipient_document)
                    .map_err(|_| NativeDidcommError::IncompatibleKeyAgreement)
            }
            PreparedEncryptionMode::Authcrypt {
                organization_id,
                operation_id,
                binding,
                recipients,
            } => {
                self.remote_kms
                    .as_ref()
                    .ok_or(NativeDidcommError::CapabilityUnavailable)?
                    .pack(&DidcommPackRequest {
                        organization_id: organization_id.clone(),
                        issuer_did: prepared.issuer_did.clone(),
                        operation_id: operation_id.clone(),
                        phase: DidcommPackPhase::Delivery,
                        binding: binding.clone(),
                        recipient_did: prepared.recipient_document.id.clone(),
                        recipients: recipients.clone(),
                        plaintext: plaintext.into(),
                    })
                    .await
            }
        }
    }
}

#[async_trait]
impl DidcommEnvelopePort for NativeDidcommEnvelope {
    async fn resolve_recipient(
        &self,
        holder_did: &str,
    ) -> Result<ResolvedDidcommRecipient, NativeDidcommError> {
        NativeDidcommEnvelope::resolve_recipient(self, holder_did).await
    }

    async fn prepare_encryption(
        &self,
        organization_id: &str,
        operation_id: &str,
        issuer_did: &str,
        recipient_document: DidDocument,
    ) -> Result<PreparedDidcommEncryption, NativeDidcommError> {
        NativeDidcommEnvelope::prepare_encryption(
            self,
            organization_id,
            operation_id,
            issuer_did,
            recipient_document,
        )
        .await
    }

    fn pack_credential(
        &self,
        credential: &str,
        credential_format: &str,
        issuer_did: &str,
        holder_did: &str,
        transaction_id: &str,
        credential_id: &str,
    ) -> Result<PackedDidcommCredential, NativeDidcommError> {
        NativeDidcommEnvelope::pack_credential(
            self,
            credential,
            credential_format,
            issuer_did,
            holder_did,
            transaction_id,
            credential_id,
        )
    }

    async fn encrypt_prepared(
        &self,
        plaintext: &str,
        prepared: &PreparedDidcommEncryption,
    ) -> Result<String, NativeDidcommError> {
        NativeDidcommEnvelope::encrypt_prepared(self, plaintext, prepared).await
    }
}

pub struct ResolvedDidcommRecipient {
    pub document: DidDocument,
    pub endpoint: String,
}

impl fmt::Debug for ResolvedDidcommRecipient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResolvedDidcommRecipient")
            .field("document_id_matches_endpoint_owner", &true)
            .finish_non_exhaustive()
    }
}

pub struct PreparedDidcommEncryption {
    issuer_did: String,
    recipient_document: DidDocument,
    mode: PreparedEncryptionMode,
}

impl fmt::Debug for PreparedDidcommEncryption {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedDidcommEncryption")
            .field("issuer_configured", &!self.issuer_did.is_empty())
            .field("mode", &self.mode.name())
            .finish_non_exhaustive()
    }
}

enum PreparedEncryptionMode {
    Anoncrypt,
    Authcrypt {
        organization_id: String,
        operation_id: String,
        binding: DidcommOperationBinding,
        recipients: Vec<RemoteRecipientPublic>,
    },
}

impl PreparedEncryptionMode {
    fn name(&self) -> &'static str {
        match self {
            Self::Anoncrypt => "anoncrypt",
            Self::Authcrypt { .. } => "authcrypt",
        }
    }
}

pub struct PackedDidcommCredential {
    pub plaintext: String,
    pub message_id: String,
}

impl fmt::Debug for PackedDidcommCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PackedDidcommCredential")
            .field("message_id_configured", &!self.message_id.is_empty())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub struct DidcommEndpointValidator {
    allow_private_ips: bool,
}

impl DidcommEndpointValidator {
    #[must_use]
    pub fn new(allow_private_ips: bool) -> Self {
        Self { allow_private_ips }
    }

    pub async fn validate(
        &self,
        endpoint: &str,
    ) -> Result<ValidatedDidcommEndpoint, NativeDidcommError> {
        // The retained Python boundary counts Unicode scalar values with
        // `len(endpoint)`, not UTF-8 bytes. Keep that observable limit while
        // `Url` performs the canonical encoding used for transport.
        if endpoint.chars().count() > MAX_ENDPOINT_LENGTH {
            return Err(NativeDidcommError::InvalidEndpoint);
        }
        let url = Url::parse(endpoint).map_err(|_| NativeDidcommError::InvalidEndpoint)?;
        if url.scheme() != "https" {
            return Err(NativeDidcommError::HttpsRequired);
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(NativeDidcommError::InvalidEndpoint);
        }
        let port = url.port().unwrap_or(443);
        let (dns_name, addresses) = match url.host() {
            Some(Host::Domain(domain)) if !domain.is_empty() => {
                let hostname = domain.trim_end_matches('.').to_ascii_lowercase();
                if !self.allow_private_ips
                    && (hostname == "localhost" || hostname.ends_with(".localhost"))
                {
                    return Err(NativeDidcommError::EndpointNotPublic);
                }
                let addresses = tokio::net::lookup_host((hostname.as_str(), port))
                    .await
                    .map_err(|_| NativeDidcommError::EndpointUnresolvable)?
                    .collect::<Vec<_>>();
                (Some(hostname), addresses)
            }
            Some(Host::Ipv4(address)) => (None, vec![SocketAddr::new(address.into(), port)]),
            Some(Host::Ipv6(address)) => (None, vec![SocketAddr::new(address.into(), port)]),
            Some(Host::Domain(_)) | None => return Err(NativeDidcommError::InvalidEndpoint),
        };
        if addresses.is_empty() {
            return Err(NativeDidcommError::EndpointUnresolvable);
        }
        if !self.allow_private_ips && addresses.iter().any(|address| !is_public_ip(address.ip())) {
            return Err(NativeDidcommError::EndpointNotPublic);
        }
        Ok(ValidatedDidcommEndpoint {
            original: endpoint.to_owned(),
            url,
            dns_name,
            addresses,
        })
    }
}

#[async_trait]
impl DidcommEndpointPort for DidcommEndpointValidator {
    async fn validate(
        &self,
        endpoint: &str,
    ) -> Result<ValidatedDidcommEndpoint, NativeDidcommError> {
        DidcommEndpointValidator::validate(self, endpoint).await
    }
}

pub struct ValidatedDidcommEndpoint {
    original: String,
    url: Url,
    dns_name: Option<String>,
    addresses: Vec<SocketAddr>,
}

impl ValidatedDidcommEndpoint {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.original
    }
}

impl fmt::Debug for ValidatedDidcommEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedDidcommEndpoint")
            .field("address_count", &self.addresses.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct DidcommTransport {
    tls_ca_file: Option<PathBuf>,
    timeout: Duration,
}

impl fmt::Debug for DidcommTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DidcommTransport")
            .field("operator_ca_configured", &self.tls_ca_file.is_some())
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl DidcommTransport {
    pub fn new(tls_ca_file: Option<&str>) -> Result<Self, NativeDidcommError> {
        Self::with_timeout(tls_ca_file, DEFAULT_DELIVERY_TIMEOUT)
    }

    pub fn with_timeout(
        tls_ca_file: Option<&str>,
        timeout: Duration,
    ) -> Result<Self, NativeDidcommError> {
        if timeout.is_zero() {
            return Err(NativeDidcommError::TransportUnavailable);
        }
        // Trust material is delivery configuration, not a prerequisite for
        // unrelated service startup. Reload the operator's file on each attempt
        // so mounted certificate rotation/recovery needs no process restart.
        let tls_ca_file = tls_ca_file
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .map(PathBuf::from);
        Ok(Self {
            tls_ca_file,
            timeout,
        })
    }

    fn operator_certificates(&self) -> Result<Vec<Certificate>, NativeDidcommError> {
        let Some(path) = &self.tls_ca_file else {
            return Ok(Vec::new());
        };
        let load = || {
            // This path is operator-controlled deployment configuration, never
            // a caller selector. Reject special files before open (notably an
            // existing FIFO), and verify the opened handle too. The byte cap
            // below is not an I/O deadline or protection against a malicious
            // operator replacing the path concurrently.
            if !std::fs::metadata(path)?.is_file() {
                return Err(std::io::Error::other("operator CA is not a regular file"));
            }
            let file = File::open(path)?;
            if !file.metadata()?.is_file() {
                return Err(std::io::Error::other("operator CA is not a regular file"));
            }
            let mut pem = Vec::new();
            file.take(MAX_TLS_CA_BYTES + 1).read_to_end(&mut pem)?;
            Ok::<_, std::io::Error>(pem)
        };
        let pem = load().map_err(|_| NativeDidcommError::TlsUnavailable)?;
        if pem.len() as u64 > MAX_TLS_CA_BYTES {
            return Err(NativeDidcommError::TlsUnavailable);
        }
        let certificates =
            Certificate::from_pem_bundle(&pem).map_err(|_| NativeDidcommError::TlsUnavailable)?;
        if certificates.is_empty() {
            return Err(NativeDidcommError::TlsUnavailable);
        }
        Ok(certificates)
    }

    pub async fn deliver(
        &self,
        endpoint: &ValidatedDidcommEndpoint,
        encrypted_message: String,
    ) -> DidcommTransportOutcome {
        let Ok(certificates) = self.operator_certificates() else {
            return DidcommTransportOutcome::TlsUnavailable;
        };
        let mut builder = Client::builder()
            .timeout(self.timeout)
            .redirect(Policy::none());
        if let Some(dns_name) = &endpoint.dns_name {
            builder = builder.resolve_to_addrs(dns_name, &endpoint.addresses);
        }
        for certificate in certificates {
            builder = builder.add_root_certificate(certificate);
        }
        let Ok(client) = builder.build() else {
            return if self.tls_ca_file.is_some() {
                DidcommTransportOutcome::TlsUnavailable
            } else {
                DidcommTransportOutcome::Failed
            };
        };
        match client
            .post(endpoint.url.clone())
            .header(reqwest::header::CONTENT_TYPE, DIDCOMM_CONTENT_TYPE)
            .body(encrypted_message)
            .send()
            .await
        {
            Ok(response) if response.status().as_u16() < 400 => DidcommTransportOutcome::Delivered,
            Ok(response) => DidcommTransportOutcome::OutcomeUnknown(
                DidcommTransportFailure::HttpStatus(response.status().as_u16()),
            ),
            Err(_) => DidcommTransportOutcome::OutcomeUnknown(DidcommTransportFailure::Generic),
        }
    }
}

#[async_trait]
impl DidcommTransportPort for DidcommTransport {
    async fn deliver(
        &self,
        endpoint: &ValidatedDidcommEndpoint,
        encrypted_message: String,
    ) -> DidcommTransportOutcome {
        DidcommTransport::deliver(self, endpoint, encrypted_message).await
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DidcommTransportFailure {
    Generic,
    HttpStatus(u16),
}

impl DidcommTransportFailure {
    const GENERIC_PUBLIC_ERROR: &'static str = "DIDComm transport failed";

    pub(crate) fn public_error(self) -> String {
        match self {
            Self::Generic => Self::GENERIC_PUBLIC_ERROR.to_owned(),
            Self::HttpStatus(status) => format!("HTTP {status}"),
        }
    }

    pub(crate) fn from_persisted_error(error: Option<&str>) -> Self {
        let status = error.and_then(|value| {
            let status = value.strip_prefix("HTTP ")?.parse::<u16>().ok()?;
            ((400..=599).contains(&status) && value == format!("HTTP {status}")).then_some(status)
        });
        status.map_or(Self::Generic, Self::HttpStatus)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DidcommTransportOutcome {
    Delivered,
    /// The request was definitely not sent and may be retried.
    Failed,
    /// Operator trust could not be loaded. No HTTP request was attempted.
    TlsUnavailable,
    /// The request may have reached the recipient; automatic retry is unsafe.
    OutcomeUnknown(DidcommTransportFailure),
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum NativeInitiationDidcommDeliveryError {
    #[error("DIDComm delivery is misconfigured")]
    InvalidConfiguration,
    #[error("DIDComm delivery request is invalid")]
    InvalidRequest,
    #[error("issuance transaction was not found")]
    TransactionNotFound,
    #[error("issuance transaction is not retryable for DIDComm delivery")]
    InvalidTransactionState(CredentialTransactionStatus),
    #[error("DIDComm delivery prerequisites are unavailable")]
    DidcommUnavailable,
    /// Closed prerequisite reason; never carries remote bodies or exception text.
    #[error("DIDComm delivery prerequisite failed: {0}")]
    Prerequisite(NativeDidcommError),
    #[error("credential materialization is unavailable")]
    CredentialUnavailable,
    #[error("Open Badges 2.0 is retired; request a newly issued Open Badges 3.0 credential")]
    RetiredOpenBadge,
    #[error("another delivery attempt owns the issuance transaction")]
    ConcurrentDelivery,
    #[error("DIDComm delivery outcome is unknown and requires reconciliation")]
    DeliveryOutcomeUnknown,
    #[error("DIDComm transport failed")]
    TransportFailed,
    #[error("DIDComm post-issuance projection is unavailable")]
    PostIssuanceUnavailable,
    #[error("DIDComm retry state could not be restored")]
    RetryStateUnavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeDidcommDeliveryStatus {
    Delivered,
    DeliveryFailed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NativeInitiationDidcommDeliveryReceipt {
    pub transaction_id: String,
    pub credential_id: String,
    pub holder_did: String,
    pub service_endpoint: String,
    pub didcomm_message_id: String,
    pub status: NativeDidcommDeliveryStatus,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct NativeInitiationDidcommPorts {
    pub repository: Arc<dyn InitiationDidcommRepository>,
    pub issuer_resolver: Arc<dyn IssuerContextResolver>,
    pub builder: Arc<dyn CredentialBuilder>,
    pub lifecycle: Arc<dyn CredentialLifecycle>,
    pub envelope: Arc<dyn DidcommEnvelopePort>,
    pub endpoints: Arc<dyn DidcommEndpointPort>,
    pub transport: Arc<dyn DidcommTransportPort>,
}

impl fmt::Debug for NativeInitiationDidcommPorts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeInitiationDidcommPorts")
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct NativeInitiationDidcommDelivery {
    ports: NativeInitiationDidcommPorts,
    issuer_base_url: Arc<str>,
}

impl fmt::Debug for NativeInitiationDidcommDelivery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeInitiationDidcommDelivery")
            .field("issuer_base_url", &self.issuer_base_url)
            .finish_non_exhaustive()
    }
}

impl NativeInitiationDidcommDelivery {
    pub fn new(
        ports: NativeInitiationDidcommPorts,
        issuer_base_url: &str,
    ) -> Result<Self, NativeInitiationDidcommDeliveryError> {
        let issuer_base_url = issuer_base_url.trim_end_matches('/');
        if issuer_base_url.is_empty() {
            return Err(NativeInitiationDidcommDeliveryError::InvalidConfiguration);
        }
        Ok(Self {
            ports,
            issuer_base_url: Arc::from(issuer_base_url),
        })
    }

    pub async fn deliver_for_organization(
        &self,
        organization_id: &str,
        transaction_id: &str,
        holder_did: &str,
    ) -> Result<NativeInitiationDidcommDeliveryReceipt, NativeInitiationDidcommDeliveryError> {
        let organization_id = organization_id.trim();
        let transaction_id = transaction_id.trim();
        let holder_did = holder_did.trim();
        if organization_id.is_empty()
            || transaction_id.is_empty()
            || !holder_did.starts_with("did:")
            || holder_did.len() <= "did:".len()
        {
            return Err(NativeInitiationDidcommDeliveryError::InvalidRequest);
        }
        let transaction = self
            .ports
            .repository
            .transaction_for_delivery(organization_id, transaction_id)
            .await
            .map_err(|_| NativeInitiationDidcommDeliveryError::CredentialUnavailable)?
            .ok_or(NativeInitiationDidcommDeliveryError::TransactionNotFound)?;
        self.deliver_native(&transaction, holder_did).await
    }

    pub async fn deliver_native(
        &self,
        transaction: &CredentialTransaction,
        holder_did: &str,
    ) -> Result<NativeInitiationDidcommDeliveryReceipt, NativeInitiationDidcommDeliveryError> {
        let transport_outcome = self
            .ports
            .repository
            .claim_transport(&transaction.organization_id, &transaction.id, holder_did)
            .await
            .map_err(|_| NativeInitiationDidcommDeliveryError::CredentialUnavailable)?;
        self.reject_retired_delivery_work(transaction, &transport_outcome)
            .await?;
        match transport_outcome {
            InitiationDidcommTransportClaimOutcome::Claimed(claim) => {
                Self::validate_pending_delivery(transaction, holder_did, claim.pending())?;
                let endpoint = match self
                    .ports
                    .endpoints
                    .validate(&claim.pending().delivery.service_endpoint)
                    .await
                {
                    Ok(endpoint) => endpoint,
                    Err(reason) => {
                        self.ports
                            .repository
                            .mark_transport_unattempted(&claim)
                            .await
                            .map_err(|_| {
                                NativeInitiationDidcommDeliveryError::RetryStateUnavailable
                            })?;
                        return Err(NativeInitiationDidcommDeliveryError::Prerequisite(reason));
                    }
                };
                return self.deliver_claimed(claim, endpoint).await;
            }
            InitiationDidcommTransportClaimOutcome::Transported(pending) => {
                Self::validate_pending_delivery(transaction, holder_did, &pending)?;
                return self.project_transported(*pending).await;
            }
            InitiationDidcommTransportClaimOutcome::Delivered(delivered) => {
                Self::validate_terminal_delivery(transaction, holder_did, &delivered)?;
                return Ok(Self::terminal_receipt(delivered));
            }
            InitiationDidcommTransportClaimOutcome::Busy => {
                return Err(NativeInitiationDidcommDeliveryError::ConcurrentDelivery);
            }
            InitiationDidcommTransportClaimOutcome::OutcomeUnknown(pending, failure) => {
                Self::validate_pending_delivery(transaction, holder_did, &pending)?;
                return Ok(Self::failed_receipt(*pending, failure));
            }
            InitiationDidcommTransportClaimOutcome::BindingMismatch => {
                return Err(NativeInitiationDidcommDeliveryError::InvalidRequest);
            }
            InitiationDidcommTransportClaimOutcome::Absent => {}
        }
        if !matches!(
            transaction.status,
            CredentialTransactionStatus::Pending | CredentialTransactionStatus::Authorized
        ) {
            return Err(
                NativeInitiationDidcommDeliveryError::InvalidTransactionState(transaction.status),
            );
        }
        let policy = didcomm_format_policy(transaction)
            .map_err(|_| NativeInitiationDidcommDeliveryError::CredentialUnavailable)?;
        let recipient = self
            .ports
            .envelope
            .resolve_recipient(holder_did)
            .await
            .map_err(NativeInitiationDidcommDeliveryError::Prerequisite)?;
        let endpoint = self
            .ports
            .endpoints
            .validate(&recipient.endpoint)
            .await
            .map_err(NativeInitiationDidcommDeliveryError::Prerequisite)?;

        let mut prepared_transaction = transaction.clone();
        let initial_issuer = self
            .ports
            .issuer_resolver
            .resolve(&prepared_transaction, &policy.remote_format, false)
            .await
            .map_err(|_| NativeInitiationDidcommDeliveryError::CredentialUnavailable)?;
        validate_bound_issuer(&prepared_transaction, &initial_issuer)
            .map_err(|_| NativeInitiationDidcommDeliveryError::CredentialUnavailable)?;
        apply_issuer_context(&mut prepared_transaction, &initial_issuer);
        let issuer = self
            .ports
            .issuer_resolver
            .resolve(&prepared_transaction, &policy.remote_format, true)
            .await
            .map_err(|_| NativeInitiationDidcommDeliveryError::CredentialUnavailable)?;
        validate_bound_issuer(&prepared_transaction, &issuer)
            .map_err(|_| NativeInitiationDidcommDeliveryError::CredentialUnavailable)?;
        apply_issuer_context(&mut prepared_transaction, &issuer);
        self.ports
            .lifecycle
            .ensure_ready(&prepared_transaction, &issuer)
            .await
            .map_err(|_| NativeInitiationDidcommDeliveryError::CredentialUnavailable)?;
        let prepared_encryption = self
            .ports
            .envelope
            .prepare_encryption(
                &transaction.organization_id,
                &transaction.id,
                &issuer.issuer_did,
                recipient.document,
            )
            .await
            .map_err(NativeInitiationDidcommDeliveryError::Prerequisite)?;

        let credential_id = reserved_credential_id(&prepared_transaction);
        let claim = self
            .ports
            .repository
            .claim_retryably(&prepared_transaction, &credential_id)
            .await
            .map_err(|_| NativeInitiationDidcommDeliveryError::CredentialUnavailable)?
            .ok_or(NativeInitiationDidcommDeliveryError::ConcurrentDelivery)?;
        let issued = match materialize_credential(
            CredentialMaterializationContext {
                builder: self.ports.builder.as_ref(),
                lifecycle: self.ports.lifecycle.as_ref(),
                issuer_base_url: &self.issuer_base_url,
            },
            &claim.transaction,
            &credential_id,
            &policy,
            issuer,
            VerifiedCredentialProof {
                holder_did: holder_did.to_owned(),
                holder_jwk: None,
            },
        )
        .await
        {
            Ok(issued) => issued,
            Err(error) => {
                return self
                    .release_failure(
                        &claim,
                        if error == CredentialIssuanceError::RetiredOpenBadge {
                            NativeInitiationDidcommDeliveryError::RetiredOpenBadge
                        } else {
                            NativeInitiationDidcommDeliveryError::CredentialUnavailable
                        },
                    )
                    .await;
            }
        };
        let packed = match self.ports.envelope.pack_credential(
            &issued.credential,
            &claim.transaction.credential_payload_format,
            &issued.issuer_did,
            holder_did,
            &claim.transaction.id,
            &credential_id,
        ) {
            Ok(packed) => packed,
            Err(_) => {
                return self
                    .release_failure(
                        &claim,
                        NativeInitiationDidcommDeliveryError::DidcommUnavailable,
                    )
                    .await;
            }
        };
        let encrypted = match self
            .ports
            .envelope
            .encrypt_prepared(&packed.plaintext, &prepared_encryption)
            .await
        {
            Ok(encrypted) => encrypted,
            Err(error) => {
                return self
                    .release_failure(
                        &claim,
                        if error == NativeDidcommError::CapabilityUnavailable {
                            NativeInitiationDidcommDeliveryError::Prerequisite(error)
                        } else {
                            NativeInitiationDidcommDeliveryError::DidcommUnavailable
                        },
                    )
                    .await;
            }
        };
        let delivery = StagedInitiationDidcommDelivery {
            holder_did: holder_did.to_owned(),
            service_endpoint: endpoint.as_str().to_owned(),
            message_id: packed.message_id,
            encrypted_message: encrypted,
        };
        if self
            .ports
            .repository
            .stage_delivery(&claim.transaction, &issued, &delivery)
            .await
            .is_err()
        {
            return self
                .release_failure(
                    &claim,
                    NativeInitiationDidcommDeliveryError::CredentialUnavailable,
                )
                .await;
        }
        let transport_outcome = self
            .ports
            .repository
            .claim_transport(
                &claim.transaction.organization_id,
                &claim.transaction.id,
                holder_did,
            )
            .await
            .map_err(|_| NativeInitiationDidcommDeliveryError::RetryStateUnavailable)?;
        self.reject_retired_delivery_work(&claim.transaction, &transport_outcome)
            .await?;
        let transport_claim = match transport_outcome {
            InitiationDidcommTransportClaimOutcome::Claimed(claim) => claim,
            InitiationDidcommTransportClaimOutcome::Busy => {
                return Err(NativeInitiationDidcommDeliveryError::ConcurrentDelivery);
            }
            InitiationDidcommTransportClaimOutcome::OutcomeUnknown(pending, failure) => {
                Self::validate_pending_delivery(&claim.transaction, holder_did, &pending)?;
                return Ok(Self::failed_receipt(*pending, failure));
            }
            InitiationDidcommTransportClaimOutcome::BindingMismatch => {
                return Err(NativeInitiationDidcommDeliveryError::InvalidRequest);
            }
            InitiationDidcommTransportClaimOutcome::Transported(pending) => {
                return self.project_transported(*pending).await;
            }
            InitiationDidcommTransportClaimOutcome::Delivered(delivered) => {
                Self::validate_terminal_delivery(&claim.transaction, holder_did, &delivered)?;
                return Ok(Self::terminal_receipt(delivered));
            }
            InitiationDidcommTransportClaimOutcome::Absent => {
                return Err(NativeInitiationDidcommDeliveryError::RetryStateUnavailable);
            }
        };
        Self::validate_pending_delivery(&claim.transaction, holder_did, transport_claim.pending())?;
        self.deliver_claimed(transport_claim, endpoint).await
    }

    async fn reject_retired_delivery_work(
        &self,
        transaction: &CredentialTransaction,
        outcome: &InitiationDidcommTransportClaimOutcome,
    ) -> Result<(), NativeInitiationDidcommDeliveryError> {
        // Only terminal receipts may be read without activating the credential.
        // Transported recovery still runs lifecycle and mirror work, so it is
        // subject to the same gate as a new issuance or a pending transport.
        let pending = match outcome {
            InitiationDidcommTransportClaimOutcome::Claimed(claim) => Some(claim.pending()),
            InitiationDidcommTransportClaimOutcome::Transported(pending) => Some(pending.as_ref()),
            InitiationDidcommTransportClaimOutcome::Absent => None,
            InitiationDidcommTransportClaimOutcome::Delivered(_)
            | InitiationDidcommTransportClaimOutcome::OutcomeUnknown(_, _)
            | InitiationDidcommTransportClaimOutcome::Busy
            | InitiationDidcommTransportClaimOutcome::BindingMismatch => return Ok(()),
        };
        if reject_retired_open_badge(transaction, None).is_err()
            || pending.is_some_and(|pending| {
                reject_retired_open_badge(
                    &pending.transaction,
                    Some(&pending.credential.credential),
                )
                .is_err()
            })
        {
            if let InitiationDidcommTransportClaimOutcome::Claimed(claim) = outcome {
                self.ports
                    .repository
                    .mark_transport_unattempted(claim)
                    .await
                    .map_err(|_| NativeInitiationDidcommDeliveryError::RetryStateUnavailable)?;
            }
            return Err(NativeInitiationDidcommDeliveryError::RetiredOpenBadge);
        }
        Ok(())
    }

    async fn deliver_claimed(
        &self,
        claim: InitiationDidcommTransportClaim,
        endpoint: ValidatedDidcommEndpoint,
    ) -> Result<NativeInitiationDidcommDeliveryReceipt, NativeInitiationDidcommDeliveryError> {
        match self
            .ports
            .transport
            .deliver(
                &endpoint,
                claim.pending().delivery.encrypted_message.clone(),
            )
            .await
        {
            DidcommTransportOutcome::Delivered => {
                if self
                    .ports
                    .repository
                    .mark_transport_succeeded(&claim)
                    .await
                    .is_err()
                {
                    let _ = self
                        .ports
                        .repository
                        .mark_transport_outcome_unknown(&claim, DidcommTransportFailure::Generic)
                        .await;
                    return Err(NativeInitiationDidcommDeliveryError::DeliveryOutcomeUnknown);
                }
                self.project_transported(claim.into_pending()).await
            }
            outcome @ (DidcommTransportOutcome::Failed
            | DidcommTransportOutcome::TlsUnavailable) => {
                self.ports
                    .repository
                    .mark_transport_unattempted(&claim)
                    .await
                    .map_err(|_| NativeInitiationDidcommDeliveryError::RetryStateUnavailable)?;
                if outcome == DidcommTransportOutcome::TlsUnavailable {
                    Err(NativeInitiationDidcommDeliveryError::Prerequisite(
                        NativeDidcommError::TlsUnavailable,
                    ))
                } else {
                    Ok(Self::failed_receipt(
                        claim.into_pending(),
                        DidcommTransportFailure::Generic,
                    ))
                }
            }
            DidcommTransportOutcome::OutcomeUnknown(failure) => {
                self.ports
                    .repository
                    .mark_transport_outcome_unknown(&claim, failure)
                    .await
                    .map_err(|_| NativeInitiationDidcommDeliveryError::DeliveryOutcomeUnknown)?;
                Ok(Self::failed_receipt(claim.into_pending(), failure))
            }
        }
    }

    async fn project_transported(
        &self,
        pending: PendingInitiationDidcommDelivery,
    ) -> Result<NativeInitiationDidcommDeliveryReceipt, NativeInitiationDidcommDeliveryError> {
        self.ports
            .lifecycle
            .after_didcomm_issued(
                &pending.transaction,
                &pending.credential,
                &pending.delivery.service_endpoint,
                &pending.delivery.message_id,
            )
            .await
            .map_err(|_| NativeInitiationDidcommDeliveryError::PostIssuanceUnavailable)?;
        Ok(Self::delivered_receipt(pending))
    }

    fn failed_receipt(
        pending: PendingInitiationDidcommDelivery,
        failure: DidcommTransportFailure,
    ) -> NativeInitiationDidcommDeliveryReceipt {
        NativeInitiationDidcommDeliveryReceipt {
            transaction_id: pending.transaction.id,
            credential_id: pending.credential.id,
            holder_did: pending.delivery.holder_did,
            service_endpoint: pending.delivery.service_endpoint,
            didcomm_message_id: pending.delivery.message_id,
            status: NativeDidcommDeliveryStatus::DeliveryFailed,
            error: Some(failure.public_error()),
        }
    }

    fn validate_pending_delivery(
        transaction: &CredentialTransaction,
        holder_did: &str,
        pending: &PendingInitiationDidcommDelivery,
    ) -> Result<(), NativeInitiationDidcommDeliveryError> {
        if !pending_delivery_matches_request(
            pending,
            &transaction.organization_id,
            &transaction.id,
            holder_did,
        ) || pending.credential.id != reserved_credential_id(transaction)
        {
            return Err(NativeInitiationDidcommDeliveryError::InvalidRequest);
        }
        Ok(())
    }

    fn delivered_receipt(
        pending: PendingInitiationDidcommDelivery,
    ) -> NativeInitiationDidcommDeliveryReceipt {
        NativeInitiationDidcommDeliveryReceipt {
            transaction_id: pending.transaction.id,
            credential_id: pending.credential.id,
            holder_did: pending.delivery.holder_did,
            service_endpoint: pending.delivery.service_endpoint,
            didcomm_message_id: pending.delivery.message_id,
            status: NativeDidcommDeliveryStatus::Delivered,
            error: None,
        }
    }

    fn terminal_receipt(
        delivered: DeliveredInitiationDidcommDelivery,
    ) -> NativeInitiationDidcommDeliveryReceipt {
        NativeInitiationDidcommDeliveryReceipt {
            transaction_id: delivered.transaction_id,
            credential_id: delivered.credential_id,
            holder_did: delivered.holder_did,
            service_endpoint: delivered.service_endpoint,
            didcomm_message_id: delivered.message_id,
            status: NativeDidcommDeliveryStatus::Delivered,
            error: None,
        }
    }

    fn validate_terminal_delivery(
        transaction: &CredentialTransaction,
        holder_did: &str,
        delivered: &DeliveredInitiationDidcommDelivery,
    ) -> Result<(), NativeInitiationDidcommDeliveryError> {
        let required = [
            delivered.credential_id.as_str(),
            delivered.holder_did.as_str(),
            delivered.service_endpoint.as_str(),
            delivered.message_id.as_str(),
        ];
        if required.iter().any(|value| value.trim().is_empty())
            || delivered.transaction_id != transaction.id
            || delivered.organization_id != transaction.organization_id
            || delivered.credential_id != reserved_credential_id(transaction)
            || delivered.holder_did != holder_did
        {
            return Err(NativeInitiationDidcommDeliveryError::InvalidRequest);
        }
        Ok(())
    }

    async fn release_failure<T>(
        &self,
        claim: &InitiationDidcommClaim,
        error: NativeInitiationDidcommDeliveryError,
    ) -> Result<T, NativeInitiationDidcommDeliveryError> {
        self.ports
            .repository
            .release_retryably(claim)
            .await
            .map_err(|_| NativeInitiationDidcommDeliveryError::RetryStateUnavailable)?;
        Err(error)
    }
}

#[async_trait]
impl InitiationDidcommDelivery for NativeInitiationDidcommDelivery {
    async fn deliver(
        &self,
        transaction: &CredentialTransaction,
        holder_did: &str,
    ) -> Result<InitiationDidcommDeliveryReceipt, InitiationDidcommDeliveryError> {
        self.deliver_native(transaction, holder_did)
            .await
            .map(|receipt| InitiationDidcommDeliveryReceipt {
                service_endpoint: receipt.service_endpoint,
                delivered: receipt.status == NativeDidcommDeliveryStatus::Delivered,
            })
            .map_err(|error| match error {
                NativeInitiationDidcommDeliveryError::Prerequisite(
                    NativeDidcommError::CapabilityUnavailable,
                ) => InitiationDidcommDeliveryError::CapabilityUnavailable,
                _ => InitiationDidcommDeliveryError::Unavailable,
            })
    }
}

enum ActiveEncryptionPolicy {
    Anoncrypt,
    Authcrypt(Option<DidcommKeyReference>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptionPolicyFile {
    version: u64,
    issuers: UniqueStringMap<ConfiguredIssuerPolicy>,
}

enum ConfiguredIssuerPolicy {
    Anoncrypt,
    Authcrypt { sender_key_ref: Option<String> },
}

impl<'de> Deserialize<'de> for ConfiguredIssuerPolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct IssuerPolicyVisitor;

        impl<'de> Visitor<'de> for IssuerPolicyVisitor {
            type Value = ConfiguredIssuerPolicy;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an exact DIDComm issuer encryption policy")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut values = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, serde_json::Value>()? {
                    if values.insert(key.clone(), value).is_some() {
                        return Err(de::Error::custom(format!("duplicate member {key}")));
                    }
                }
                let mode = values.get("mode").and_then(serde_json::Value::as_str);
                match mode {
                    Some("anoncrypt") if values.len() == 1 => Ok(Self::Value::Anoncrypt),
                    Some("authcrypt") if values.len() == 1 => Ok(Self::Value::Authcrypt {
                        sender_key_ref: None,
                    }),
                    Some("authcrypt")
                        if values.len() == 2 && values.contains_key("sender_key_ref") =>
                    {
                        let sender_key_ref = values
                            .remove("sender_key_ref")
                            .and_then(|value| value.as_str().map(str::to_owned))
                            .ok_or_else(|| {
                                de::Error::custom("authcrypt sender key must be a reference string")
                            })?;
                        Ok(Self::Value::Authcrypt {
                            sender_key_ref: Some(sender_key_ref),
                        })
                    }
                    _ => Err(de::Error::custom(
                        "DIDComm encryption policy entry has invalid fields or mode",
                    )),
                }
            }
        }

        deserializer.deserialize_map(IssuerPolicyVisitor)
    }
}

struct UniqueStringMap<T>(BTreeMap<String, T>);

impl<'de, T> Deserialize<'de> for UniqueStringMap<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UniqueMapVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T> Visitor<'de> for UniqueMapVisitor<T>
        where
            T: Deserialize<'de>,
        {
            type Value = UniqueStringMap<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object without duplicate members")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut values = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, T>()? {
                    if values.insert(key.clone(), value).is_some() {
                        return Err(de::Error::custom(format!("duplicate member {key}")));
                    }
                }
                Ok(UniqueStringMap(values))
            }
        }

        deserializer.deserialize_map(UniqueMapVisitor(std::marker::PhantomData))
    }
}

fn load_active_policy(
    policy_file: Option<&Path>,
    issuer_did: &str,
) -> Result<ActiveEncryptionPolicy, NativeDidcommError> {
    let Some(policy_file) = policy_file else {
        return Ok(ActiveEncryptionPolicy::Anoncrypt);
    };
    let file =
        File::open(policy_file).map_err(|_| NativeDidcommError::EncryptionPolicyUnavailable)?;
    let mut encoded = Vec::new();
    let mut bounded: Take<File> = file.take(MAX_POLICY_BYTES + 1);
    bounded
        .read_to_end(&mut encoded)
        .map_err(|_| NativeDidcommError::EncryptionPolicyUnavailable)?;
    if encoded.len() as u64 > MAX_POLICY_BYTES {
        return Err(NativeDidcommError::EncryptionPolicyUnavailable);
    }
    let mut policy: EncryptionPolicyFile = serde_json::from_slice(&encoded)
        .map_err(|_| NativeDidcommError::EncryptionPolicyUnavailable)?;
    if policy.version != 1 || policy.issuers.0.len() > MAX_POLICY_ISSUERS {
        return Err(NativeDidcommError::EncryptionPolicyUnavailable);
    }
    if policy
        .issuers
        .0
        .keys()
        .any(|did| !did.starts_with("did:") || did.chars().count() > MAX_ENDPOINT_LENGTH)
    {
        return Err(NativeDidcommError::EncryptionPolicyUnavailable);
    }
    let mut used_authcrypt_keys = BTreeSet::new();
    let mut active = None;
    for (did, configured) in std::mem::take(&mut policy.issuers.0) {
        let resolved = match configured {
            ConfiguredIssuerPolicy::Anoncrypt => ActiveEncryptionPolicy::Anoncrypt,
            ConfiguredIssuerPolicy::Authcrypt {
                sender_key_ref: None,
            } => ActiveEncryptionPolicy::Authcrypt(None),
            ConfiguredIssuerPolicy::Authcrypt {
                sender_key_ref: Some(sender_key_ref),
            } => {
                let key = DidcommKeyReference::parse(&sender_key_ref)
                    .map_err(|_| NativeDidcommError::EncryptionPolicyUnavailable)?;
                if !used_authcrypt_keys.insert(sender_key_ref) {
                    return Err(NativeDidcommError::EncryptionPolicyUnavailable);
                }
                ActiveEncryptionPolicy::Authcrypt(Some(key))
            }
        };
        if did == issuer_did {
            active = Some(resolved);
        }
    }
    active.ok_or(NativeDidcommError::EncryptionPolicyUnavailable)
}

fn preflight_plaintext(
    issuer_did: &str,
    recipient_document: &DidDocument,
) -> Result<String, NativeDidcommError> {
    if !recipient_document.id.starts_with("did:") {
        return Err(NativeDidcommError::IncompatibleKeyAgreement);
    }
    serde_json::to_string(&json!({
        "id": "urn:uuid:00000000-0000-4000-8000-000000000000",
        "type": "https://didcomm.org/basicmessage/2.0/message",
        "from": issuer_did,
        "to": [recipient_document.id.as_str()],
        "body": {"preflight": true},
    }))
    .map_err(|_| NativeDidcommError::IncompatibleKeyAgreement)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(test)]
    #[path = "initiation_didcomm_renewal_tests.rs"]
    mod renewal_graph;

    #[test]
    fn persisted_transport_failures_accept_only_failed_http_statuses() {
        for status in [400, 502, 599] {
            assert_eq!(
                DidcommTransportFailure::from_persisted_error(Some(&format!("HTTP {status}"))),
                DidcommTransportFailure::HttpStatus(status)
            );
        }
        for corrupt_or_legacy in [
            None,
            Some(""),
            Some("DIDComm transport failed"),
            Some("didcomm_delivery_failed"),
            Some("HTTP 399"),
            Some("HTTP 600"),
            Some("HTTP 0502"),
            Some("HTTP +502"),
            Some("HTTP 502 "),
            Some("HTTP nope"),
            Some(" HTTP 502"),
        ] {
            assert_eq!(
                DidcommTransportFailure::from_persisted_error(corrupt_or_legacy),
                DidcommTransportFailure::Generic
            );
        }
    }

    mod shared_fixtures {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/didcomm_test_fixtures.rs"
        ));
    }
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Mutex,
    };

    use crate::credential::{
        AllocatedCredentialStatus, BuiltCredential, CredentialBuildRequest, CredentialBuilder,
        CredentialLifecycle, IssuerContext,
    };
    use serde_json::{Map, Value};
    use shared_fixtures::{
        document_with_public, holder_with_id, recipient_document, SYNTHETIC_RECIPIENT_MULTIBASE,
        SYNTHETIC_SENDER_X25519_PUBLIC_X,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::Notify,
    };

    fn policy_file_bytes(contents: &[u8]) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "marty-didcomm-policy-{}.json",
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&path, contents).unwrap();
        path
    }

    fn policy_file(contents: &str) -> PathBuf {
        policy_file_bytes(contents.as_bytes())
    }

    fn assert_embedded_key_binding(document: &DidDocument, did: &str, expected_key: [u8; 32]) {
        assert_eq!(document.id, did);
        let methods = document.x25519_key_agreement_methods().unwrap();
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].1, expected_key);
        assert!(methods[0].0.starts_with(&format!("{did}#")));
        assert!(document
            .verification_method
            .iter()
            .all(|method| method.controller == did));
    }

    fn authcrypt_policy_file(issuer_did: &str, key_reference: &str) -> PathBuf {
        policy_file(
            &json!({
                "version": 1,
                "issuers": {(issuer_did): {
                    "mode": "authcrypt",
                    "sender_key_ref": key_reference,
                }},
            })
            .to_string(),
        )
    }

    type Order = Arc<Mutex<Vec<&'static str>>>;

    fn record(order: &Order, stage: &'static str) {
        order.lock().unwrap().push(stage);
    }

    fn transaction() -> CredentialTransaction {
        CredentialTransaction {
            issuer_key_binding: None,
            jwt_vc_profile: None,
            jwt_vc_signing_timing: None,
            issuance_intent: None,

            id: "transaction-1".to_owned(),
            organization_id: "org-a".to_owned(),
            credential_template_id: "template-a".to_owned(),
            revocation_profile_id: Some("profile-a".to_owned()),
            renewal_of_credential_id: None,
            applicant_id: None,
            application_id: None,
            subject_did: None,
            idempotency_key_hash: None,
            idempotency_request_hash: None,
            status: CredentialTransactionStatus::Pending,
            pre_authorized_code: "pre-auth".to_owned(),
            nonce: None,
            claims: Map::from_iter([("given_name".to_owned(), json!("Alice"))]),
            credential_type: Some("EmployeeCredential".to_owned()),
            selective_disclosure_claims: Vec::new(),
            zk_predicate_claims: Vec::new(),
            credential_payload_format: "w3c_vcdm_v2_sd_jwt".to_owned(),
            wallet_configs: Vec::new(),
            validity_days: 365,
            renewable: false,
            renewal_window_days: 30,
            delivery_mode: "wallet_only".to_owned(),
            issuer_profile_id: Some("issuer-profile-a".to_owned()),
            issuer_mode: "org_managed".to_owned(),
            issuer_did: Some("did:example:issuer".to_owned()),
            issuer_algorithm: Some("ES256".to_owned()),
            signing_service_id: None,
            reserved_credential_id: None,
            oid4vci_client_id: None,
            created_at: marty_service_contracts::utc_timestamp::from_unix_parts(1_700_000_000, 0)
                .unwrap(),
            expires_at: marty_service_contracts::utc_timestamp::from_unix_parts(1_700_003_600, 0)
                .unwrap(),
        }
    }

    fn issuer() -> IssuerContext {
        IssuerContext {
            issuer_profile_id: "issuer-profile-a".to_owned(),
            issuer_did: "did:example:issuer".to_owned(),
            signing_service_id: "signing-service-a".to_owned(),
            algorithm: "ES256".to_owned(),
            verification_method_id: Some("did:example:issuer#key-1".to_owned()),
            public_jwk: None,
            certificate_chain: Vec::new(),
            raw_context: json!({}),
        }
    }

    fn issued_credential(
        transaction: &CredentialTransaction,
        credential: &str,
    ) -> IssuedCredential {
        IssuedCredential {
            id: reserved_credential_id(transaction),
            transaction_id: transaction.id.clone(),
            organization_id: transaction.organization_id.clone(),
            credential_template_id: transaction.credential_template_id.clone(),
            applicant_id: transaction.applicant_id.clone(),
            subject_did: transaction.subject_did.clone(),
            issuer_did: "did:example:issuer".to_owned(),
            revocation_profile_id: transaction.revocation_profile_id.clone(),
            renewed_from_credential_id: None,
            status_list_entries: Vec::new(),
            credential: credential.to_owned(),
            credential_hash: "credential-hash".to_owned(),
            issued_at: marty_service_contracts::utc_timestamp::from_unix_parts(1_700_000_000, 0)
                .unwrap(),
            expires_at: marty_service_contracts::utc_timestamp::from_unix_parts(1_731_536_000, 0)
                .unwrap(),
        }
    }

    fn staged_pending_delivery() -> PendingInitiationDidcommDelivery {
        let mut transaction = transaction();
        let credential_id = reserved_credential_id(&transaction);
        transaction.status = CredentialTransactionStatus::Issued;
        transaction.reserved_credential_id = Some(credential_id);
        PendingInitiationDidcommDelivery {
            credential: issued_credential(&transaction, "signed-credential"),
            transaction,
            delivery: StagedInitiationDidcommDelivery {
                holder_did: "did:example:holder".to_owned(),
                service_endpoint: "https://wallet.example/inbox".to_owned(),
                message_id: "message-1".to_owned(),
                encrypted_message: "encrypted-credential".to_owned(),
            },
            transported: false,
        }
    }

    struct HarnessRepository {
        order: Order,
        lookups: AtomicUsize,
        releases: AtomicUsize,
        finalizations: AtomicUsize,
        delivery: Arc<Mutex<Option<InitiationDidcommDeliveryState>>>,
        transport_claim: Mutex<HarnessTransportClaimState>,
        fail_transport_success_once: AtomicBool,
        fail_transport_unattempted: AtomicBool,
        fail_transport_unknown: AtomicBool,
        fail_staging: AtomicBool,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    enum HarnessTransportClaimState {
        Idle,
        Claimed {
            delivery_id: String,
            attempt_id: String,
        },
        Legacy(&'static str),
        OutcomeUnknown(DidcommTransportFailure),
    }

    const HARNESS_DELIVERY_ID: &str = "harness-didcomm-delivery";

    fn harness_claim_state(claim: &InitiationDidcommTransportClaim) -> HarnessTransportClaimState {
        HarnessTransportClaimState::Claimed {
            delivery_id: claim.delivery_id().to_owned(),
            attempt_id: claim.attempt_id().to_owned(),
        }
    }

    impl HarnessRepository {
        fn new(order: Order) -> Self {
            Self {
                order,
                lookups: AtomicUsize::new(0),
                releases: AtomicUsize::new(0),
                finalizations: AtomicUsize::new(0),
                delivery: Arc::new(Mutex::new(None)),
                transport_claim: Mutex::new(HarnessTransportClaimState::Idle),
                fail_transport_success_once: AtomicBool::new(false),
                fail_transport_unattempted: AtomicBool::new(false),
                fail_transport_unknown: AtomicBool::new(false),
                fail_staging: AtomicBool::new(false),
            }
        }
    }

    #[async_trait]
    impl InitiationDidcommRepository for HarnessRepository {
        async fn pending_delivery(
            &self,
            organization_id: &str,
            transaction_id: &str,
        ) -> Result<Option<PendingInitiationDidcommDelivery>, CredentialIssuanceError> {
            self.delivery_state(organization_id, transaction_id)
                .await
                .map(|state| match state {
                    Some(InitiationDidcommDeliveryState::Pending(pending)) => Some(*pending),
                    Some(InitiationDidcommDeliveryState::Delivered(_)) | None => None,
                })
        }

        async fn delivery_state(
            &self,
            _organization_id: &str,
            _transaction_id: &str,
        ) -> Result<Option<InitiationDidcommDeliveryState>, CredentialIssuanceError> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            Ok(self.delivery.lock().unwrap().clone())
        }

        async fn claim_transport(
            &self,
            organization_id: &str,
            transaction_id: &str,
            holder_did: &str,
        ) -> Result<InitiationDidcommTransportClaimOutcome, CredentialIssuanceError> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            let delivery = self.delivery.lock().unwrap().clone();
            let Some(delivery) = delivery else {
                return Ok(InitiationDidcommTransportClaimOutcome::Absent);
            };
            let pending = match delivery {
                InitiationDidcommDeliveryState::Delivered(delivered) => {
                    return Ok(InitiationDidcommTransportClaimOutcome::Delivered(delivered));
                }
                InitiationDidcommDeliveryState::Pending(pending) => pending,
            };
            if !pending_delivery_matches_request(
                &pending,
                organization_id,
                transaction_id,
                holder_did,
            ) {
                return Ok(InitiationDidcommTransportClaimOutcome::BindingMismatch);
            }
            if pending.transported {
                return Ok(InitiationDidcommTransportClaimOutcome::Transported(pending));
            }
            let mut state = self.transport_claim.lock().unwrap();
            match &*state {
                HarnessTransportClaimState::Claimed { .. } => {
                    Ok(InitiationDidcommTransportClaimOutcome::Busy)
                }
                HarnessTransportClaimState::OutcomeUnknown(failure) => Ok(
                    InitiationDidcommTransportClaimOutcome::OutcomeUnknown(pending, *failure),
                ),
                HarnessTransportClaimState::Legacy(_) => {
                    *state = HarnessTransportClaimState::OutcomeUnknown(
                        DidcommTransportFailure::Generic,
                    );
                    Ok(InitiationDidcommTransportClaimOutcome::OutcomeUnknown(
                        pending,
                        DidcommTransportFailure::Generic,
                    ))
                }
                HarnessTransportClaimState::Idle => {
                    let attempt_id = uuid::Uuid::new_v4().to_string();
                    *state = HarnessTransportClaimState::Claimed {
                        delivery_id: HARNESS_DELIVERY_ID.to_owned(),
                        attempt_id: attempt_id.clone(),
                    };
                    Ok(InitiationDidcommTransportClaimOutcome::Claimed(
                        InitiationDidcommTransportClaim::new(
                            *pending,
                            HARNESS_DELIVERY_ID,
                            attempt_id,
                        ),
                    ))
                }
            }
        }

        async fn transaction_for_delivery(
            &self,
            organization_id: &str,
            transaction_id: &str,
        ) -> Result<Option<CredentialTransaction>, CredentialIssuanceError> {
            record(&self.order, "load-transaction");
            let transaction = transaction();
            Ok(
                (transaction.organization_id == organization_id
                    && transaction.id == transaction_id)
                    .then_some(transaction),
            )
        }

        async fn claim_retryably(
            &self,
            transaction: &CredentialTransaction,
            credential_id: &str,
        ) -> Result<Option<InitiationDidcommClaim>, CredentialIssuanceError> {
            record(&self.order, "claim");
            let mut claimed = transaction.clone();
            claimed.status = CredentialTransactionStatus::Signing;
            claimed.reserved_credential_id = Some(credential_id.to_owned());
            Ok(Some(InitiationDidcommClaim {
                transaction: claimed,
                previous_status: transaction.status,
            }))
        }

        async fn release_retryably(
            &self,
            claim: &InitiationDidcommClaim,
        ) -> Result<(), CredentialIssuanceError> {
            record(&self.order, "release");
            assert_eq!(
                claim.transaction.status,
                CredentialTransactionStatus::Signing
            );
            assert!(matches!(
                claim.previous_status,
                CredentialTransactionStatus::Pending | CredentialTransactionStatus::Authorized
            ));
            self.releases.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn finalize_delivered(
            &self,
            transaction: &CredentialTransaction,
            credential: &IssuedCredential,
        ) -> Result<(), CredentialIssuanceError> {
            record(&self.order, "finalize");
            assert_eq!(transaction.status, CredentialTransactionStatus::Signing);
            assert_eq!(
                transaction.reserved_credential_id.as_deref(),
                Some(credential.id.as_str())
            );
            self.finalizations.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn stage_delivery(
            &self,
            transaction: &CredentialTransaction,
            credential: &IssuedCredential,
            delivery: &StagedInitiationDidcommDelivery,
        ) -> Result<(), CredentialIssuanceError> {
            if self.fail_staging.load(Ordering::SeqCst) {
                return Err(CredentialIssuanceError::RepositoryUnavailable);
            }
            self.finalize_delivered(transaction, credential).await?;
            let mut finalized = transaction.clone();
            finalized.status = CredentialTransactionStatus::Issued;
            *self.delivery.lock().unwrap() = Some(InitiationDidcommDeliveryState::Pending(
                Box::new(PendingInitiationDidcommDelivery {
                    transaction: finalized,
                    credential: credential.clone(),
                    delivery: delivery.clone(),
                    transported: false,
                }),
            ));
            *self.transport_claim.lock().unwrap() = HarnessTransportClaimState::Idle;
            Ok(())
        }

        async fn mark_transport_succeeded(
            &self,
            claim: &InitiationDidcommTransportClaim,
        ) -> Result<(), CredentialIssuanceError> {
            if self
                .fail_transport_success_once
                .swap(false, Ordering::SeqCst)
            {
                record(&self.order, "mark-transported-failed");
                return Err(CredentialIssuanceError::RepositoryUnavailable);
            }
            {
                let mut state = self.transport_claim.lock().unwrap();
                if *state != harness_claim_state(claim) {
                    return Err(CredentialIssuanceError::RepositoryUnavailable);
                }
                *state = HarnessTransportClaimState::Idle;
            }
            record(&self.order, "mark-transported");
            let mut delivery = self.delivery.lock().unwrap();
            let Some(InitiationDidcommDeliveryState::Pending(pending)) = delivery.as_mut() else {
                return Err(CredentialIssuanceError::RepositoryUnavailable);
            };
            if pending.transaction.id != claim.pending().transaction.id
                || pending.delivery.message_id != claim.pending().delivery.message_id
            {
                return Err(CredentialIssuanceError::RepositoryUnavailable);
            }
            pending.transported = true;
            Ok(())
        }

        async fn mark_transport_unattempted(
            &self,
            claim: &InitiationDidcommTransportClaim,
        ) -> Result<(), CredentialIssuanceError> {
            if self.fail_transport_unattempted.load(Ordering::SeqCst) {
                return Err(CredentialIssuanceError::RepositoryUnavailable);
            }
            {
                let mut state = self.transport_claim.lock().unwrap();
                if *state != harness_claim_state(claim) {
                    return Err(CredentialIssuanceError::RepositoryUnavailable);
                }
                *state = HarnessTransportClaimState::Idle;
            }
            record(&self.order, "mark-transport-failed");
            let delivery = self.delivery.lock().unwrap();
            let Some(InitiationDidcommDeliveryState::Pending(pending)) = delivery.as_ref() else {
                return Err(CredentialIssuanceError::RepositoryUnavailable);
            };
            if pending.transaction.id != claim.pending().transaction.id
                || pending.delivery.message_id != claim.pending().delivery.message_id
            {
                return Err(CredentialIssuanceError::RepositoryUnavailable);
            }
            Ok(())
        }

        async fn mark_transport_outcome_unknown(
            &self,
            claim: &InitiationDidcommTransportClaim,
            failure: DidcommTransportFailure,
        ) -> Result<(), CredentialIssuanceError> {
            if self.fail_transport_unknown.load(Ordering::SeqCst) {
                return Err(CredentialIssuanceError::RepositoryUnavailable);
            }
            let mut state = self.transport_claim.lock().unwrap();
            if *state != harness_claim_state(claim) {
                return Err(CredentialIssuanceError::RepositoryUnavailable);
            }
            record(&self.order, "mark-transport-unknown");
            *state = HarnessTransportClaimState::OutcomeUnknown(failure);
            Ok(())
        }
    }

    struct HarnessIssuerResolver {
        order: Order,
    }

    #[async_trait]
    impl IssuerContextResolver for HarnessIssuerResolver {
        async fn resolve(
            &self,
            _transaction: &CredentialTransaction,
            _credential_format: &str,
            _force: bool,
        ) -> Result<IssuerContext, CredentialIssuanceError> {
            record(&self.order, "resolve-issuer");
            Ok(issuer())
        }
    }

    struct HarnessBuilder {
        order: Order,
        fail: bool,
    }

    #[async_trait]
    impl CredentialBuilder for HarnessBuilder {
        async fn build(
            &self,
            request: &CredentialBuildRequest,
        ) -> Result<BuiltCredential, CredentialIssuanceError> {
            record(&self.order, "build");
            if self.fail {
                return Err(CredentialIssuanceError::RepositoryUnavailable);
            }
            Ok(BuiltCredential {
                credential_id: request.credential_id.clone(),
                credential: "signed-credential".to_owned(),
            })
        }
    }

    struct HarnessLifecycle {
        order: Order,
        post_issuance_fail: bool,
        delivery: Arc<Mutex<Option<InitiationDidcommDeliveryState>>>,
    }

    #[async_trait]
    impl CredentialLifecycle for HarnessLifecycle {
        async fn ensure_ready(
            &self,
            _transaction: &CredentialTransaction,
            _issuer: &IssuerContext,
        ) -> Result<(), CredentialIssuanceError> {
            record(&self.order, "ensure-ready");
            Ok(())
        }

        async fn allocate_status(
            &self,
            _transaction: &CredentialTransaction,
            _credential_id: &str,
            _credential_format: &str,
        ) -> Result<AllocatedCredentialStatus, CredentialIssuanceError> {
            record(&self.order, "allocate-status");
            Ok(AllocatedCredentialStatus::default())
        }

        async fn after_issued(
            &self,
            _transaction: &CredentialTransaction,
            _credential: &IssuedCredential,
            _response_format: &str,
        ) -> Result<(), CredentialIssuanceError> {
            panic!("OID4VCI lifecycle must not project a DIDComm delivery")
        }

        async fn after_didcomm_issued(
            &self,
            _transaction: &CredentialTransaction,
            _credential: &IssuedCredential,
            service_endpoint: &str,
            message_id: &str,
        ) -> Result<(), CredentialIssuanceError> {
            record(&self.order, "after-didcomm");
            assert_eq!(service_endpoint, "https://wallet.example/inbox");
            assert_eq!(message_id, "message-1");
            if self.post_issuance_fail {
                Err(CredentialIssuanceError::RepositoryUnavailable)
            } else {
                let mut delivery = self.delivery.lock().unwrap();
                let Some(InitiationDidcommDeliveryState::Pending(pending)) = delivery.as_ref()
                else {
                    return Err(CredentialIssuanceError::RepositoryUnavailable);
                };
                *delivery = Some(InitiationDidcommDeliveryState::Delivered(
                    DeliveredInitiationDidcommDelivery {
                        transaction_id: pending.transaction.id.clone(),
                        organization_id: pending.transaction.organization_id.clone(),
                        credential_id: pending.credential.id.clone(),
                        holder_did: pending.delivery.holder_did.clone(),
                        service_endpoint: service_endpoint.to_owned(),
                        message_id: message_id.to_owned(),
                    },
                ));
                Ok(())
            }
        }
    }

    struct HarnessEnvelope {
        order: Order,
        resolve_error: Option<NativeDidcommError>,
        prepare_error: Option<NativeDidcommError>,
        pack_error: Option<NativeDidcommError>,
        encrypt_error: Option<NativeDidcommError>,
    }

    #[async_trait]
    impl DidcommEnvelopePort for HarnessEnvelope {
        async fn resolve_recipient(
            &self,
            _holder_did: &str,
        ) -> Result<ResolvedDidcommRecipient, NativeDidcommError> {
            record(&self.order, "resolve-recipient");
            if let Some(error) = self.resolve_error {
                return Err(error);
            }
            Ok(ResolvedDidcommRecipient {
                document: recipient_document(),
                endpoint: "https://wallet.example/inbox".to_owned(),
            })
        }

        async fn prepare_encryption(
            &self,
            _organization_id: &str,
            _operation_id: &str,
            _issuer_did: &str,
            recipient_document: DidDocument,
        ) -> Result<PreparedDidcommEncryption, NativeDidcommError> {
            record(&self.order, "prepare-encryption");
            if let Some(error) = self.prepare_error {
                return Err(error);
            }
            Ok(PreparedDidcommEncryption {
                issuer_did: "did:example:issuer".to_owned(),
                recipient_document,
                mode: PreparedEncryptionMode::Anoncrypt,
            })
        }

        fn pack_credential(
            &self,
            credential: &str,
            _credential_format: &str,
            _issuer_did: &str,
            _holder_did: &str,
            _transaction_id: &str,
            _credential_id: &str,
        ) -> Result<PackedDidcommCredential, NativeDidcommError> {
            record(&self.order, "pack");
            if let Some(error) = self.pack_error {
                return Err(error);
            }
            assert_eq!(credential, "signed-credential");
            Ok(PackedDidcommCredential {
                plaintext: "packed-credential".to_owned(),
                message_id: "message-1".to_owned(),
            })
        }

        async fn encrypt_prepared(
            &self,
            plaintext: &str,
            _prepared: &PreparedDidcommEncryption,
        ) -> Result<String, NativeDidcommError> {
            record(&self.order, "encrypt");
            if let Some(error) = self.encrypt_error {
                return Err(error);
            }
            assert_eq!(plaintext, "packed-credential");
            Ok("encrypted-credential".to_owned())
        }
    }

    struct HarnessEndpoint {
        order: Order,
        fail: bool,
    }

    #[async_trait]
    impl DidcommEndpointPort for HarnessEndpoint {
        async fn validate(
            &self,
            endpoint: &str,
        ) -> Result<ValidatedDidcommEndpoint, NativeDidcommError> {
            record(&self.order, "validate-endpoint");
            if self.fail {
                return Err(NativeDidcommError::EndpointNotPublic);
            }
            Ok(ValidatedDidcommEndpoint {
                original: endpoint.to_owned(),
                url: Url::parse(endpoint).unwrap(),
                dns_name: Some("wallet.example".to_owned()),
                addresses: vec!["1.1.1.1:443".parse().unwrap()],
            })
        }
    }

    struct HarnessTransport {
        order: Order,
        outcome: DidcommTransportOutcome,
        control: Option<(Arc<Notify>, Arc<Notify>)>,
    }

    #[async_trait]
    impl DidcommTransportPort for HarnessTransport {
        async fn deliver(
            &self,
            _endpoint: &ValidatedDidcommEndpoint,
            encrypted_message: String,
        ) -> DidcommTransportOutcome {
            record(&self.order, "transport");
            assert_eq!(encrypted_message, "encrypted-credential");
            if let Some((entered, release)) = &self.control {
                entered.notify_one();
                release.notified().await;
            }
            self.outcome
        }
    }

    struct HarnessOptions {
        endpoint_fail: bool,
        builder_fail: bool,
        transport_outcome: DidcommTransportOutcome,
        post_issuance_fail: bool,
    }

    fn delivery_harness(
        options: HarnessOptions,
    ) -> (
        NativeInitiationDidcommDelivery,
        Arc<HarnessRepository>,
        Order,
    ) {
        delivery_harness_with_transport_control(options, None)
    }

    fn delivery_harness_with_transport_control(
        options: HarnessOptions,
        transport_control: Option<(Arc<Notify>, Arc<Notify>)>,
    ) -> (
        NativeInitiationDidcommDelivery,
        Arc<HarnessRepository>,
        Order,
    ) {
        let order = Arc::new(Mutex::new(Vec::new()));
        let repository = Arc::new(HarnessRepository::new(order.clone()));
        let delivery = NativeInitiationDidcommDelivery::new(
            NativeInitiationDidcommPorts {
                repository: repository.clone(),
                issuer_resolver: Arc::new(HarnessIssuerResolver {
                    order: order.clone(),
                }),
                builder: Arc::new(HarnessBuilder {
                    order: order.clone(),
                    fail: options.builder_fail,
                }),
                lifecycle: Arc::new(HarnessLifecycle {
                    order: order.clone(),
                    post_issuance_fail: options.post_issuance_fail,
                    delivery: repository.delivery.clone(),
                }),
                envelope: Arc::new(HarnessEnvelope {
                    order: order.clone(),
                    resolve_error: None,
                    prepare_error: None,
                    pack_error: None,
                    encrypt_error: None,
                }),
                endpoints: Arc::new(HarnessEndpoint {
                    order: order.clone(),
                    fail: options.endpoint_fail,
                }),
                transport: Arc::new(HarnessTransport {
                    order: order.clone(),
                    outcome: options.transport_outcome,
                    control: transport_control,
                }),
            },
            "https://issuer.example",
        )
        .unwrap();
        (delivery, repository, order)
    }

    fn automatic_reference() -> Value {
        let reference: Value = serde_json::from_str(include_str!(
            "../../../../contracts/didcomm-automatic-response-python-reference.json"
        ))
        .unwrap();
        assert_eq!(
            reference["schema"],
            "marty.didcomm-automatic-response-python-reference/v1"
        );
        assert_eq!(
            reference["reference"]["source_commit"],
            "9bd2747f040f203188529758ec38f0a5dce5ac5f"
        );
        assert_eq!(
            reference["reference"]["source_blob"],
            "6b3a7fa0e169862e815bcb6bca64b0b21a5adf6a"
        );
        assert_eq!(
            reference["reference"]["setup_blob"],
            "f373c4d1762f916b616e4b83a38101112ec78e85"
        );
        assert_eq!(
            reference["cases"]
                .as_array()
                .unwrap()
                .iter()
                .map(|case| case["case"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "success_holder",
                "missing_holder",
                "preflight_failure",
                "failed_receipt",
                "subject_fallback",
                "holder_precedes_subject",
                "multiple_wallets"
            ]
        );
        reference
    }

    fn automatic_input(
        case: &Value,
    ) -> (
        crate::initiation::InitiationReservation,
        crate::initiation::InitiationRequest,
    ) {
        let mut transaction = transaction();
        transaction.id = case["response"]["id"].as_str().unwrap().into();
        transaction.organization_id = case["response"]["organization_id"].as_str().unwrap().into();
        transaction.credential_template_id = case["response"]["credential_template_id"]
            .as_str()
            .unwrap()
            .into();
        transaction.pre_authorized_code =
            case["response"]["pre_auth_code"].as_str().unwrap().into();
        transaction.expires_at = marty_service_contracts::utc_timestamp::parse(
            case["response"]["expires_at"].as_str().unwrap(),
        )
        .unwrap();
        transaction.wallet_configs = case["wallet_configs"].as_array().unwrap().clone();
        let request = serde_json::from_value(json!({
            "organization_id":transaction.organization_id,
            "credential_template_id":transaction.credential_template_id,
            "issuer_did":"did:web:issuer.example",
            "holder_did":case["request"]["holder_did"],
            "subject_did":case["request"]["subject_did"],
        }))
        .unwrap();
        (
            crate::initiation::InitiationReservation {
                transaction,
                created: true,
            },
            request,
        )
    }

    #[tokio::test]
    async fn automatic_success_projects_real_delivery_completion_without_repeated_send() {
        use crate::initiation_response::InitiationOfferProjector;
        let reference = automatic_reference();
        let success_cases: Vec<_> = reference["cases"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|case| case["response"]["status"] == "issued")
            .collect();
        assert_eq!(
            success_cases
                .iter()
                .map(|case| case["case"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "success_holder",
                "subject_fallback",
                "holder_precedes_subject",
                "multiple_wallets"
            ]
        );
        for case in success_cases {
            let (delivery, repository, order) = delivery_harness(HarnessOptions {
                endpoint_fail: false,
                builder_fail: false,
                transport_outcome: DidcommTransportOutcome::Delivered,
                post_issuance_fail: false,
            });
            let projector =
                InitiationOfferProjector::new("https://issuer.example", Arc::new(delivery))
                    .unwrap();
            let (reservation, request) = automatic_input(case);
            let original = reservation.transaction.clone();
            // The captured offer generator was a controlled port, so compare
            // native real offer bytes to its own unchanged no-wallet projection.
            let mut without_wallets = reservation.clone();
            without_wallets.transaction.wallet_configs.clear();
            let untouched = projector.project(without_wallets, &request).await.unwrap();
            assert!(order.lock().unwrap().is_empty());
            let response = projector
                .project(reservation.clone(), &request)
                .await
                .unwrap();
            let serialized = serde_json::to_value(&response).unwrap();
            for field in [
                "id",
                "organization_id",
                "credential_template_id",
                "status",
                "credential_offer_uris",
                "credential_offer_labels",
                "pre_auth_code",
                "expires_at",
            ] {
                assert_eq!(serialized[field], case["response"][field], "{field}");
            }
            assert_eq!(
                response.credential_offer_uri,
                untouched.credential_offer_uri
            );
            assert_eq!(reservation.transaction, original);
            assert_eq!(original.status, CredentialTransactionStatus::Pending);
            let stored = repository.delivery.lock().unwrap().clone().unwrap();
            let InitiationDidcommDeliveryState::Delivered(delivered) = &stored else {
                panic!("successful automatic offer requires delivered repository state")
            };
            assert_eq!(delivered.transaction_id, original.id);
            assert_eq!(delivered.organization_id, original.organization_id);
            assert_eq!(delivered.credential_id, reserved_credential_id(&original));
            assert_eq!(
                delivered.holder_did,
                case["calls"]["holders"][0].as_str().unwrap()
            );
            assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
            assert_eq!(repository.releases.load(Ordering::SeqCst), 0);
            let first_order = order.lock().unwrap().clone();
            for stage in ["build", "allocate-status", "transport", "after-didcomm"] {
                assert_eq!(
                    first_order.iter().filter(|value| **value == stage).count(),
                    1
                );
            }
            // Python captured two sends for two wallets. This is deliberately
            // NOT a parity assertion: retain native delivered replay/no-resend.
            if case["case"] == "multiple_wallets" {
                assert_eq!(case["calls"]["transport"], 2);
            }
            order.lock().unwrap().clear();
            assert_eq!(
                projector
                    .project(reservation.clone(), &request)
                    .await
                    .unwrap(),
                response
            );
            assert!(order.lock().unwrap().is_empty());
            assert_eq!(*repository.delivery.lock().unwrap(), Some(stored));
            assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
            // A delivered receipt does not authorize rewriting an already
            // noneligible reservation's status. Preserve pre-existing projection
            // behavior while still exercising the real delivered replay branch.
            for (status, expected_status) in [
                (CredentialTransactionStatus::Issued, "issued"),
                (CredentialTransactionStatus::Revoked, "revoked"),
                (CredentialTransactionStatus::Expired, "expired"),
                (CredentialTransactionStatus::Failed, "failed"),
                (CredentialTransactionStatus::Signing, "signing"),
            ] {
                let mut recovered = reservation.clone();
                recovered.transaction.status = status;
                recovered.created = false;
                let mut expected = response.clone();
                expected.status = expected_status.into();
                assert_eq!(
                    projector.project(recovered, &request).await.unwrap(),
                    expected
                );
                assert!(order.lock().unwrap().is_empty());
                assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
                assert_eq!(repository.releases.load(Ordering::SeqCst), 0);
            }
        }
    }

    #[tokio::test]
    async fn automatic_failure_never_promotes_even_when_materialization_is_durable() {
        use crate::initiation_response::InitiationOfferProjector;
        let reference = automatic_reference();
        let success = &reference["cases"][0];
        for failure in [
            "preflight",
            "staging",
            "unattempted",
            "unknown",
            "projection",
        ] {
            let (mut delivery, repository, order) = delivery_harness(HarnessOptions {
                endpoint_fail: false,
                builder_fail: false,
                transport_outcome: match failure {
                    "unattempted" => DidcommTransportOutcome::Failed,
                    "unknown" => {
                        DidcommTransportOutcome::OutcomeUnknown(DidcommTransportFailure::Generic)
                    }
                    _ => DidcommTransportOutcome::Delivered,
                },
                post_issuance_fail: failure == "projection",
            });
            if failure == "preflight" {
                delivery.ports.envelope = Arc::new(HarnessEnvelope {
                    order: order.clone(),
                    resolve_error: None,
                    prepare_error: Some(NativeDidcommError::IncompatibleKeyAgreement),
                    pack_error: None,
                    encrypt_error: None,
                });
            }
            repository
                .fail_staging
                .store(failure == "staging", Ordering::SeqCst);
            let projector =
                InitiationOfferProjector::new("https://issuer.example", Arc::new(delivery))
                    .unwrap();
            let (reservation, request) = automatic_input(success);
            let response = projector
                .project(reservation.clone(), &request)
                .await
                .unwrap();
            assert_eq!(response.status, "pending");
            if matches!(failure, "unattempted" | "unknown") {
                assert_eq!(
                    response.credential_offer_uris["wallet-a"],
                    reference["cases"][3]["response"]["credential_offer_uris"]["wallet-a"]
                );
            } else {
                assert_eq!(
                    response.credential_offer_uris["wallet-a"],
                    format!(
                        "didcomm://pending?transaction_id={}",
                        reservation.transaction.id
                    )
                );
            }
            if failure == "preflight" {
                assert_eq!(response.status, reference["cases"][2]["response"]["status"]);
                assert_eq!(
                    serde_json::to_value(&response.credential_offer_uris).unwrap(),
                    reference["cases"][2]["response"]["credential_offer_uris"]
                );
            }
            if matches!(failure, "unattempted" | "unknown") {
                // Preserve the language-neutral legacy response projection while
                // the durable transport state controls whether retry is safe.
                assert_eq!(
                    serde_json::to_value(&response.credential_offer_uris).unwrap(),
                    reference["cases"][3]["response"]["credential_offer_uris"]
                );
            }
            let first_order = order.lock().unwrap().clone();
            if matches!(failure, "preflight" | "staging") {
                assert_eq!(repository.finalizations.load(Ordering::SeqCst), 0);
                assert!(repository.delivery.lock().unwrap().is_none());
                assert!(!first_order.contains(&"transport"));
                assert_eq!(
                    repository.releases.load(Ordering::SeqCst),
                    usize::from(failure == "staging")
                );
            } else {
                assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
                assert!(matches!(
                    *repository.delivery.lock().unwrap(),
                    Some(InitiationDidcommDeliveryState::Pending(_))
                ));
            }
            if matches!(failure, "unknown" | "projection") {
                order.lock().unwrap().clear();
                assert_eq!(
                    projector.project(reservation, &request).await.unwrap(),
                    response
                );
                let retry_order = order.lock().unwrap();
                assert!(!retry_order.contains(&"transport"));
                assert!(!retry_order.contains(&"build"));
                assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
            }
        }
    }

    #[tokio::test]
    async fn ineligible_states_match_captured_python_without_downstream_effects() {
        let frozen: Value = serde_json::from_str(include_str!(
            "../../../../contracts/didcomm-direct-state-python-reference.json"
        ))
        .unwrap();
        let cases = frozen["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 5);
        for case in cases {
            let (delivery, repository, order) = delivery_harness(HarnessOptions {
                endpoint_fail: false,
                builder_fail: false,
                transport_outcome: DidcommTransportOutcome::Delivered,
                post_issuance_fail: false,
            });
            let mut tx = transaction();
            tx.status =
                CredentialTransactionStatus::try_from(case["state"].as_str().unwrap()).unwrap();
            assert_eq!(
                delivery.deliver_native(&tx, "did:example:holder").await,
                Err(NativeInitiationDidcommDeliveryError::InvalidTransactionState(tx.status))
            );
            assert_eq!(case["delivery_calls"], 0);
            // The existing transport dispatch is read-only when no delivery exists.
            assert_eq!(repository.lookups.load(Ordering::SeqCst), 1);
            assert!(order.lock().unwrap().is_empty());
            assert_eq!(repository.releases.load(Ordering::SeqCst), 0);
            assert_eq!(repository.finalizations.load(Ordering::SeqCst), 0);
            assert!(repository.delivery.lock().unwrap().is_none());
            assert_eq!(
                *repository.transport_claim.lock().unwrap(),
                HarnessTransportClaimState::Idle
            );
        }
    }

    #[tokio::test]
    async fn eligible_states_continue_through_delivery_after_state_parity() {
        for state in [
            CredentialTransactionStatus::Pending,
            CredentialTransactionStatus::Authorized,
        ] {
            let (delivery, repository, order) = delivery_harness(HarnessOptions {
                endpoint_fail: false,
                builder_fail: false,
                transport_outcome: DidcommTransportOutcome::Delivered,
                post_issuance_fail: false,
            });
            let mut tx = transaction();
            tx.status = state;
            assert_eq!(
                delivery
                    .deliver_native(&tx, "did:example:holder")
                    .await
                    .unwrap()
                    .status,
                NativeDidcommDeliveryStatus::Delivered
            );
            assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
            assert_eq!(
                order
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|stage| **stage == "transport")
                    .count(),
                1
            );
        }
    }

    #[tokio::test]
    async fn durable_delivery_dispatch_precedes_ineligible_transaction_state() {
        for state in [
            CredentialTransactionStatus::Issued,
            CredentialTransactionStatus::Signing,
            CredentialTransactionStatus::Failed,
            CredentialTransactionStatus::Expired,
            CredentialTransactionStatus::Revoked,
        ] {
            let (delivery, repository, order) = delivery_harness(HarnessOptions {
                endpoint_fail: false,
                builder_fail: false,
                transport_outcome: DidcommTransportOutcome::Delivered,
                post_issuance_fail: false,
            });
            let mut tx = transaction();
            tx.status = state;
            *repository.delivery.lock().unwrap() = Some(InitiationDidcommDeliveryState::Pending(
                Box::new(staged_pending_delivery()),
            ));
            for claim_state in [
                HarnessTransportClaimState::Claimed {
                    delivery_id: HARNESS_DELIVERY_ID.to_owned(),
                    attempt_id: "existing-attempt".to_owned(),
                },
                HarnessTransportClaimState::OutcomeUnknown(DidcommTransportFailure::Generic),
            ] {
                *repository.transport_claim.lock().unwrap() = claim_state.clone();
                let result = delivery.deliver_native(&tx, "did:example:holder").await;
                if matches!(claim_state, HarnessTransportClaimState::OutcomeUnknown(_)) {
                    assert_eq!(
                        result.unwrap().status,
                        NativeDidcommDeliveryStatus::DeliveryFailed
                    );
                } else {
                    assert_eq!(
                        result,
                        Err(NativeInitiationDidcommDeliveryError::ConcurrentDelivery)
                    );
                }
                assert!(order.lock().unwrap().is_empty());
                assert_eq!(*repository.transport_claim.lock().unwrap(), claim_state);
                let Some(InitiationDidcommDeliveryState::Pending(after)) =
                    repository.delivery.lock().unwrap().clone()
                else {
                    panic!("fenced delivery must remain pending")
                };
                let before = staged_pending_delivery();
                assert_eq!(after.delivery, before.delivery);
                assert_eq!(after.transported, before.transported);
            }
            assert_eq!(
                delivery
                    .deliver_native(&tx, "did:example:another-holder")
                    .await,
                Err(NativeInitiationDidcommDeliveryError::InvalidRequest)
            );
            assert!(order.lock().unwrap().is_empty());

            let mut pending = staged_pending_delivery();
            assert_eq!(
                *repository.transport_claim.lock().unwrap(),
                HarnessTransportClaimState::OutcomeUnknown(DidcommTransportFailure::Generic)
            );
            let Some(InitiationDidcommDeliveryState::Pending(after)) =
                repository.delivery.lock().unwrap().clone()
            else {
                panic!("wrong-holder delivery must remain pending")
            };
            assert_eq!(after.delivery, pending.delivery);
            assert_eq!(after.transported, pending.transported);
            pending.transported = true;
            *repository.delivery.lock().unwrap() =
                Some(InitiationDidcommDeliveryState::Pending(Box::new(pending)));
            let recovered = delivery
                .deliver_native(&tx, "did:example:holder")
                .await
                .unwrap();
            assert_eq!(recovered.status, NativeDidcommDeliveryStatus::Delivered);
            assert_eq!(*order.lock().unwrap(), ["after-didcomm"]);
            order.lock().unwrap().clear();
            assert_eq!(
                delivery
                    .deliver_native(&tx, "did:example:holder")
                    .await
                    .unwrap(),
                recovered
            );
            assert!(order.lock().unwrap().is_empty());
            assert_eq!(repository.finalizations.load(Ordering::SeqCst), 0);
            assert_eq!(repository.releases.load(Ordering::SeqCst), 0);
            assert_eq!(
                delivery
                    .deliver_native(&tx, "did:example:another-holder")
                    .await,
                Err(NativeInitiationDidcommDeliveryError::InvalidRequest)
            );
            assert!(order.lock().unwrap().is_empty());
            assert!(matches!(
                *repository.delivery.lock().unwrap(),
                Some(InitiationDidcommDeliveryState::Delivered(_))
            ));
        }
    }

    #[tokio::test]
    async fn delivery_orders_irreversible_work_after_security_preflight() {
        let (delivery, repository, order) = delivery_harness(HarnessOptions {
            endpoint_fail: false,
            builder_fail: false,
            transport_outcome: DidcommTransportOutcome::Delivered,
            post_issuance_fail: false,
        });
        let receipt = delivery
            .deliver_native(&transaction(), "did:example:holder")
            .await
            .unwrap();

        assert_eq!(receipt.transaction_id, "transaction-1");
        assert_eq!(
            receipt.credential_id,
            reserved_credential_id(&transaction())
        );
        assert_eq!(receipt.holder_did, "did:example:holder");
        assert_eq!(receipt.service_endpoint, "https://wallet.example/inbox");
        assert_eq!(receipt.didcomm_message_id, "message-1");
        assert_eq!(receipt.status, NativeDidcommDeliveryStatus::Delivered);
        assert_eq!(receipt.error, None);
        assert_eq!(repository.releases.load(Ordering::SeqCst), 0);
        assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
        assert_eq!(
            *order.lock().unwrap(),
            [
                "resolve-recipient",
                "validate-endpoint",
                "resolve-issuer",
                "resolve-issuer",
                "ensure-ready",
                "prepare-encryption",
                "claim",
                "allocate-status",
                "build",
                "pack",
                "encrypt",
                "finalize",
                "transport",
                "mark-transported",
                "after-didcomm",
            ]
        );
    }

    #[tokio::test]
    async fn delivered_retry_returns_the_same_receipt_without_repeating_side_effects() {
        let (delivery, repository, order) = delivery_harness(HarnessOptions {
            endpoint_fail: false,
            builder_fail: false,
            transport_outcome: DidcommTransportOutcome::Delivered,
            post_issuance_fail: false,
        });
        let first = delivery
            .deliver_native(&transaction(), "did:example:holder")
            .await
            .unwrap();
        let first_order = order.lock().unwrap().clone();
        assert_eq!(first.status, NativeDidcommDeliveryStatus::Delivered);
        assert_eq!(
            first_order
                .iter()
                .filter(|stage| **stage == "transport")
                .count(),
            1
        );
        assert_eq!(
            first_order
                .iter()
                .filter(|stage| **stage == "after-didcomm")
                .count(),
            1
        );
        assert_eq!(
            first_order
                .iter()
                .filter(|stage| **stage == "build")
                .count(),
            1
        );
        assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);

        order.lock().unwrap().clear();
        let lookups_before_retry = repository.lookups.load(Ordering::SeqCst);
        let second = delivery
            .deliver_native(&transaction(), "did:example:holder")
            .await
            .unwrap();
        assert_eq!(second, first);
        assert_eq!(
            repository.lookups.load(Ordering::SeqCst),
            lookups_before_retry + 1
        );
        assert!(
            order.lock().unwrap().is_empty(),
            "a terminal retry must perform only the unrecorded repository lookup"
        );
        assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);

        let terminal = repository.delivery.lock().unwrap().clone().unwrap();
        let InitiationDidcommDeliveryState::Delivered(terminal) = terminal else {
            panic!("the first delivery must leave terminal state")
        };
        let invalid_terminal_states = [
            (
                "transaction",
                DeliveredInitiationDidcommDelivery {
                    transaction_id: "another-transaction".to_owned(),
                    ..terminal.clone()
                },
            ),
            (
                "organization",
                DeliveredInitiationDidcommDelivery {
                    organization_id: "another-organization".to_owned(),
                    ..terminal.clone()
                },
            ),
            (
                "credential",
                DeliveredInitiationDidcommDelivery {
                    credential_id: "another-credential".to_owned(),
                    ..terminal.clone()
                },
            ),
            (
                "blank credential",
                DeliveredInitiationDidcommDelivery {
                    credential_id: "  ".to_owned(),
                    ..terminal.clone()
                },
            ),
            (
                "blank holder",
                DeliveredInitiationDidcommDelivery {
                    holder_did: "  ".to_owned(),
                    ..terminal.clone()
                },
            ),
            (
                "blank endpoint",
                DeliveredInitiationDidcommDelivery {
                    service_endpoint: "  ".to_owned(),
                    ..terminal.clone()
                },
            ),
            (
                "blank message",
                DeliveredInitiationDidcommDelivery {
                    message_id: "  ".to_owned(),
                    ..terminal.clone()
                },
            ),
        ];
        for (case, invalid) in invalid_terminal_states {
            *repository.delivery.lock().unwrap() =
                Some(InitiationDidcommDeliveryState::Delivered(invalid));
            let lookups_before_mismatch = repository.lookups.load(Ordering::SeqCst);
            assert_eq!(
                delivery
                    .deliver_native(&transaction(), "did:example:holder")
                    .await,
                Err(NativeInitiationDidcommDeliveryError::InvalidRequest),
                "terminal {case} mismatch must fail closed"
            );
            assert_eq!(
                repository.lookups.load(Ordering::SeqCst),
                lookups_before_mismatch + 1
            );
            assert!(order.lock().unwrap().is_empty());
            assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
        }
        *repository.delivery.lock().unwrap() =
            Some(InitiationDidcommDeliveryState::Delivered(terminal));
        assert_eq!(
            delivery
                .deliver_native(&transaction(), "did:example:other-holder")
                .await,
            Err(NativeInitiationDidcommDeliveryError::InvalidRequest)
        );
        assert!(order.lock().unwrap().is_empty());
        assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn didcomm_delivery_state_debug_output_is_stable_and_redacted() {
        let secrets = [
            "did:example:holder-debug-sentinel",
            "https://wallet.example/debug-endpoint-sentinel",
            "message-debug-sentinel",
            "ciphertext-debug-sentinel",
            "signed-credential-debug-sentinel",
            "transaction-debug-sentinel",
            "claim-debug-sentinel",
            "organization-debug-sentinel",
            "pre-authorized-code-debug-sentinel",
            "transport-attempt-debug-sentinel",
            "transport-delivery-id-debug-sentinel",
        ];
        let mut transaction = transaction();
        transaction.id = secrets[5].to_owned();
        transaction.organization_id = secrets[7].to_owned();
        transaction.pre_authorized_code = secrets[8].to_owned();
        transaction.claims = Map::from_iter([("secret_claim".to_owned(), json!(secrets[6]))]);
        let staged = StagedInitiationDidcommDelivery {
            holder_did: secrets[0].to_owned(),
            service_endpoint: secrets[1].to_owned(),
            message_id: secrets[2].to_owned(),
            encrypted_message: secrets[3].to_owned(),
        };
        let delivered = DeliveredInitiationDidcommDelivery {
            transaction_id: secrets[5].to_owned(),
            organization_id: secrets[7].to_owned(),
            credential_id: "credential-debug-sentinel".to_owned(),
            holder_did: secrets[0].to_owned(),
            service_endpoint: secrets[1].to_owned(),
            message_id: secrets[2].to_owned(),
        };
        let pending = PendingInitiationDidcommDelivery {
            credential: issued_credential(&transaction, secrets[4]),
            transaction,
            delivery: staged.clone(),
            transported: true,
        };
        let transport_claim =
            InitiationDidcommTransportClaim::new(pending.clone(), secrets[10], secrets[9]);

        let staged_debug = format!("{staged:?}");
        let pending_debug = format!("{pending:?}");
        let transport_claim_debug = format!("{transport_claim:?}");
        let transport_outcome_debug = format!(
            "{:?}",
            InitiationDidcommTransportClaimOutcome::Claimed(transport_claim)
        );
        let delivered_debug = format!("{delivered:?}");
        let pending_state_debug = format!(
            "{:?}",
            InitiationDidcommDeliveryState::Pending(Box::new(pending.clone()))
        );
        let delivered_state_debug =
            format!("{:?}", InitiationDidcommDeliveryState::Delivered(delivered));
        assert_eq!(staged_debug, "StagedInitiationDidcommDelivery { .. }");
        assert_eq!(
            pending_debug,
            "PendingInitiationDidcommDelivery { transported: true, .. }"
        );
        assert_eq!(delivered_debug, "DeliveredInitiationDidcommDelivery { .. }");
        assert_eq!(
            transport_claim_debug,
            "InitiationDidcommTransportClaim { .. }"
        );
        assert_eq!(
            transport_outcome_debug,
            "InitiationDidcommTransportClaimOutcome::Claimed(..)"
        );
        assert_eq!(
            pending_state_debug,
            "InitiationDidcommDeliveryState::Pending(..)"
        );
        assert_eq!(
            delivered_state_debug,
            "InitiationDidcommDeliveryState::Delivered(..)"
        );
        for secret in secrets {
            assert!(!staged_debug.contains(secret));
            assert!(!pending_debug.contains(secret));
            assert!(!delivered_debug.contains(secret));
            assert!(!transport_claim_debug.contains(secret));
            assert!(!transport_outcome_debug.contains(secret));
            assert!(!pending_state_debug.contains(secret));
            assert!(!delivered_state_debug.contains(secret));
        }
        assert!(!delivered_debug.contains("credential-debug-sentinel"));
        assert!(!pending_state_debug.contains("credential-debug-sentinel"));
        assert!(!delivered_state_debug.contains("credential-debug-sentinel"));
    }

    #[tokio::test]
    async fn direct_delivery_is_exactly_tenant_bound_before_prerequisite_work() {
        let (delivery, repository, order) = delivery_harness(HarnessOptions {
            endpoint_fail: false,
            builder_fail: false,
            transport_outcome: DidcommTransportOutcome::Delivered,
            post_issuance_fail: false,
        });
        assert_eq!(
            delivery
                .deliver_for_organization("org-other", "transaction-1", "did:example:holder")
                .await,
            Err(NativeInitiationDidcommDeliveryError::TransactionNotFound)
        );
        assert_eq!(*order.lock().unwrap(), ["load-transaction"]);
        assert_eq!(repository.releases.load(Ordering::SeqCst), 0);
        assert_eq!(repository.finalizations.load(Ordering::SeqCst), 0);

        order.lock().unwrap().clear();
        assert_eq!(
            delivery
                .deliver_for_organization("org-1", "transaction-1", "https://holder.example")
                .await,
            Err(NativeInitiationDidcommDeliveryError::InvalidRequest)
        );
        assert!(order.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn endpoint_rejection_precedes_issuer_status_and_claim_work() {
        let (delivery, repository, order) = delivery_harness(HarnessOptions {
            endpoint_fail: true,
            builder_fail: false,
            transport_outcome: DidcommTransportOutcome::Delivered,
            post_issuance_fail: false,
        });
        assert_eq!(
            delivery
                .deliver_native(&transaction(), "did:example:holder")
                .await,
            Err(NativeInitiationDidcommDeliveryError::Prerequisite(
                NativeDidcommError::EndpointNotPublic
            ))
        );
        assert_eq!(
            *order.lock().unwrap(),
            ["resolve-recipient", "validate-endpoint"]
        );
        assert_eq!(repository.releases.load(Ordering::SeqCst), 0);
        assert_eq!(repository.finalizations.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn prerequisite_reasons_survive_before_claim_allocation_signing_or_transport() {
        for (reason, resolving) in [
            (NativeDidcommError::MissingEndpoint, true),
            (NativeDidcommError::ResolutionUnavailable, true),
            (NativeDidcommError::MismatchedDocument, true),
            (NativeDidcommError::IncompatibleKeyAgreement, false),
            (NativeDidcommError::EncryptionPolicyUnavailable, false),
            (NativeDidcommError::SenderAuthenticationUnavailable, false),
            (NativeDidcommError::CapabilityUnavailable, false),
        ] {
            let (mut delivery, repository, order) = delivery_harness(HarnessOptions {
                endpoint_fail: false,
                builder_fail: false,
                transport_outcome: DidcommTransportOutcome::Delivered,
                post_issuance_fail: false,
            });
            delivery.ports.envelope = Arc::new(HarnessEnvelope {
                order: order.clone(),
                resolve_error: resolving.then_some(reason),
                prepare_error: (!resolving).then_some(reason),
                pack_error: None,
                encrypt_error: None,
            });
            assert_eq!(
                delivery
                    .deliver_native(&transaction(), "did:example:holder")
                    .await,
                Err(NativeInitiationDidcommDeliveryError::Prerequisite(reason))
            );
            let expected: &[&str] = if resolving {
                &["resolve-recipient"]
            } else {
                &[
                    "resolve-recipient",
                    "validate-endpoint",
                    "resolve-issuer",
                    "resolve-issuer",
                    "ensure-ready",
                    "prepare-encryption",
                ]
            };
            assert_eq!(order.lock().unwrap().as_slice(), expected);
            assert_eq!(repository.releases.load(Ordering::SeqCst), 0);
            assert_eq!(repository.finalizations.load(Ordering::SeqCst), 0);
            assert!(repository.delivery.lock().unwrap().is_none());
            assert_eq!(
                *repository.transport_claim.lock().unwrap(),
                HarnessTransportClaimState::Idle
            );
        }
    }

    #[tokio::test]
    async fn post_preflight_crypto_failures_stay_generic_and_release_before_retry() {
        for packing in [false, true] {
            let (mut delivery, repository, order) = delivery_harness(HarnessOptions {
                endpoint_fail: false,
                builder_fail: false,
                transport_outcome: DidcommTransportOutcome::Delivered,
                post_issuance_fail: false,
            });
            delivery.ports.envelope = Arc::new(HarnessEnvelope {
                order: order.clone(),
                resolve_error: None,
                prepare_error: None,
                pack_error: packing.then_some(NativeDidcommError::PackUnavailable),
                encrypt_error: (!packing)
                    .then_some(NativeDidcommError::SenderAuthenticationUnavailable),
            });
            assert_eq!(
                delivery
                    .deliver_native(&transaction(), "did:example:holder")
                    .await,
                Err(NativeInitiationDidcommDeliveryError::DidcommUnavailable)
            );
            assert_eq!(repository.releases.load(Ordering::SeqCst), 1);
            assert_eq!(repository.finalizations.load(Ordering::SeqCst), 0);
            assert!(repository.delivery.lock().unwrap().is_none());
            let observed = order.lock().unwrap();
            assert_eq!(observed.last(), Some(&"release"));
            assert!(observed.contains(&"claim"));
            assert!(observed.contains(&"build"));
            assert!(!observed.contains(&"transport"));
            assert_eq!(observed.contains(&"encrypt"), !packing);
        }
    }

    #[tokio::test]
    async fn removed_authcrypt_capability_releases_the_claim_without_staging_or_delivery() {
        let (mut delivery, repository, order) = delivery_harness(HarnessOptions {
            endpoint_fail: false,
            builder_fail: false,
            transport_outcome: DidcommTransportOutcome::Delivered,
            post_issuance_fail: false,
        });
        delivery.ports.envelope = Arc::new(HarnessEnvelope {
            order: order.clone(),
            resolve_error: None,
            prepare_error: None,
            pack_error: None,
            encrypt_error: Some(NativeDidcommError::CapabilityUnavailable),
        });
        assert_eq!(
            delivery
                .deliver_native(&transaction(), "did:example:holder")
                .await,
            Err(NativeInitiationDidcommDeliveryError::Prerequisite(
                NativeDidcommError::CapabilityUnavailable
            ))
        );
        assert_eq!(repository.releases.load(Ordering::SeqCst), 1);
        assert_eq!(repository.finalizations.load(Ordering::SeqCst), 0);
        assert!(repository.delivery.lock().unwrap().is_none());
        assert_eq!(order.lock().unwrap().last(), Some(&"release"));
    }

    #[tokio::test]
    async fn claimed_endpoint_failure_preserves_staging_and_releases_only_when_recorded() {
        for release_fails in [false, true] {
            let (delivery, repository, order) = delivery_harness(HarnessOptions {
                endpoint_fail: true,
                builder_fail: false,
                transport_outcome: DidcommTransportOutcome::Delivered,
                post_issuance_fail: false,
            });
            let staged =
                InitiationDidcommDeliveryState::Pending(Box::new(staged_pending_delivery()));
            *repository.delivery.lock().unwrap() = Some(staged.clone());
            repository
                .fail_transport_unattempted
                .store(release_fails, Ordering::SeqCst);
            let expected_error = if release_fails {
                NativeInitiationDidcommDeliveryError::RetryStateUnavailable
            } else {
                NativeInitiationDidcommDeliveryError::Prerequisite(
                    NativeDidcommError::EndpointNotPublic,
                )
            };
            assert_eq!(
                delivery
                    .deliver_native(&transaction(), "did:example:holder")
                    .await,
                Err(expected_error)
            );
            let expected: &[&str] = if release_fails {
                &["validate-endpoint"]
            } else {
                &["validate-endpoint", "mark-transport-failed"]
            };
            assert_eq!(order.lock().unwrap().as_slice(), expected);
            assert_eq!(*repository.delivery.lock().unwrap(), Some(staged));
            assert_eq!(repository.finalizations.load(Ordering::SeqCst), 0);
            let next = repository
                .claim_transport("org-a", "transaction-1", "did:example:holder")
                .await
                .unwrap();
            if release_fails {
                assert!(matches!(next, InitiationDidcommTransportClaimOutcome::Busy));
            } else {
                assert!(matches!(
                    next,
                    InitiationDidcommTransportClaimOutcome::Claimed(_)
                ));
            }
        }
    }

    #[tokio::test]
    async fn materialization_failure_restores_the_retryable_claim() {
        let (delivery, repository, order) = delivery_harness(HarnessOptions {
            endpoint_fail: false,
            builder_fail: true,
            transport_outcome: DidcommTransportOutcome::Delivered,
            post_issuance_fail: false,
        });
        assert_eq!(
            delivery
                .deliver_native(&transaction(), "did:example:holder")
                .await,
            Err(NativeInitiationDidcommDeliveryError::CredentialUnavailable)
        );
        assert_eq!(repository.releases.load(Ordering::SeqCst), 1);
        assert_eq!(repository.finalizations.load(Ordering::SeqCst), 0);
        let order = order.lock().unwrap();
        assert!(order.contains(&"build"));
        assert_eq!(order.last(), Some(&"release"));
    }

    #[tokio::test]
    async fn tls_configuration_failure_requires_a_durable_unattempted_marker() {
        for marker_failure in [false, true] {
            let (delivery, repository, order) = delivery_harness(HarnessOptions {
                endpoint_fail: false,
                builder_fail: false,
                transport_outcome: DidcommTransportOutcome::TlsUnavailable,
                post_issuance_fail: false,
            });
            repository
                .fail_transport_unattempted
                .store(marker_failure, Ordering::SeqCst);
            let tls_error = NativeInitiationDidcommDeliveryError::Prerequisite(
                NativeDidcommError::TlsUnavailable,
            );
            assert_eq!(
                delivery
                    .deliver_native(&transaction(), "did:example:holder")
                    .await,
                Err(if marker_failure {
                    NativeInitiationDidcommDeliveryError::RetryStateUnavailable
                } else {
                    tls_error
                }),
            );
            assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
            assert_eq!(repository.releases.load(Ordering::SeqCst), 0);
            order.lock().unwrap().clear();
            assert_eq!(
                delivery
                    .deliver_native(&transaction(), "did:example:holder")
                    .await,
                Err(if marker_failure {
                    NativeInitiationDidcommDeliveryError::ConcurrentDelivery
                } else {
                    tls_error
                }),
            );
            assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
            assert_eq!(
                order
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|stage| **stage == "transport")
                    .count(),
                usize::from(!marker_failure)
            );
            assert!(!order.lock().unwrap().contains(&"build"));
        }
    }

    #[tokio::test]
    async fn transport_failure_preserves_staged_delivery_and_returns_a_sanitized_receipt() {
        let (delivery, repository, order) = delivery_harness(HarnessOptions {
            endpoint_fail: false,
            builder_fail: false,
            transport_outcome: DidcommTransportOutcome::Failed,
            post_issuance_fail: false,
        });
        let receipt = delivery
            .deliver_native(&transaction(), "did:example:holder")
            .await
            .unwrap();
        assert_eq!(receipt.transaction_id, "transaction-1");
        assert_eq!(
            receipt.credential_id,
            reserved_credential_id(&transaction())
        );
        assert_eq!(receipt.holder_did, "did:example:holder");
        assert_eq!(receipt.service_endpoint, "https://wallet.example/inbox");
        assert_eq!(receipt.didcomm_message_id, "message-1");
        assert_eq!(receipt.status, NativeDidcommDeliveryStatus::DeliveryFailed);
        assert_eq!(receipt.error.as_deref(), Some("DIDComm transport failed"));
        assert_eq!(repository.releases.load(Ordering::SeqCst), 0);
        assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
        {
            let recorded = order.lock().unwrap();
            assert!(recorded.contains(&"transport"));
            assert_eq!(recorded.last(), Some(&"mark-transport-failed"));
        }

        order.lock().unwrap().clear();
        let retry = delivery
            .deliver_native(&transaction(), "did:example:holder")
            .await
            .unwrap();
        assert_eq!(retry.status, NativeDidcommDeliveryStatus::DeliveryFailed);
        assert_eq!(
            *order.lock().unwrap(),
            ["validate-endpoint", "transport", "mark-transport-failed"]
        );
        assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn retired_ob2_new_deliveries_fail_before_prerequisite_work() {
        for document_marker in [false, true] {
            let (delivery, repository, order) = delivery_harness(HarnessOptions {
                endpoint_fail: false,
                builder_fail: false,
                transport_outcome: DidcommTransportOutcome::Delivered,
                post_issuance_fail: false,
            });
            let mut current = transaction();
            if document_marker {
                current.claims.insert(
                    "_credential_document".into(),
                    json!({
                        "@context": "https://w3id.org/openbadges/v2", "type": "Assertion"
                    }),
                );
            } else {
                current.credential_type = Some("OpenBadgeV2".into());
            }
            assert_eq!(
                delivery
                    .deliver_native(&current, "did:example:holder")
                    .await,
                Err(NativeInitiationDidcommDeliveryError::RetiredOpenBadge)
            );
            assert!(order.lock().unwrap().is_empty());
            assert!(repository.delivery.lock().unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn retired_ob2_pending_or_transported_deliveries_cannot_activate_credentials() {
        let legacy = json!({
            "@context": "https://w3id.org/openbadges/v2",
            "type": "Assertion"
        });
        let legacy_jwt = format!(
            "{}.{}.signature",
            URL_SAFE_NO_PAD.encode(json!({"alg": "ES256"}).to_string()),
            URL_SAFE_NO_PAD.encode(json!({"vc": legacy}).to_string())
        );
        for transported in [false, true] {
            for case in [
                "stored_json",
                "stored_jwt",
                "stored_sd_jwt",
                "pending_type",
                "pending_document",
                "current_type",
                "current_document",
            ] {
                let (delivery, repository, order) = delivery_harness(HarnessOptions {
                    endpoint_fail: false,
                    builder_fail: false,
                    transport_outcome: DidcommTransportOutcome::Delivered,
                    post_issuance_fail: false,
                });
                let mut current = transaction();
                let mut pending = staged_pending_delivery();
                pending.transported = transported;
                match case {
                    "stored_json" => pending.credential.credential = legacy.to_string(),
                    "stored_jwt" => pending.credential.credential = legacy_jwt.clone(),
                    "stored_sd_jwt" => pending.credential.credential = format!("{legacy_jwt}~"),
                    "pending_type" => {
                        pending.transaction.credential_type = Some("OpenBadgeV2".into())
                    }
                    "pending_document" => {
                        pending
                            .transaction
                            .claims
                            .insert("_credential_document".into(), legacy.clone());
                    }
                    "current_type" => current.credential_type = Some("OpenBadgeV2".into()),
                    "current_document" => {
                        current
                            .claims
                            .insert("_credential_document".into(), legacy.clone());
                    }
                    _ => unreachable!(),
                }
                let before = InitiationDidcommDeliveryState::Pending(Box::new(pending));
                *repository.delivery.lock().unwrap() = Some(before.clone());
                assert_eq!(
                    delivery
                        .deliver_native(&current, "did:example:holder")
                        .await,
                    Err(NativeInitiationDidcommDeliveryError::RetiredOpenBadge),
                    "{case}; transported={transported}"
                );
                assert!(
                    !order.lock().unwrap().iter().any(|stage| matches!(
                        *stage,
                        "build" | "allocate-status" | "transport" | "after-didcomm"
                    )),
                    "{case}"
                );
                assert_eq!(*repository.delivery.lock().unwrap(), Some(before));
                assert_eq!(
                    *repository.transport_claim.lock().unwrap(),
                    HarnessTransportClaimState::Idle,
                    "rejection must release the claim without rewriting the archived payload"
                );
                assert_eq!(repository.finalizations.load(Ordering::SeqCst), 0);
            }
        }
    }

    #[tokio::test]
    async fn current_ob3_transported_recovery_and_terminal_receipts_do_not_resend() {
        let (delivery, repository, order) = delivery_harness(HarnessOptions {
            endpoint_fail: false,
            builder_fail: false,
            transport_outcome: DidcommTransportOutcome::Delivered,
            post_issuance_fail: false,
        });
        let mut current = transaction();
        current.credential_type = Some("OpenBadgeCredential".into());
        let mut pending = staged_pending_delivery();
        pending.transaction.credential_type = current.credential_type.clone();
        pending.credential.credential = json!({
            "@context": "https://w3id.org/openbadges/v3",
            "type": ["VerifiableCredential", "OpenBadgeCredential"]
        })
        .to_string();
        pending.transported = true;
        *repository.delivery.lock().unwrap() =
            Some(InitiationDidcommDeliveryState::Pending(Box::new(pending)));
        let receipt = delivery
            .deliver_native(&current, "did:example:holder")
            .await
            .unwrap();
        assert_eq!(receipt.status, NativeDidcommDeliveryStatus::Delivered);
        assert_eq!(*order.lock().unwrap(), ["after-didcomm"]);

        // A terminal receipt carries only identifiers and status. Reading it
        // remains safe even if an archived transaction uses a retired label.
        order.lock().unwrap().clear();
        current.credential_type = Some("OpenBadgeV2".into());
        let before = repository.delivery.lock().unwrap().clone();
        assert_eq!(
            delivery
                .deliver_native(&current, "did:example:holder")
                .await
                .unwrap(),
            receipt
        );
        assert!(order.lock().unwrap().is_empty());
        assert_eq!(*repository.delivery.lock().unwrap(), before);
    }

    #[tokio::test]
    async fn transport_claim_serializes_concurrent_pending_retries_before_post() {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let (delivery, repository, order) = delivery_harness_with_transport_control(
            HarnessOptions {
                endpoint_fail: false,
                builder_fail: false,
                transport_outcome: DidcommTransportOutcome::Delivered,
                post_issuance_fail: false,
            },
            Some((entered.clone(), release.clone())),
        );
        *repository.delivery.lock().unwrap() = Some(InitiationDidcommDeliveryState::Pending(
            Box::new(staged_pending_delivery()),
        ));

        let first_delivery = delivery.clone();
        let first = async move {
            first_delivery
                .deliver_native(&transaction(), "did:example:holder")
                .await
        };
        let second = async {
            entered.notified().await;
            let result = delivery
                .deliver_native(&transaction(), "did:example:holder")
                .await;
            release.notify_one();
            result
        };
        let (first, second) = tokio::join!(first, second);

        assert_eq!(
            first.unwrap().status,
            NativeDidcommDeliveryStatus::Delivered
        );
        assert_eq!(
            second,
            Err(NativeInitiationDidcommDeliveryError::ConcurrentDelivery)
        );
        assert_eq!(
            order
                .lock()
                .unwrap()
                .iter()
                .filter(|stage| **stage == "transport")
                .count(),
            1,
            "only the durable claim owner may issue the POST"
        );
    }

    #[tokio::test]
    async fn unmarked_legacy_transport_states_replay_a_failed_receipt_before_post() {
        for legacy_status in ["pending", "failed"] {
            let (delivery, repository, order) = delivery_harness(HarnessOptions {
                endpoint_fail: false,
                builder_fail: false,
                transport_outcome: DidcommTransportOutcome::Delivered,
                post_issuance_fail: false,
            });
            *repository.delivery.lock().unwrap() = Some(InitiationDidcommDeliveryState::Pending(
                Box::new(staged_pending_delivery()),
            ));
            *repository.transport_claim.lock().unwrap() =
                HarnessTransportClaimState::Legacy(legacy_status);

            let receipt = delivery
                .deliver_native(&transaction(), "did:example:holder")
                .await
                .unwrap();
            assert_eq!(
                receipt.status,
                NativeDidcommDeliveryStatus::DeliveryFailed,
                "an unmarked legacy {legacy_status} row must require reconciliation"
            );
            assert_eq!(receipt.error.as_deref(), Some("DIDComm transport failed"));
            assert!(order.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn active_or_ambiguous_attempts_never_trigger_an_automatic_resend() {
        let (delivery, repository, order) = delivery_harness(HarnessOptions {
            endpoint_fail: false,
            builder_fail: false,
            transport_outcome: DidcommTransportOutcome::OutcomeUnknown(
                DidcommTransportFailure::Generic,
            ),
            post_issuance_fail: false,
        });
        *repository.delivery.lock().unwrap() = Some(InitiationDidcommDeliveryState::Pending(
            Box::new(staged_pending_delivery()),
        ));

        let first = delivery
            .deliver_native(&transaction(), "did:example:holder")
            .await
            .unwrap();
        assert_eq!(first.status, NativeDidcommDeliveryStatus::DeliveryFailed);
        assert_eq!(first.error.as_deref(), Some("DIDComm transport failed"));
        assert_eq!(
            *order.lock().unwrap(),
            ["validate-endpoint", "transport", "mark-transport-unknown"]
        );

        order.lock().unwrap().clear();
        let replay = delivery
            .deliver_native(&transaction(), "did:example:holder")
            .await
            .unwrap();
        assert_eq!(replay, first);
        assert!(order.lock().unwrap().is_empty());

        *repository.transport_claim.lock().unwrap() = HarnessTransportClaimState::Idle;
        let claim = repository
            .claim_transport("org-a", "transaction-1", "did:example:holder")
            .await
            .unwrap();
        assert!(matches!(
            claim,
            InitiationDidcommTransportClaimOutcome::Claimed(_)
        ));
        assert_eq!(
            delivery
                .deliver_native(&transaction(), "did:example:holder")
                .await,
            Err(NativeInitiationDidcommDeliveryError::ConcurrentDelivery),
            "an abandoned active lease must block a second POST"
        );
        assert!(order.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn http_failure_status_is_sanitized_and_stable_across_unknown_replay() {
        let (delivery, repository, order) = delivery_harness(HarnessOptions {
            endpoint_fail: false,
            builder_fail: false,
            transport_outcome: DidcommTransportOutcome::OutcomeUnknown(
                DidcommTransportFailure::HttpStatus(502),
            ),
            post_issuance_fail: false,
        });
        *repository.delivery.lock().unwrap() = Some(InitiationDidcommDeliveryState::Pending(
            Box::new(staged_pending_delivery()),
        ));

        let first = delivery
            .deliver_native(&transaction(), "did:example:holder")
            .await
            .unwrap();
        assert_eq!(first.status, NativeDidcommDeliveryStatus::DeliveryFailed);
        assert_eq!(first.error.as_deref(), Some("HTTP 502"));
        assert_eq!(
            *order.lock().unwrap(),
            ["validate-endpoint", "transport", "mark-transport-unknown"]
        );

        order.lock().unwrap().clear();
        let replay = delivery
            .deliver_native(&transaction(), "did:example:holder")
            .await
            .unwrap();
        assert_eq!(replay, first);
        assert!(order.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn ambiguous_transport_never_returns_a_receipt_without_a_durable_unknown_marker() {
        let (delivery, repository, order) = delivery_harness(HarnessOptions {
            endpoint_fail: false,
            builder_fail: false,
            transport_outcome: DidcommTransportOutcome::OutcomeUnknown(
                DidcommTransportFailure::Generic,
            ),
            post_issuance_fail: false,
        });
        *repository.delivery.lock().unwrap() = Some(InitiationDidcommDeliveryState::Pending(
            Box::new(staged_pending_delivery()),
        ));
        repository
            .fail_transport_unknown
            .store(true, Ordering::SeqCst);

        assert_eq!(
            delivery
                .deliver_native(&transaction(), "did:example:holder")
                .await,
            Err(NativeInitiationDidcommDeliveryError::DeliveryOutcomeUnknown)
        );
        assert_eq!(*order.lock().unwrap(), ["validate-endpoint", "transport"]);

        order.lock().unwrap().clear();
        assert_eq!(
            delivery
                .deliver_native(&transaction(), "did:example:holder")
                .await,
            Err(NativeInitiationDidcommDeliveryError::ConcurrentDelivery)
        );
        assert!(order.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn post_attempt_transition_failure_is_reconciled_unknown_without_resend() {
        let (delivery, repository, order) = delivery_harness(HarnessOptions {
            endpoint_fail: false,
            builder_fail: false,
            transport_outcome: DidcommTransportOutcome::Delivered,
            post_issuance_fail: false,
        });
        *repository.delivery.lock().unwrap() = Some(InitiationDidcommDeliveryState::Pending(
            Box::new(staged_pending_delivery()),
        ));
        repository
            .fail_transport_success_once
            .store(true, Ordering::SeqCst);

        assert_eq!(
            delivery
                .deliver_native(&transaction(), "did:example:holder")
                .await,
            Err(NativeInitiationDidcommDeliveryError::DeliveryOutcomeUnknown)
        );
        assert_eq!(
            *order.lock().unwrap(),
            [
                "validate-endpoint",
                "transport",
                "mark-transported-failed",
                "mark-transport-unknown",
            ]
        );

        order.lock().unwrap().clear();
        let replay = delivery
            .deliver_native(&transaction(), "did:example:holder")
            .await
            .unwrap();
        assert_eq!(replay.status, NativeDidcommDeliveryStatus::DeliveryFailed);
        assert!(order.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn claim_fence_and_pending_binding_fail_closed_without_transport() {
        let (delivery, repository, order) = delivery_harness(HarnessOptions {
            endpoint_fail: false,
            builder_fail: false,
            transport_outcome: DidcommTransportOutcome::Delivered,
            post_issuance_fail: false,
        });
        *repository.delivery.lock().unwrap() = Some(InitiationDidcommDeliveryState::Pending(
            Box::new(staged_pending_delivery()),
        ));
        assert_eq!(
            delivery
                .deliver_native(&transaction(), "did:example:other-holder")
                .await,
            Err(NativeInitiationDidcommDeliveryError::InvalidRequest)
        );
        assert!(order.lock().unwrap().is_empty());

        let outcome = repository
            .claim_transport("org-a", "transaction-1", "did:example:holder")
            .await
            .unwrap();
        let InitiationDidcommTransportClaimOutcome::Claimed(claim) = outcome else {
            panic!("the valid binding must acquire the claim")
        };
        let wrong_delivery = InitiationDidcommTransportClaim::new(
            claim.pending().clone(),
            "wrong-delivery-id",
            claim.attempt_id().to_owned(),
        );
        assert!(repository
            .mark_transport_succeeded(&wrong_delivery)
            .await
            .is_err());
        let wrong_token = InitiationDidcommTransportClaim::new(
            claim.pending().clone(),
            claim.delivery_id().to_owned(),
            uuid::Uuid::new_v4().to_string(),
        );
        assert!(repository
            .mark_transport_succeeded(&wrong_token)
            .await
            .is_err());
        assert!(matches!(
            repository
                .claim_transport("org-a", "transaction-1", "did:example:holder")
                .await
                .unwrap(),
            InitiationDidcommTransportClaimOutcome::Busy
        ));
        repository.mark_transport_unattempted(&claim).await.unwrap();
        assert_eq!(
            order
                .lock()
                .unwrap()
                .iter()
                .filter(|stage| **stage == "transport")
                .count(),
            0
        );
    }

    #[tokio::test]
    async fn post_issuance_failure_never_reopens_a_finalized_transaction() {
        let (delivery, repository, order) = delivery_harness(HarnessOptions {
            endpoint_fail: false,
            builder_fail: false,
            transport_outcome: DidcommTransportOutcome::Delivered,
            post_issuance_fail: true,
        });
        assert_eq!(
            delivery
                .deliver_native(&transaction(), "did:example:holder")
                .await,
            Err(NativeInitiationDidcommDeliveryError::PostIssuanceUnavailable)
        );
        assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
        assert_eq!(repository.releases.load(Ordering::SeqCst), 0);
        assert_eq!(order.lock().unwrap().last(), Some(&"after-didcomm"));

        order.lock().unwrap().clear();
        assert_eq!(
            delivery
                .deliver_native(&transaction(), "did:example:holder")
                .await,
            Err(NativeInitiationDidcommDeliveryError::PostIssuanceUnavailable)
        );
        assert_eq!(
            *order.lock().unwrap(),
            ["after-didcomm"],
            "a durable transport marker must prevent a second external send while projection retries"
        );
        assert_eq!(repository.finalizations.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn anoncrypt_preflight_is_frozen_and_reused_for_delivery() {
        let envelope = NativeDidcommEnvelope::new(None, None, None);
        let prepared = envelope
            .prepare_encryption(
                "organization-1",
                "operation-1",
                "did:example:issuer",
                recipient_document(),
            )
            .await
            .unwrap();
        assert_eq!(prepared.mode.name(), "anoncrypt");

        let packed = envelope
            .pack_credential(
                "signed-credential",
                "w3c_vcdm_v2_sd_jwt",
                "did:example:issuer",
                "did:example:holder",
                "transaction-1",
                "credential-1",
            )
            .unwrap();
        let encrypted = envelope
            .encrypt_prepared(&packed.plaintext, &prepared)
            .await
            .unwrap();
        let jwe: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
        assert!(jwe.get("protected").is_some());
        assert!(!packed.message_id.is_empty());
        assert!(!format!("{prepared:?}").contains("did:example:holder"));
        assert!(!format!("{packed:?}").contains("signed-credential"));
    }

    #[tokio::test]
    async fn embedded_key_and_jwk_resolve_without_network_but_require_delivery_endpoints() {
        let (recipient, _) = holder_with_id("did:example:holder");
        let expected_key = recipient.x25519_key_agreement_methods().unwrap()[0].1;
        let public_jwk = json!({
            "kty": "OKP",
            "crv": "X25519",
            "x": URL_SAFE_NO_PAD.encode(expected_key),
        });
        let envelope = NativeDidcommEnvelope::new(None, None, None);
        for (did, source) in [
            (
                format!("did:key:{SYNTHETIC_RECIPIENT_MULTIBASE}"),
                "embedded:did:key",
            ),
            (
                format!("did:jwk:{}", URL_SAFE_NO_PAD.encode(public_jwk.to_string())),
                "embedded:did:jwk",
            ),
        ] {
            let resolved = envelope.resolver.resolve_with_metadata(&did).await.unwrap();
            assert_eq!(resolved.source, source);
            assert_embedded_key_binding(&resolved.document, &did, expected_key);
            assert_eq!(
                envelope.resolve_recipient(&did).await.err(),
                Some(NativeDidcommError::MissingEndpoint),
                "an embedded method without a service must resolve, then fail endpoint selection"
            );
        }
    }

    #[tokio::test]
    async fn embedded_peer2_resolves_inline_service_and_encrypts_without_network() {
        let sender =
            document_with_public("did:web:issuer.example", SYNTHETIC_SENDER_X25519_PUBLIC_X);
        let (recipient, recipient_secret) = holder_with_id("did:example:holder");
        let expected_key = recipient.x25519_key_agreement_methods().unwrap()[0].1;
        let endpoint = "https://wallet.example/inbox";
        // Core's existing full ServiceEntry representation, not a claim that
        // abbreviated peer-DID service encodings or method 0 are qualified.
        let service = json!({
            "id": "#didcomm-1",
            "type": "DIDCommMessaging",
            "serviceEndpoint": endpoint,
        });
        let holder_did = format!(
            "did:peer:2.E{SYNTHETIC_RECIPIENT_MULTIBASE}.S{}",
            URL_SAFE_NO_PAD.encode(service.to_string())
        );
        let envelope = NativeDidcommEnvelope::new(None, None, None);
        let metadata = envelope
            .resolver
            .resolve_with_metadata(&holder_did)
            .await
            .unwrap();
        assert_eq!(metadata.source, "embedded:did:peer");
        assert_eq!(metadata.document.id, holder_did);
        let resolved = envelope.resolve_recipient(&holder_did).await.unwrap();
        assert_eq!(resolved.endpoint, endpoint);
        assert_embedded_key_binding(&resolved.document, &holder_did, expected_key);
        let prepared = envelope
            .prepare_encryption(
                "organization-1",
                "operation-1",
                &sender.id,
                resolved.document,
            )
            .await
            .unwrap();
        let packed = envelope
            .pack_credential(
                "synthetic-peer-credential",
                "w3c_vcdm_v2_sd_jwt",
                &sender.id,
                &holder_did,
                "transaction-peer-1",
                "credential-peer-1",
            )
            .unwrap();
        let encrypted = envelope
            .encrypt_prepared(&packed.plaintext, &prepared)
            .await
            .unwrap();
        let plaintext = shared_fixtures::holder_decrypt_anoncrypt(&encrypted, &recipient_secret);
        assert_eq!(plaintext, packed.plaintext);
        let message: serde_json::Value = serde_json::from_str(&plaintext).unwrap();
        assert_eq!(message["from"], sender.id);
        assert_eq!(message["to"], json!([holder_did]));
        assert_eq!(message["id"], packed.message_id);
    }

    #[tokio::test]
    async fn authcrypt_reference_is_tenant_bound_and_requires_remote_kms() {
        let sender =
            document_with_public("did:web:issuer.example", SYNTHETIC_SENDER_X25519_PUBLIC_X);
        let (recipient, _) = holder_with_id("did:example:holder");
        let reference =
            "didcomm/keys/organization-1/sender/versions/0123456789abcdef0123456789abcdef";
        let policy = authcrypt_policy_file(&sender.id, reference);
        let envelope = NativeDidcommEnvelope::new(None, None, Some(policy.to_str().unwrap()));
        assert!(matches!(
            load_active_policy(Some(&policy), &sender.id),
            Ok(ActiveEncryptionPolicy::Authcrypt(_))
        ));
        assert_eq!(
            envelope
                .prepare_encryption(
                    "other-organization",
                    "operation-1",
                    &sender.id,
                    recipient.clone()
                )
                .await
                .err(),
            Some(NativeDidcommError::SenderAuthenticationUnavailable)
        );
        assert_eq!(
            envelope
                .prepare_encryption("organization-1", "operation-1", &sender.id, recipient)
                .await
                .err(),
            Some(NativeDidcommError::CapabilityUnavailable),
            "missing remote KMS must not downgrade authcrypt to anoncrypt"
        );
        std::fs::remove_file(policy).unwrap();
    }

    #[test]
    fn policy_requires_exact_reference_entries_without_reuse() {
        let issuer = "did:example:issuer";
        let reference =
            "didcomm/keys/organization-1/sender/versions/0123456789abcdef0123456789abcdef";
        let invalid = [
            format!(r#"{{"version":1,"issuers":{{"{issuer}":{{"mode":"anoncrypt","mode":"authcrypt"}}}}}}"#),
            json!({"version":true,"issuers":{(issuer):{"mode":"anoncrypt"}}}).to_string(),
            json!({"version":1,"issuers":{(issuer):{"mode":"authcrypt","sender_key_ref":"didcomm/keys/org/sender/versions/1"}}}).to_string(),
            json!({"version":1,"issuers":{(issuer):{"mode":"anoncrypt","unexpected":true}}}).to_string(),
            json!({"version":1,"issuers":{(issuer):{"mode":"authcrypt","sender_key_ref":reference},"did:example:other":{"mode":"authcrypt","sender_key_ref":reference}}}).to_string(),
        ];
        for encoded in invalid {
            let path = policy_file(&encoded);
            assert_eq!(
                load_active_policy(Some(&path), issuer).err(),
                Some(NativeDidcommError::EncryptionPolicyUnavailable),
                "{encoded}"
            );
            std::fs::remove_file(path).unwrap();
        }
    }

    #[tokio::test]
    async fn provider_neutral_authcrypt_policy_fails_explicitly_without_registered_extension() {
        let issuer = "did:example:issuer";
        let policy =
            policy_file(&json!({"version":1,"issuers":{issuer:{"mode":"authcrypt"}}}).to_string());
        assert!(matches!(
            load_active_policy(Some(&policy), issuer),
            Ok(ActiveEncryptionPolicy::Authcrypt(None))
        ));
        let envelope = NativeDidcommEnvelope::new(None, None, Some(policy.to_str().unwrap()));
        assert_eq!(
            envelope
                .prepare_encryption("org-a", "transaction-a", issuer, recipient_document())
                .await
                .err(),
            Some(NativeDidcommError::CapabilityUnavailable)
        );
        std::fs::remove_file(policy).unwrap();
    }

    #[test]
    fn configured_policy_requires_the_active_issuer() {
        let path =
            policy_file(r#"{"version":1,"issuers":{"did:example:other":{"mode":"anoncrypt"}}}"#);
        assert_eq!(
            load_active_policy(Some(&path), "did:example:issuer").err(),
            Some(NativeDidcommError::EncryptionPolicyUnavailable)
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn policy_size_count_utf8_and_type_boundaries_fail_closed() {
        let active = "did:example:active";

        // Python reads at most 64 KiB plus one byte and accepts trailing JSON
        // whitespace. Exercise the exact byte boundary rather than only a
        // representative oversized document.
        let mut exact_bytes =
            format!(r#"{{"version":1,"issuers":{{"{active}":{{"mode":"anoncrypt"}}}}}}"#)
                .into_bytes();
        exact_bytes.resize(MAX_POLICY_BYTES as usize, b' ');
        let path = policy_file_bytes(&exact_bytes);
        assert!(matches!(
            load_active_policy(Some(&path), active),
            Ok(ActiveEncryptionPolicy::Anoncrypt)
        ));
        std::fs::remove_file(path).unwrap();

        exact_bytes.push(b' ');
        let path = policy_file_bytes(&exact_bytes);
        assert_eq!(
            load_active_policy(Some(&path), active).err(),
            Some(NativeDidcommError::EncryptionPolicyUnavailable)
        );
        std::fs::remove_file(path).unwrap();

        let mut issuers = serde_json::Map::new();
        issuers.insert(active.to_owned(), json!({"mode":"anoncrypt"}));
        for index in 1..MAX_POLICY_ISSUERS {
            issuers.insert(format!("did:{index}"), json!({"mode":"anoncrypt"}));
        }
        let encoded = json!({"version":1,"issuers":issuers}).to_string();
        assert!(encoded.len() < MAX_POLICY_BYTES as usize);
        let path = policy_file(&encoded);
        assert!(matches!(
            load_active_policy(Some(&path), active),
            Ok(ActiveEncryptionPolicy::Anoncrypt)
        ));
        std::fs::remove_file(path).unwrap();

        let mut too_many: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        too_many["issuers"]
            .as_object_mut()
            .unwrap()
            .insert("did:overflow".to_owned(), json!({"mode":"anoncrypt"}));
        let encoded = too_many.to_string();
        assert!(encoded.len() < MAX_POLICY_BYTES as usize);
        let path = policy_file(&encoded);
        assert_eq!(
            load_active_policy(Some(&path), active).err(),
            Some(NativeDidcommError::EncryptionPolicyUnavailable)
        );
        std::fs::remove_file(path).unwrap();

        for invalid in [
            br#"{"version":1.0,"issuers":{"did:example:active":{"mode":"anoncrypt"}}}"#.as_slice(),
            br#"{"version":1,"issuers":[]}"#.as_slice(),
            br#"{"version":1,"issuers":{"did:example:active":null}}"#.as_slice(),
            br#"{"version":1,"version":1,"issuers":{"did:example:active":{"mode":"anoncrypt"}}}"#.as_slice(),
            br#"{"version":1,"issuers":{"did:example:active":{"mode":"anoncrypt"},"did:example:active":{"mode":"anoncrypt"}}}"#.as_slice(),
            &[0xff, 0xfe, 0xfd],
        ] {
            let path = policy_file_bytes(invalid);
            assert_eq!(
                load_active_policy(Some(&path), active).err(),
                Some(NativeDidcommError::EncryptionPolicyUnavailable)
            );
            std::fs::remove_file(path).unwrap();
        }
    }

    #[tokio::test]
    async fn endpoint_validation_requires_https_and_public_dns_by_default() {
        let public_only = DidcommEndpointValidator::new(false);
        assert_eq!(
            public_only.validate("http://127.0.0.1/inbox").await.err(),
            Some(NativeDidcommError::HttpsRequired)
        );
        assert_eq!(
            public_only
                .validate("https://user:secret@wallet.example/inbox")
                .await
                .err(),
            Some(NativeDidcommError::InvalidEndpoint)
        );
        assert_eq!(
            public_only.validate("https://127.0.0.1/inbox").await.err(),
            Some(NativeDidcommError::EndpointNotPublic)
        );

        let private_allowed = DidcommEndpointValidator::new(true);
        let endpoint = private_allowed
            .validate("https://127.0.0.1:18444/inbox")
            .await
            .unwrap();
        assert_eq!(endpoint.as_str(), "https://127.0.0.1:18444/inbox");
        assert!(!format!("{endpoint:?}").contains("127.0.0.1"));
    }

    #[tokio::test]
    async fn endpoint_validation_handles_ipv6_literals_without_dns() {
        let private_allowed = DidcommEndpointValidator::new(true);
        let loopback = private_allowed
            .validate("https://[::1]:18444/inbox")
            .await
            .unwrap();
        assert_eq!(loopback.as_str(), "https://[::1]:18444/inbox");
        assert_eq!(loopback.dns_name, None);
        assert_eq!(loopback.addresses, ["[::1]:18444".parse().unwrap()]);
        assert!(!format!("{loopback:?}").contains("::1"));

        let public_only = DidcommEndpointValidator::new(false);
        let global = public_only
            .validate("https://[2606:4700:4700::1111]:18444/inbox")
            .await
            .unwrap();
        assert_eq!(global.dns_name, None);
        assert_eq!(
            global.addresses,
            ["[2606:4700:4700::1111]:18444".parse().unwrap()]
        );
        assert_eq!(
            public_only
                .validate("https://[::1]:18444/inbox")
                .await
                .err(),
            Some(NativeDidcommError::EndpointNotPublic)
        );
    }

    #[tokio::test]
    async fn endpoint_length_matches_the_frozen_unicode_character_boundary() {
        let contract: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../contracts/gateway-didcomm-delivery-behavior.json"
        ))
        .unwrap();
        assert_eq!(
            contract["recipient_endpoint"]["length_unit"],
            "unicode_scalar_values"
        );
        assert_eq!(
            contract["recipient_endpoint"]["literal_addresses"],
            "validated_without_dns"
        );
        let maximum = contract["recipient_endpoint"]["maximum_characters"]
            .as_u64()
            .unwrap() as usize;
        assert_eq!(maximum, MAX_ENDPOINT_LENGTH);

        let prefix = "https://127.0.0.1/";
        let at_limit = format!("{prefix}{}", "é".repeat(maximum - prefix.chars().count()));
        assert_eq!(at_limit.chars().count(), maximum);
        assert!(at_limit.len() > maximum, "fixture must distinguish bytes");
        assert!(DidcommEndpointValidator::new(true)
            .validate(&at_limit)
            .await
            .is_ok());

        let over_limit = format!("{at_limit}é");
        assert_eq!(
            DidcommEndpointValidator::new(true)
                .validate(&over_limit)
                .await
                .err(),
            Some(NativeDidcommError::InvalidEndpoint)
        );
    }

    #[test]
    fn transport_defers_operator_trust_loading_without_exposing_its_path() {
        assert!(DidcommTransport::new(None).is_ok());
        assert!(DidcommTransport::new(Some("  "))
            .unwrap()
            .tls_ca_file
            .is_none());
        let transport =
            DidcommTransport::new(Some("missing-didcomm-ca-private-sentinel.pem")).unwrap();
        assert!(!format!("{transport:?}").contains("private-sentinel"));
        assert_eq!(
            transport.operator_certificates().err(),
            Some(NativeDidcommError::TlsUnavailable)
        );
    }

    #[tokio::test]
    async fn concrete_transport_preserves_legacy_redirect_and_http_failure_semantics() {
        for (status_line, expected) in [
            ("302 Found", DidcommTransportOutcome::Delivered),
            (
                "503 Service Unavailable",
                DidcommTransportOutcome::OutcomeUnknown(DidcommTransportFailure::HttpStatus(503)),
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let response = format!(
                "HTTP/1.1 {status_line}\r\nlocation: http://127.0.0.1/ignored\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0_u8; 2_048];
                assert!(stream.read(&mut request).await.unwrap() > 0);
                stream.write_all(response.as_bytes()).await.unwrap();
            });
            let endpoint = ValidatedDidcommEndpoint {
                original: format!("http://{address}/didcomm"),
                url: Url::parse(&format!("http://{address}/didcomm")).unwrap(),
                dns_name: None,
                addresses: vec![address],
            };
            let transport = DidcommTransport::with_timeout(None, Duration::from_secs(5)).unwrap();

            assert_eq!(
                transport
                    .deliver(&endpoint, "encrypted-message".to_owned())
                    .await,
                expected
            );
            server.await.unwrap();
        }
    }
}
