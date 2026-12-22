use std::sync::Arc;

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use mmf_security::constant_time_secret_eq;
use rand::RngCore;
use serde_json::{json, Map, Value};
use sqlx::{postgres::PgRow, Executor, PgPool, Postgres, Row, Transaction};
use time::OffsetDateTime;
use tracing::error;
use uuid::Uuid;

use crate::oid4vci_authorization::{authorization_transaction_id, Oid4vciAuthorizationRepository};
use crate::oid4vci_authorization_postgres::PostgresOid4vciAuthorizationRepository;
use crate::{
    credential::{
        reserved_credential_id, same_signing_target, CredentialAccessTokenGrant,
        CredentialAuthorizationSession, CredentialIssuanceError, CredentialRepository,
        CredentialSigningAuthorization, CredentialTransaction, CredentialTransactionStatus,
        ExistingCredential, IssuedCredential,
    },
    credential_lifecycle::delivery_record_id,
    credential_renewal::{RenewalRepository, RenewalRepositoryError, RenewalSource},
    initiation::{
        IdempotencyBinding, InitiationRepository, InitiationRepositoryError, InitiationReservation,
    },
    initiation_didcomm::{
        DeliveredInitiationDidcommDelivery, DidcommTransportFailure, InitiationDidcommClaim,
        InitiationDidcommDeliveryState, InitiationDidcommRepository,
        InitiationDidcommTransportClaim, InitiationDidcommTransportClaimOutcome,
        PendingInitiationDidcommDelivery, StagedInitiationDidcommDelivery,
        DIDCOMM_TRANSPORT_CLAIM_LEASE_SECONDS, DIDCOMM_TRANSPORT_READY_STATUS,
        DIDCOMM_TRANSPORT_RETRYABLE_STATUS,
    },
    token_postgres::hash_access_token,
};

macro_rules! transaction_columns {
    () => {
        "id, organization_id, credential_template_id, revocation_profile_id,
     renewal_of_credential_id, applicant_id, application_id, subject_did,
     idempotency_key_hash, idempotency_request_hash, status,
     pre_auth_code, c_nonce, claims, credential_type, selective_disclosure_claims,
     zk_predicate_claims, credential_payload_format, wallet_configs, validity_days,
     renewable, renewal_window_days, delivery_mode, issuer_profile_id,
     issuer_mode, issuer_did_override, issuer_algorithm, signing_service_id,
     reserved_credential_id, oid4vci_client_id, created_at, expires_at, jwt_vc_profile, jwt_vc_signing_timing, issuance_intent, issuer_key_binding"
    };
}

macro_rules! transaction_query {
    ($condition:literal) => {
        concat!(
            "SELECT ",
            transaction_columns!(),
            " FROM issuance_service.issuance_transactions WHERE ",
            $condition
        )
    };
}

const BIND_RENEWAL_RESERVATION: &str = concat!(
    "UPDATE issuance_service.issuance_transactions AS candidate
     SET renewal_of_credential_id = $3, application_id = $4
     WHERE id = $1 AND organization_id = $2
       AND ((renewal_of_credential_id = $3 AND application_id IS NOT DISTINCT FROM $4)
            OR (renewal_of_credential_id IS NULL AND application_id IS NULL
                AND status = 'pending' AND reserved_credential_id IS NULL
                AND NOT EXISTS (
                    SELECT 1 FROM issuance_service.issued_credentials issued
                    WHERE issued.transaction_id = candidate.id)
                AND NOT EXISTS (
                    SELECT 1 FROM issuance_service.credential_delivery_records delivery
                    WHERE delivery.transaction_id = candidate.id)))
       AND idempotency_key_hash IS NOT DISTINCT FROM $5
       AND idempotency_request_hash IS NOT DISTINCT FROM $6
     RETURNING ",
    transaction_columns!()
);

const TRANSACTION_BY_ACCESS_TOKEN: &str =
    transaction_query!("access_token = $1 AND access_token_expires_at > clock_timestamp()");
const BIND_AUTHORIZATION_TRANSACTION: &str = concat!(
    "UPDATE issuance_service.issuance_transactions
     SET oid4vci_client_id = COALESCE(oid4vci_client_id, $3),
         access_token = $5,
         access_token_expires_at = $6,
         claims = CASE
             WHEN $4::text IS NULL THEN claims::jsonb
             ELSE jsonb_set(COALESCE(claims::jsonb, '{}'::jsonb),
                            '{_dpop_jkt}', to_jsonb($4::text), true)
         END,
         status = CASE WHEN status = 'pending' THEN 'authorized' ELSE status END
     WHERE pre_auth_code = $1
       AND organization_id = $2
       AND (oid4vci_client_id IS NULL OR oid4vci_client_id = $3)
       AND ((access_token IS NULL AND access_token_expires_at IS NULL)
            OR (access_token = $5 AND access_token_expires_at = $6))
       AND ((claims::jsonb ->> '_dpop_jkt') IS NULL
            OR (claims::jsonb ->> '_dpop_jkt') = $4)
     RETURNING ",
    transaction_columns!()
);
const TRANSACTION_BY_PRE_AUTH_CODE: &str = transaction_query!("pre_auth_code = $1");
const TRANSACTION_BY_ID: &str = transaction_query!("id = $1");
const TRANSACTION_BY_AUTHORIZATION_SESSION: &str = transaction_query!(
    "id = $1
     AND organization_id = $2
     AND oid4vci_client_id = $3
     AND access_token = $4
     AND access_token_expires_at = $5
     AND (claims::jsonb ->> '_dpop_jkt') IS NOT DISTINCT FROM $6
     AND credential_type = $7"
);
const TRANSACTION_BY_ID_AND_ORGANIZATION: &str =
    transaction_query!("id = $1 AND organization_id = $2");
const TRANSACTION_BY_ID_AND_ORGANIZATION_FOR_UPDATE: &str = concat!(
    "SELECT ",
    transaction_columns!(),
    " FROM issuance_service.issuance_transactions
      WHERE id = $1 AND organization_id = $2 FOR UPDATE"
);
const TRANSACTION_BY_IDEMPOTENCY: &str =
    transaction_query!("organization_id = $1 AND idempotency_key_hash = $2");
const TRANSACTION_BY_IDEMPOTENCY_FOR_UPDATE: &str = concat!(
    "SELECT ",
    transaction_columns!(),
    " FROM issuance_service.issuance_transactions
      WHERE organization_id = $1 AND idempotency_key_hash = $2 FOR UPDATE"
);
const REFRESH_PENDING_APPLICATION_OFFER: &str = concat!(
    "UPDATE issuance_service.issuance_transactions
     SET delivery_mode = $3, revocation_profile_id = $4,
         issuer_profile_id = $5, issuer_mode = $6, issuer_did_override = $7,
         issuer_algorithm = $8, signing_service_id = $9
     WHERE id = $1 AND organization_id = $2 AND application_id = $10
       AND status = 'pending'
       AND (issuer_key_binding IS NULL OR (issuer_key_binding = $11
            AND issuer_profile_id IS NOT DISTINCT FROM $5
            AND issuer_did_override IS NOT DISTINCT FROM $7
            AND issuer_algorithm IS NOT DISTINCT FROM $8
            AND signing_service_id IS NOT DISTINCT FROM $9))
     RETURNING ",
    transaction_columns!()
);
// The same fresh-clock gate protects a new signing claim and recovery after a
// concurrent winner. The caller already holds the transaction and linked session
// rows, so neither expiry nor token collisions may be checked only before a wait.
macro_rules! signing_authority_predicate {
    () => {
        "id = $1 AND organization_id = $2
         AND access_token = $3 AND access_token_expires_at > clock_timestamp()
         AND expires_at > clock_timestamp()
         AND NOT EXISTS (
             SELECT 1 FROM issuance_service.issuance_transactions AS other
             WHERE other.access_token = $3 AND other.id <> $1
               AND other.access_token_expires_at > clock_timestamp())
         AND NOT EXISTS (
             SELECT 1 FROM issuance_service.authorization_sessions AS other
             WHERE other.access_token = $3
               AND other.access_token_expires_at > clock_timestamp()
               AND ($4::text IS NULL OR other.id <> $4))
         AND ($4::text IS NULL OR EXISTS (
             SELECT 1 FROM issuance_service.authorization_sessions AS session
             WHERE session.id = $4 AND session.access_token = $3
               AND session.access_token_expires_at > clock_timestamp()))"
    };
}
const SIGNING_AUTHORITY_IS_LIVE: &str = concat!(
    "SELECT EXISTS (SELECT 1 FROM issuance_service.issuance_transactions WHERE ",
    signing_authority_predicate!(),
    ")"
);
const CLAIM_FOR_SIGNING: &str = concat!(
    "UPDATE issuance_service.issuance_transactions
     SET status = 'signing', reserved_credential_id = $5, credential_type = $6,
         issuer_profile_id = $7, issuer_mode = $8, issuer_did_override = $9,
         issuer_algorithm = $10, signing_service_id = $11, jwt_vc_signing_timing = $12
     WHERE status = 'authorized' AND ",
    signing_authority_predicate!(),
    " RETURNING ",
    transaction_columns!()
);

const CLAIM_FOR_DIDCOMM: &str = concat!(
    "UPDATE issuance_service.issuance_transactions
     SET status = 'signing', reserved_credential_id = $2, credential_type = $3,
         issuer_profile_id = $4, issuer_mode = $5, issuer_did_override = $6,
         issuer_algorithm = $7, signing_service_id = $8
     WHERE id = $1 AND organization_id = $9 AND status = $10
       AND issuer_key_binding IS NOT DISTINCT FROM $11
       AND (issuer_key_binding IS NULL OR (issuer_profile_id IS NOT DISTINCT FROM $4
            AND issuer_did_override IS NOT DISTINCT FROM $6
            AND issuer_algorithm IS NOT DISTINCT FROM $7
            AND signing_service_id IS NOT DISTINCT FROM $8))
     RETURNING ",
    transaction_columns!()
);

const RESERVE_INITIATION: &str = concat!(
    "INSERT INTO issuance_service.issuance_transactions
         (id, organization_id, credential_template_id, revocation_profile_id,
          renewal_of_credential_id, applicant_id, application_id, subject_did,
          idempotency_key_hash, idempotency_request_hash, status, pre_auth_code,
          c_nonce, claims, credential_type, selective_disclosure_claims,
          zk_predicate_claims, credential_payload_format, wallet_configs,
          validity_days, renewable, renewal_window_days, delivery_mode,
          issuer_profile_id, issuer_mode, issuer_did_override, issuer_algorithm,
          signing_service_id, reserved_credential_id, oid4vci_client_id,
          created_at, expires_at, jwt_vc_profile, jwt_vc_signing_timing, issuance_intent, issuer_key_binding)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
             $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25,
             $26, $27, $28, $29, $30, $31, $32, $33, $34, $35, $36)
     ON CONFLICT (organization_id, idempotency_key_hash) DO NOTHING
     RETURNING ",
    transaction_columns!()
);

pub(crate) fn transaction_contains_private_material(transaction: &CredentialTransaction) -> bool {
    marty_key_material_policy::contains_private_key_map(&transaction.claims)
        || marty_key_material_policy::contains_private_key(&json!(
            transaction.selective_disclosure_claims
        ))
        || marty_key_material_policy::contains_private_key(&json!(transaction.zk_predicate_claims))
        || transaction
            .wallet_configs
            .iter()
            .any(marty_key_material_policy::contains_private_key)
}

/// Insert the canonical issuance-transaction shape through either a pool or an
/// existing database transaction. Application approval uses the latter so the
/// application lifecycle transition and transaction reservation commit as one
/// write set.
pub(crate) async fn insert_issuance_transaction<'executor, E>(
    executor: E,
    transaction: &CredentialTransaction,
) -> Result<Option<CredentialTransaction>, CredentialIssuanceError>
where
    E: Executor<'executor, Database = Postgres>,
{
    transaction.validate_jwt_vc_profile()?;
    if transaction_contains_private_material(transaction) {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    let validity_days = i32::try_from(transaction.validity_days)
        .map_err(|_| CredentialIssuanceError::RepositoryUnavailable)?;
    let renewal_window_days = i32::try_from(transaction.renewal_window_days)
        .map_err(|_| CredentialIssuanceError::RepositoryUnavailable)?;
    sqlx::query(RESERVE_INITIATION)
        .bind(&transaction.id)
        .bind(&transaction.organization_id)
        .bind(&transaction.credential_template_id)
        .bind(&transaction.revocation_profile_id)
        .bind(&transaction.renewal_of_credential_id)
        .bind(&transaction.applicant_id)
        .bind(&transaction.application_id)
        .bind(&transaction.subject_did)
        .bind(&transaction.idempotency_key_hash)
        .bind(&transaction.idempotency_request_hash)
        .bind(transaction.status.as_str())
        .bind(&transaction.pre_authorized_code)
        .bind(&transaction.nonce)
        .bind(Value::Object(transaction.claims.clone()))
        .bind(&transaction.credential_type)
        .bind(json!(transaction.selective_disclosure_claims))
        .bind(json!(transaction.zk_predicate_claims))
        .bind(&transaction.credential_payload_format)
        .bind(Value::Array(transaction.wallet_configs.clone()))
        .bind(validity_days)
        .bind(transaction.renewable)
        .bind(renewal_window_days)
        .bind(&transaction.delivery_mode)
        .bind(&transaction.issuer_profile_id)
        .bind(&transaction.issuer_mode)
        .bind(&transaction.issuer_did)
        .bind(&transaction.issuer_algorithm)
        .bind(&transaction.signing_service_id)
        .bind(&transaction.reserved_credential_id)
        .bind(&transaction.oid4vci_client_id)
        .bind(transaction.created_at)
        .bind(transaction.expires_at)
        .bind(
            transaction
                .jwt_vc_profile
                .as_ref()
                .map(|value| json!(value)),
        )
        .bind(transaction.jwt_vc_signing_timing.map(|value| json!(value)))
        .bind(
            transaction
                .issuance_intent
                .as_ref()
                .map(|value| json!(value)),
        )
        .bind(
            transaction
                .issuer_key_binding
                .as_ref()
                .map(|value| json!(value)),
        )
        .fetch_optional(executor)
        .await
        .map_err(|_| CredentialIssuanceError::RepositoryUnavailable)?
        .map(transaction_row)
        .transpose()
}

pub(crate) async fn issuance_transaction_by_id<'executor, E>(
    executor: E,
    transaction_id: &str,
    organization_id: &str,
) -> Result<Option<CredentialTransaction>, CredentialIssuanceError>
where
    E: Executor<'executor, Database = Postgres>,
{
    sqlx::query(TRANSACTION_BY_ID_AND_ORGANIZATION)
        .bind(transaction_id)
        .bind(organization_id)
        .fetch_optional(executor)
        .await
        .map_err(repository_error)?
        .map(transaction_row)
        .transpose()
}

pub(crate) async fn lock_issuance_transaction_by_id<'executor, E>(
    executor: E,
    transaction_id: &str,
    organization_id: &str,
) -> Result<Option<CredentialTransaction>, CredentialIssuanceError>
where
    E: Executor<'executor, Database = Postgres>,
{
    sqlx::query(TRANSACTION_BY_ID_AND_ORGANIZATION_FOR_UPDATE)
        .bind(transaction_id)
        .bind(organization_id)
        .fetch_optional(executor)
        .await
        .map_err(repository_error)?
        .map(transaction_row)
        .transpose()
}

pub(crate) async fn lock_issuance_transaction_by_idempotency<'executor, E>(
    executor: E,
    organization_id: &str,
    key_hash: &str,
) -> Result<Option<CredentialTransaction>, CredentialIssuanceError>
where
    E: Executor<'executor, Database = Postgres>,
{
    sqlx::query(TRANSACTION_BY_IDEMPOTENCY_FOR_UPDATE)
        .bind(organization_id)
        .bind(key_hash)
        .fetch_optional(executor)
        .await
        .map_err(repository_error)?
        .map(transaction_row)
        .transpose()
}

pub(crate) async fn refresh_pending_application_offer<'executor, E>(
    executor: E,
    current: &CredentialTransaction,
    prepared: &CredentialTransaction,
) -> Result<Option<CredentialTransaction>, CredentialIssuanceError>
where
    E: Executor<'executor, Database = Postgres>,
{
    if transaction_contains_private_material(prepared) {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    let Some(application_id) = current.application_id.as_deref() else {
        return Ok(None);
    };
    let query = sqlx::query(REFRESH_PENDING_APPLICATION_OFFER)
        .bind(&current.id)
        .bind(&current.organization_id)
        .bind(&prepared.delivery_mode)
        .bind(&prepared.revocation_profile_id)
        .bind(&prepared.issuer_profile_id)
        .bind(&prepared.issuer_mode)
        .bind(&prepared.issuer_did)
        .bind(&prepared.issuer_algorithm)
        .bind(&prepared.signing_service_id)
        .bind(application_id)
        .bind(
            prepared
                .issuer_key_binding
                .as_ref()
                .map(|binding| json!(binding)),
        );
    query
        .fetch_optional(executor)
        .await
        .map_err(repository_error)?
        .map(transaction_row)
        .transpose()
}

#[derive(Clone)]
pub struct PostgresCredentialRepository {
    pool: PgPool,
    token_hmac_key: Arc<[u8]>,
}

impl std::fmt::Debug for PostgresCredentialRepository {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PostgresCredentialRepository")
            .finish_non_exhaustive()
    }
}

impl PostgresCredentialRepository {
    #[must_use]
    pub fn new(pool: PgPool, token_hmac_key: impl AsRef<[u8]>) -> Self {
        Self {
            pool,
            token_hmac_key: Arc::from(token_hmac_key.as_ref()),
        }
    }

    async fn transaction_by_query(
        &self,
        query: &'static str,
        value: &str,
    ) -> Result<Option<CredentialTransaction>, CredentialIssuanceError> {
        sqlx::query(query)
            .bind(value)
            .fetch_optional(&self.pool)
            .await
            .map_err(repository_error)?
            .map(transaction_row)
            .transpose()
    }

    async fn active_issuer_identity(
        &self,
        organization_id: &str,
        credential_type: &str,
    ) -> Result<(String, String), CredentialIssuanceError> {
        let row = sqlx::query(
            "SELECT issuer_did, issuer_algorithm
             FROM credential_template_service.credential_templates
             WHERE organization_id = $1
               AND status IN ('active', 'draft')
               AND credential_type = $2
             ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, updated_at DESC
             LIMIT 1",
        )
        .bind(organization_id)
        .bind(credential_type)
        .fetch_optional(&self.pool)
        .await
        .map_err(repository_error)?
        .ok_or_else(|| missing_issuer_identity(credential_type))?;
        let issuer_did = get::<Option<String>>(&row, "issuer_did")?
            .unwrap_or_default()
            .trim()
            .to_owned();
        let algorithm = get::<Option<String>>(&row, "issuer_algorithm")?
            .unwrap_or_default()
            .trim()
            .to_owned();
        if !issuer_did.starts_with("did:")
            || !matches!(algorithm.as_str(), "ES256" | "ES384" | "RS256" | "EdDSA")
        {
            return Err(missing_issuer_identity(credential_type));
        }
        Ok((issuer_did, algorithm))
    }
}

#[async_trait]
impl CredentialRepository for PostgresCredentialRepository {
    async fn resolve_access_token_grant(
        &self,
        access_token: &str,
    ) -> Result<CredentialAccessTokenGrant, CredentialIssuanceError> {
        let resolver = PostgresOid4vciAuthorizationRepository::new(
            self.pool.clone(),
            self.token_hmac_key.as_ref(),
        );
        let Some(_) = resolver
            .access_token_grant(access_token)
            .await
            .map_err(|_| CredentialIssuanceError::RepositoryUnavailable)?
        else {
            return Ok(CredentialAccessTokenGrant::Missing);
        };
        if let Some(transaction) = self.transaction_by_access_token(access_token).await? {
            return Ok(
                match self.authorization_by_access_token(access_token).await? {
                    Some(authorization_session) => CredentialAccessTokenGrant::LinkedTransaction {
                        transaction: Box::new(transaction),
                        authorization_session,
                    },
                    None => CredentialAccessTokenGrant::Transaction(Box::new(transaction)),
                },
            );
        }
        self.authorization_by_access_token(access_token)
            .await
            .map(|session| {
                session.map_or(CredentialAccessTokenGrant::Missing, |session| {
                    CredentialAccessTokenGrant::Authorization(session)
                })
            })
    }

    async fn transaction_by_access_token(
        &self,
        access_token: &str,
    ) -> Result<Option<CredentialTransaction>, CredentialIssuanceError> {
        self.transaction_by_query(
            TRANSACTION_BY_ACCESS_TOKEN,
            &hash_access_token(&self.token_hmac_key, access_token),
        )
        .await
    }

    async fn authorization_by_access_token(
        &self,
        access_token: &str,
    ) -> Result<Option<CredentialAuthorizationSession>, CredentialIssuanceError> {
        let row = sqlx::query(
            "SELECT id, client_id, organization_id, issuer_state,
                    credential_configuration_ids, dpop_jkt,
                    access_token_expires_at
             FROM issuance_service.authorization_sessions
             WHERE access_token = $1
               AND access_token_expires_at > clock_timestamp()",
        )
        .bind(hash_access_token(&self.token_hmac_key, access_token))
        .fetch_optional(&self.pool)
        .await
        .map_err(repository_error)?;
        row.map(authorization_row).transpose()
    }

    async fn ensure_authorization_transaction(
        &self,
        session: &CredentialAuthorizationSession,
        access_token: &str,
    ) -> Result<CredentialTransaction, CredentialIssuanceError> {
        if session
            .credential_configuration_ids
            .iter()
            .any(|id| id.ends_with(marty_jwt_vc_issuance::DIRECT_CONFIGURATION_SUFFIX))
        {
            return Err(CredentialIssuanceError::UnsupportedFormat(
                "direct JWT-VC authorization-code issuance is unavailable".into(),
            ));
        }
        if let Some(issuer_state) = session.issuer_state.as_deref() {
            if let Some(transaction) = sqlx::query(BIND_AUTHORIZATION_TRANSACTION)
                .bind(issuer_state)
                .bind(&session.organization_id)
                .bind(&session.client_id)
                .bind(&session.dpop_jkt)
                .bind(hash_access_token(&self.token_hmac_key, access_token))
                .bind(session.access_token_expires_at)
                .fetch_optional(&self.pool)
                .await
                .map_err(repository_error)?
                .map(transaction_row)
                .transpose()?
            {
                return Ok(transaction);
            }
            if self
                .transaction_by_query(TRANSACTION_BY_PRE_AUTH_CODE, issuer_state)
                .await?
                .is_some()
            {
                return Err(CredentialIssuanceError::RepositoryUnavailable);
            }
        }
        let selected = session
            .credential_configuration_ids
            .first()
            .map(String::as_str)
            .unwrap_or("default");
        let credential_type = selected.split('#').next().unwrap_or("default");
        let (issuer_did, algorithm) = self
            .active_issuer_identity(&session.organization_id, credential_type)
            .await?;
        let transaction_id = authorization_transaction_id(&session.id);
        let access_token_digest = hash_access_token(&self.token_hmac_key, access_token);
        let claims = session
            .dpop_jkt
            .as_ref()
            .map_or_else(|| json!({}), |jkt| json!({"_dpop_jkt": jkt}));
        sqlx::query(
            "INSERT INTO issuance_service.issuance_transactions
                 (id, organization_id, credential_template_id, status, pre_auth_code,
                  access_token, access_token_expires_at, c_nonce, claims, credential_type, issuer_mode,
                  issuer_did_override, issuer_algorithm, credential_payload_format,
                  selective_disclosure_claims, wallet_configs, validity_days,
                  oid4vci_client_id,
                  created_at, expires_at)
             VALUES ($1, $2, '', 'authorized', $3, $4, $5, NULL, $6, $7, 'org_managed',
                     $8, $9, 'w3c_vcdm_v2_sd_jwt', '[]'::jsonb, '[]'::jsonb, 365, $10,
                     clock_timestamp(), clock_timestamp() + interval '15 minutes')
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&transaction_id)
        .bind(&session.organization_id)
        .bind(random_capability())
        .bind(&access_token_digest)
        .bind(session.access_token_expires_at)
        .bind(claims)
        .bind(credential_type)
        .bind(issuer_did)
        .bind(algorithm)
        .bind(&session.client_id)
        .execute(&self.pool)
        .await
        .map_err(repository_error)?;
        sqlx::query(TRANSACTION_BY_AUTHORIZATION_SESSION)
            .bind(&transaction_id)
            .bind(&session.organization_id)
            .bind(&session.client_id)
            .bind(access_token_digest)
            .bind(session.access_token_expires_at)
            .bind(&session.dpop_jkt)
            .bind(credential_type)
            .fetch_optional(&self.pool)
            .await
            .map_err(repository_error)?
            .map(transaction_row)
            .transpose()?
            .ok_or(CredentialIssuanceError::RepositoryUnavailable)
    }

    async fn credential_by_transaction(
        &self,
        transaction_id: &str,
    ) -> Result<Option<ExistingCredential>, CredentialIssuanceError> {
        let row = sqlx::query(
            "SELECT credential.id, credential.transaction_id, credential.credential_jwt,
                    transaction.organization_id AS binding_organization_id,
                    transaction.application_id AS binding_authoritative_application_id,
                    binding.application_id AS notification_binding_application_id,
                    binding.metadata AS notification_binding
             FROM issuance_service.issued_credentials AS credential
             JOIN issuance_service.issuance_transactions AS transaction
               ON transaction.id = credential.transaction_id
              AND transaction.organization_id = credential.organization_id
             LEFT JOIN LATERAL (
                 SELECT event.application_id, event.metadata
                 FROM issuance_service.issuance_events AS event
                 WHERE event.id = $2
                   AND event.transaction_id = credential.transaction_id
                   AND event.event_type = 'oid4vci_notification_binding'
                 LIMIT 1
             ) AS binding ON TRUE
             WHERE credential.transaction_id = $1
               AND (transaction.issuance_intent IS NULL OR EXISTS (
                   SELECT 1 FROM issuance_service.issuance_prerequisite_continuations continuation
                   WHERE continuation.transaction_id = transaction.id
                     AND continuation.organization_id = transaction.organization_id
                     AND continuation.intent_digest = transaction.issuance_intent->>'intent_digest'
                     AND continuation.flow_instance_id = transaction.issuance_intent->>'flow_instance_id'
                     AND continuation.credential_id = credential.id
                     AND continuation.credential_id = transaction.reserved_credential_id
                     AND continuation.consumed_at IS NOT NULL))",
        )
        .bind(transaction_id)
        .bind(notification_binding_event_id(transaction_id))
        .fetch_optional(&self.pool)
        .await
        .map_err(repository_error)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let credential_id = get::<String>(&row, "id")?;
        let transaction_id = get::<String>(&row, "transaction_id")?;
        let organization_id = get::<String>(&row, "binding_organization_id")?;
        let application_id = get::<Option<String>>(&row, "binding_authoritative_application_id")?;
        let notification_id = match get::<Option<Value>>(&row, "notification_binding")? {
            Some(binding) => {
                let notification_id = binding
                    .get("notification_id")
                    .and_then(Value::as_str)
                    .filter(|value| !value.trim().is_empty())
                    .ok_or(CredentialIssuanceError::RepositoryUnavailable)?;
                if binding.get("credential_id").and_then(Value::as_str)
                    != Some(credential_id.as_str())
                    || binding.get("organization_id").and_then(Value::as_str)
                        != Some(organization_id.as_str())
                    || get::<Option<String>>(&row, "notification_binding_application_id")?
                        != application_id
                {
                    return Err(CredentialIssuanceError::RepositoryUnavailable);
                }
                notification_id.to_owned()
            }
            None => {
                let notification_id = legacy_notification_id(&transaction_id);
                insert_notification_binding_record(
                    &self.pool,
                    &transaction_id,
                    &credential_id,
                    &notification_id,
                )
                .await?
            }
        };
        Ok(Some(ExistingCredential {
            id: credential_id,
            credential: get(&row, "credential_jwt")?,
            notification_id,
        }))
    }

    async fn transaction_by_id(
        &self,
        transaction_id: &str,
    ) -> Result<Option<CredentialTransaction>, CredentialIssuanceError> {
        self.transaction_by_query(TRANSACTION_BY_ID, transaction_id)
            .await
    }

    async fn claim_for_signing(
        &self,
        transaction: &CredentialTransaction,
        credential_id: &str,
        authorization: &CredentialSigningAuthorization<'_>,
    ) -> Result<Option<CredentialTransaction>, CredentialIssuanceError> {
        let digest = hash_access_token(&self.token_hmac_key, authorization.access_token);
        let mut database = self.pool.begin().await.map_err(repository_error)?;
        let row = sqlx::query(concat!(
            "SELECT ",
            transaction_columns!(),
            ", access_token, access_token_expires_at, ",
            "expires_at > clock_timestamp() AS transaction_live, ",
            "access_token_expires_at > clock_timestamp() AS grant_live ",
            "FROM issuance_service.issuance_transactions ",
            "WHERE id = $1 AND organization_id = $2 FOR UPDATE"
        ))
        .bind(&authorization.transaction.id)
        .bind(&authorization.transaction.organization_id)
        .fetch_optional(&mut *database)
        .await
        .map_err(repository_error)?
        .ok_or(CredentialIssuanceError::InvalidTransactionState)?;
        if row
            .try_get::<Option<String>, _>("access_token")
            .map_err(repository_error)?
            .as_deref()
            != Some(digest.as_str())
            || row
                .try_get::<Option<bool>, _>("grant_live")
                .map_err(repository_error)?
                != Some(true)
        {
            return Err(CredentialIssuanceError::InvalidAccessToken);
        }
        if !row
            .try_get::<bool, _>("transaction_live")
            .map_err(repository_error)?
        {
            return Err(CredentialIssuanceError::InvalidTransactionState);
        }
        let token_expires_at = row
            .try_get::<OffsetDateTime, _>("access_token_expires_at")
            .map_err(repository_error)?;
        let current = transaction_row(row)?;
        if let Some(expected) = authorization.authorization_session {
            let row = sqlx::query(
                "SELECT id, client_id, organization_id, issuer_state,
                        credential_configuration_ids, dpop_jkt, access_token_expires_at
                 FROM issuance_service.authorization_sessions
                 WHERE id = $1 AND access_token = $2
                   AND access_token_expires_at > clock_timestamp()
                 FOR UPDATE",
            )
            .bind(&expected.id)
            .bind(&digest)
            .fetch_optional(&mut *database)
            .await
            .map_err(repository_error)?
            .ok_or(CredentialIssuanceError::InvalidAccessToken)?;
            let session = authorization_row(row)?;
            let deterministic_link = current.id == authorization_transaction_id(&session.id);
            if session != *expected
                || session.organization_id != current.organization_id
                || !(current.oid4vci_client_id.as_deref() == Some(session.client_id.as_str())
                    || (deterministic_link && current.oid4vci_client_id.is_none()))
                || session.dpop_jkt.as_deref()
                    != current.claims.get("_dpop_jkt").and_then(Value::as_str)
                || session.access_token_expires_at != token_expires_at
                || !(session.issuer_state.as_deref() == Some(current.pre_authorized_code.as_str())
                    || deterministic_link)
            {
                return Err(CredentialIssuanceError::InvalidAccessToken);
            }
        }
        // Recheck the actual owner acquisition and native holder after every
        // row-lock wait, using the database clock. A DTO or earlier timestamp
        // cannot authorize this signing boundary.
        let prerequisite = match current.issuance_intent.as_ref() {
            Some(_) => {
                if authorization.authorization_session.is_some() {
                    return Err(crate::verification_prerequisite::invalid());
                }
                let acquired = authorization
                    .prerequisite
                    .ok_or_else(crate::verification_prerequisite::invalid)?;
                let holder = authorization
                    .holder_key_thumbprint
                    .ok_or_else(crate::verification_prerequisite::invalid)?;
                let now: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
                    .fetch_one(&mut *database)
                    .await
                    .map_err(repository_error)?;
                acquired.validate_current(
                    &current,
                    holder,
                    marty_service_contracts::utc_timestamp::unix_micros(now),
                )?;
                acquired.validate_current(
                    transaction,
                    holder,
                    marty_service_contracts::utc_timestamp::unix_micros(now),
                )?;
                Some((acquired, now))
            }
            None => {
                if authorization.prerequisite.is_some()
                    || authorization.holder_key_thumbprint.is_some()
                {
                    return Err(crate::verification_prerequisite::invalid());
                }
                None
            }
        };
        if current.status != CredentialTransactionStatus::Authorized {
            if !matches!(
                current.status,
                CredentialTransactionStatus::Signing | CredentialTransactionStatus::Issued
            ) || !same_signing_target(transaction, &current)
            {
                return Err(CredentialIssuanceError::InvalidTransactionState);
            }
            if let Some((acquired, _)) = prerequisite {
                let consumed: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM issuance_service.issuance_prerequisite_continuations
                     WHERE transaction_id=$1 AND organization_id=$2 AND intent_digest=$3
                     AND evidence_digest=$4 AND holder_key_thumbprint=$5 AND credential_id=$6
                     AND consumed_at IS NOT NULL)")
                    .bind(&current.id).bind(&current.organization_id)
                    .bind(&current.issuance_intent.as_ref().expect("guarded branch").intent_digest)
                    .bind(acquired.evidence_digest()).bind(acquired.holder_thumbprint())
                    .bind(&current.reserved_credential_id)
                    .fetch_one(&mut *database).await.map_err(repository_error)?;
                if !consumed {
                    return Err(crate::verification_prerequisite::invalid());
                }
            }
            let live = sqlx::query_scalar::<_, bool>(SIGNING_AUTHORITY_IS_LIVE)
                .bind(&authorization.transaction.id)
                .bind(&authorization.transaction.organization_id)
                .bind(&digest)
                .bind(
                    authorization
                        .authorization_session
                        .map(|session| session.id.as_str()),
                )
                .fetch_one(&mut *database)
                .await
                .map_err(repository_error)?;
            return if live {
                Ok(None)
            } else {
                Err(CredentialIssuanceError::InvalidAccessToken)
            };
        }
        if current != *authorization.transaction {
            return Err(CredentialIssuanceError::InvalidTransactionState);
        }
        transaction.validate_jwt_vc_profile()?;
        if let Some((acquired, now)) = prerequisite {
            let intent = current.issuance_intent.as_ref().expect("guarded branch");
            let expires_at = marty_service_contracts::utc_timestamp::from_unix_micros(
                acquired.expires_at_micros(),
            )
            .ok_or_else(crate::verification_prerequisite::invalid)?;
            sqlx::query(
                "INSERT INTO issuance_service.issuance_prerequisite_continuations
                 (transaction_id, organization_id, intent_digest, evidence_digest, flow_instance_id,
                  holder_key_thumbprint, credential_id, created_at, expires_at, consumed_at)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$8)",
            )
            .bind(&current.id)
            .bind(&current.organization_id)
            .bind(&intent.intent_digest)
            .bind(acquired.evidence_digest())
            .bind(&intent.flow_instance_id)
            .bind(acquired.holder_thumbprint())
            .bind(credential_id)
            .bind(now)
            .bind(expires_at)
            .execute(&mut *database)
            .await
            .map_err(repository_error)?;
        }
        let jwt_vc_signing_timing = if let Some(selection) = &transaction.jwt_vc_profile {
            let issued_at: OffsetDateTime =
                sqlx::query_scalar("SELECT date_trunc('second', clock_timestamp())")
                    .fetch_one(&mut *database)
                    .await
                    .map_err(repository_error)?;
            Some(
                selection
                    .timing_at(issued_at.unix_timestamp())
                    .map_err(|_| CredentialIssuanceError::InvalidTransactionState)?,
            )
        } else {
            None
        };
        let claimed = sqlx::query(CLAIM_FOR_SIGNING)
            .bind(&authorization.transaction.id)
            .bind(&authorization.transaction.organization_id)
            .bind(&digest)
            .bind(
                authorization
                    .authorization_session
                    .map(|session| session.id.as_str()),
            )
            .bind(credential_id)
            .bind(&transaction.credential_type)
            .bind(&transaction.issuer_profile_id)
            .bind(&transaction.issuer_mode)
            .bind(&transaction.issuer_did)
            .bind(&transaction.issuer_algorithm)
            .bind(&transaction.signing_service_id)
            .bind(jwt_vc_signing_timing.map(|value| json!(value)))
            .fetch_optional(&mut *database)
            .await
            .map_err(repository_error)?
            .ok_or(CredentialIssuanceError::InvalidAccessToken)?;
        let claimed = transaction_row(claimed)?;
        database.commit().await.map_err(repository_error)?;
        Ok(Some(claimed))
    }

    async fn finalize(
        &self,
        transaction: &CredentialTransaction,
        credential: &IssuedCredential,
        notification_id: &str,
    ) -> Result<(), CredentialIssuanceError> {
        let mut database = self.pool.begin().await.map_err(repository_error)?;
        finalize_credential(
            &mut database,
            transaction,
            credential,
            Some(notification_id),
        )
        .await?;
        database.commit().await.map_err(repository_error)
    }

    async fn mark_failed_if_signing(
        &self,
        transaction_id: &str,
        _reason: &str,
    ) -> Result<(), CredentialIssuanceError> {
        sqlx::query(
            "UPDATE issuance_service.issuance_transactions SET status = 'failed'
             WHERE id = $1 AND status = 'signing'",
        )
        .bind(transaction_id)
        .execute(&self.pool)
        .await
        .map_err(repository_error)?;
        Ok(())
    }
}

impl PostgresCredentialRepository {
    async fn load_didcomm_delivery_state(
        &self,
        organization_id: &str,
        transaction_id: &str,
        include_delivered: bool,
    ) -> Result<Option<InitiationDidcommDeliveryState>, CredentialIssuanceError> {
        let Some(transaction) = self.transaction_by_id(transaction_id).await? else {
            return Ok(None);
        };
        if transaction.organization_id != organization_id
            || transaction.status != CredentialTransactionStatus::Issued
        {
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT credential.id, credential.transaction_id, credential.organization_id,
                    credential.credential_template_id, credential.applicant_id,
                    credential.subject_did, credential.issuer_did,
                    credential.revocation_profile_id, credential.renewed_from_credential_id,
                    credential.status_list_entries, credential.credential_jwt,
                    credential.credential_hash, credential.issued_at, credential.expires_at,
                    delivery.status AS delivery_status, delivery.metadata
             FROM issuance_service.issued_credentials AS credential
             JOIN issuance_service.credential_delivery_records AS delivery
               ON delivery.credential_id = credential.id
              AND delivery.transaction_id = credential.transaction_id
              AND delivery.organization_id = credential.organization_id
             WHERE credential.transaction_id = $1
               AND credential.organization_id = $2
               AND delivery.delivery_target = 'didcomm_v2'
               AND (delivery.status IN ($3, $4, 'transported')
                    OR ($5 AND delivery.status = 'delivered'))",
        )
        .bind(transaction_id)
        .bind(organization_id)
        .bind(DIDCOMM_TRANSPORT_READY_STATUS)
        .bind(DIDCOMM_TRANSPORT_RETRYABLE_STATUS)
        .bind(include_delivered)
        .fetch_optional(&self.pool)
        .await
        .map_err(repository_error)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let metadata = get::<Value>(&row, "metadata")?;
        if marty_key_material_policy::contains_private_key(&metadata) {
            return Err(CredentialIssuanceError::RepositoryUnavailable);
        }
        let credential = issued_credential_row(&row)?;
        let metadata_text = |name: &str| {
            metadata
                .get(name)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .ok_or(CredentialIssuanceError::RepositoryUnavailable)
        };
        let delivery_status = get::<String>(&row, "delivery_status")?;
        if delivery_status == "delivered" {
            return Ok(Some(InitiationDidcommDeliveryState::Delivered(
                DeliveredInitiationDidcommDelivery {
                    transaction_id: transaction.id,
                    organization_id: transaction.organization_id,
                    credential_id: credential.id,
                    holder_did: metadata_text("holder_did")?,
                    service_endpoint: metadata_text("service_endpoint")?,
                    message_id: metadata_text("didcomm_message_id")?,
                },
            )));
        }
        Ok(Some(InitiationDidcommDeliveryState::Pending(Box::new(
            PendingInitiationDidcommDelivery {
                transaction,
                credential,
                delivery: StagedInitiationDidcommDelivery {
                    holder_did: metadata_text("holder_did")?,
                    service_endpoint: metadata_text("service_endpoint")?,
                    message_id: metadata_text("didcomm_message_id")?,
                    encrypted_message: metadata_text("encrypted_message")?,
                },
                transported: delivery_status == "transported",
            },
        ))))
    }
}

#[async_trait]
impl InitiationDidcommRepository for PostgresCredentialRepository {
    async fn pending_delivery(
        &self,
        organization_id: &str,
        transaction_id: &str,
    ) -> Result<Option<PendingInitiationDidcommDelivery>, CredentialIssuanceError> {
        self.load_didcomm_delivery_state(organization_id, transaction_id, false)
            .await
            .map(|state| match state {
                Some(InitiationDidcommDeliveryState::Pending(pending)) => Some(*pending),
                Some(InitiationDidcommDeliveryState::Delivered(_)) | None => None,
            })
    }

    async fn delivery_state(
        &self,
        organization_id: &str,
        transaction_id: &str,
    ) -> Result<Option<InitiationDidcommDeliveryState>, CredentialIssuanceError> {
        self.load_didcomm_delivery_state(organization_id, transaction_id, true)
            .await
    }

    async fn claim_transport(
        &self,
        organization_id: &str,
        transaction_id: &str,
        holder_did: &str,
    ) -> Result<InitiationDidcommTransportClaimOutcome, CredentialIssuanceError> {
        let mut database = self.pool.begin().await.map_err(repository_error)?;
        let mut delivery_rows = sqlx::query(
            "SELECT id, credential_id, transaction_id, organization_id, status, last_error, metadata,
                    clock_timestamp() AS database_now
             FROM issuance_service.credential_delivery_records
             WHERE transaction_id = $1
               AND organization_id = $2
               AND delivery_target = 'didcomm_v2'
             FOR UPDATE",
        )
        .bind(transaction_id)
        .bind(organization_id)
        .fetch_all(&mut *database)
        .await
        .map_err(repository_error)?;
        if delivery_rows.is_empty() {
            database.commit().await.map_err(repository_error)?;
            return Ok(InitiationDidcommTransportClaimOutcome::Absent);
        }
        if delivery_rows.len() != 1 {
            return Err(CredentialIssuanceError::RepositoryUnavailable);
        }
        let delivery_row = delivery_rows
            .pop()
            .ok_or(CredentialIssuanceError::RepositoryUnavailable)?;
        let delivery_id = get::<String>(&delivery_row, "id")?;
        let credential_id = get::<String>(&delivery_row, "credential_id")?;
        let bound_transaction_id = get::<String>(&delivery_row, "transaction_id")?;
        let bound_organization_id = get::<String>(&delivery_row, "organization_id")?;
        let delivery_status = get::<String>(&delivery_row, "status")?;
        let last_error = get::<Option<String>>(&delivery_row, "last_error")?;
        let metadata = get::<Value>(&delivery_row, "metadata")?;
        if marty_key_material_policy::contains_private_key(&metadata)
            || last_error.as_ref().is_some_and(|value| {
                marty_key_material_policy::contains_private_key(&Value::String(value.to_owned()))
            })
        {
            return Err(CredentialIssuanceError::RepositoryUnavailable);
        }
        let database_now = get::<OffsetDateTime>(&delivery_row, "database_now")?;

        let holder = metadata_required_text(&metadata, "holder_did")?;
        let service_endpoint = metadata_required_text(&metadata, "service_endpoint")?;
        let message_id = metadata_required_text(&metadata, "didcomm_message_id")?;
        if bound_transaction_id != transaction_id
            || bound_organization_id != organization_id
            || holder != holder_did
        {
            database.commit().await.map_err(repository_error)?;
            return Ok(InitiationDidcommTransportClaimOutcome::BindingMismatch);
        }

        let transaction = sqlx::query(TRANSACTION_BY_ID_AND_ORGANIZATION)
            .bind(transaction_id)
            .bind(organization_id)
            .fetch_optional(&mut *database)
            .await
            .map_err(repository_error)?
            .map(transaction_row)
            .transpose()?;
        let credential_row = sqlx::query(
            "SELECT id, transaction_id, organization_id, credential_template_id, applicant_id,
                    subject_did, issuer_did, revocation_profile_id,
                    renewed_from_credential_id, status_list_entries, credential_jwt,
                    credential_hash, issued_at, expires_at
             FROM issuance_service.issued_credentials
             WHERE id = $1 AND transaction_id = $2 AND organization_id = $3",
        )
        .bind(&credential_id)
        .bind(transaction_id)
        .bind(organization_id)
        .fetch_optional(&mut *database)
        .await
        .map_err(repository_error)?;
        let (Some(transaction), Some(credential_row)) = (transaction, credential_row) else {
            database.commit().await.map_err(repository_error)?;
            return Ok(InitiationDidcommTransportClaimOutcome::BindingMismatch);
        };
        let credential = issued_credential_row(&credential_row)?;
        if transaction.status != CredentialTransactionStatus::Issued
            || credential.id != credential_id
            || delivery_id != delivery_record_id(&credential.id, "didcomm_v2", None)
            || credential.id != reserved_credential_id(&transaction)
            || credential.transaction_id != transaction.id
            || credential.organization_id != transaction.organization_id
        {
            database.commit().await.map_err(repository_error)?;
            return Ok(InitiationDidcommTransportClaimOutcome::BindingMismatch);
        }

        if delivery_status == "delivered" {
            database.commit().await.map_err(repository_error)?;
            return Ok(InitiationDidcommTransportClaimOutcome::Delivered(
                DeliveredInitiationDidcommDelivery {
                    transaction_id: transaction.id,
                    organization_id: transaction.organization_id,
                    credential_id,
                    holder_did: holder,
                    service_endpoint,
                    message_id,
                },
            ));
        }

        let encrypted_message = metadata_required_text(&metadata, "encrypted_message")?;
        let pending = PendingInitiationDidcommDelivery {
            transaction,
            credential,
            delivery: StagedInitiationDidcommDelivery {
                holder_did: holder,
                service_endpoint,
                message_id,
                encrypted_message,
            },
            transported: delivery_status == "transported",
        };
        match delivery_status.as_str() {
            "pending" | "failed" => {
                mark_locked_didcomm_outcome_unknown(&mut database, &delivery_id).await?;
                database.commit().await.map_err(repository_error)?;
                Ok(InitiationDidcommTransportClaimOutcome::OutcomeUnknown(
                    Box::new(pending),
                    DidcommTransportFailure::Generic,
                ))
            }
            "transported" => {
                database.commit().await.map_err(repository_error)?;
                Ok(InitiationDidcommTransportClaimOutcome::Transported(
                    Box::new(pending),
                ))
            }
            "delivery_unknown" => {
                database.commit().await.map_err(repository_error)?;
                Ok(InitiationDidcommTransportClaimOutcome::OutcomeUnknown(
                    Box::new(pending),
                    DidcommTransportFailure::from_persisted_error(last_error.as_deref()),
                ))
            }
            "transporting" => {
                let attempt_id = metadata
                    .get("didcomm_transport_attempt_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|value| Uuid::parse_str(value).is_ok());
                let deadline = metadata
                    .get("didcomm_transport_lease_expires_at")
                    .and_then(Value::as_str)
                    .and_then(marty_service_contracts::utc_timestamp::parse)
                    .map(|value| value.to_offset(time::UtcOffset::UTC));
                if attempt_id.is_some() && deadline.is_some_and(|value| value > database_now) {
                    database.commit().await.map_err(repository_error)?;
                    return Ok(InitiationDidcommTransportClaimOutcome::Busy);
                }
                mark_locked_didcomm_outcome_unknown(&mut database, &delivery_id).await?;
                database.commit().await.map_err(repository_error)?;
                Ok(InitiationDidcommTransportClaimOutcome::OutcomeUnknown(
                    Box::new(pending),
                    DidcommTransportFailure::Generic,
                ))
            }
            DIDCOMM_TRANSPORT_READY_STATUS | DIDCOMM_TRANSPORT_RETRYABLE_STATUS => {
                let attempt_id = Uuid::new_v4().to_string();
                let claimed = sqlx::query(
                    "UPDATE issuance_service.credential_delivery_records
                     SET status = 'transporting', last_error = NULL,
                         metadata = (metadata
                             - 'didcomm_transport_attempt_id'
                             - 'didcomm_transport_lease_expires_at')
                             || jsonb_build_object(
                                 'didcomm_transport_attempt_id', $10::text,
                                 'didcomm_transport_lease_expires_at',
                                 clock_timestamp() + $11::integer * INTERVAL '1 second'),
                         updated_at = clock_timestamp()
                     WHERE id = $1
                       AND credential_id = $2
                       AND transaction_id = $3
                       AND organization_id = $4
                       AND delivery_target = 'didcomm_v2'
                       AND status = $5
                       AND metadata ->> 'holder_did' = $6
                       AND metadata ->> 'service_endpoint' = $7
                       AND metadata ->> 'didcomm_message_id' = $8
                       AND metadata ->> 'encrypted_message' = $9",
                )
                .bind(&delivery_id)
                .bind(&pending.credential.id)
                .bind(&pending.transaction.id)
                .bind(&pending.transaction.organization_id)
                .bind(&delivery_status)
                .bind(&pending.delivery.holder_did)
                .bind(&pending.delivery.service_endpoint)
                .bind(&pending.delivery.message_id)
                .bind(&pending.delivery.encrypted_message)
                .bind(&attempt_id)
                .bind(DIDCOMM_TRANSPORT_CLAIM_LEASE_SECONDS)
                .execute(&mut *database)
                .await
                .map_err(repository_error)?;
                if claimed.rows_affected() != 1 {
                    return Err(CredentialIssuanceError::RepositoryUnavailable);
                }
                database.commit().await.map_err(repository_error)?;
                Ok(InitiationDidcommTransportClaimOutcome::Claimed(
                    InitiationDidcommTransportClaim::new(pending, delivery_id, attempt_id),
                ))
            }
            _ => Err(CredentialIssuanceError::RepositoryUnavailable),
        }
    }

    async fn transaction_for_delivery(
        &self,
        organization_id: &str,
        transaction_id: &str,
    ) -> Result<Option<CredentialTransaction>, CredentialIssuanceError> {
        sqlx::query(TRANSACTION_BY_ID_AND_ORGANIZATION)
            .bind(transaction_id)
            .bind(organization_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(repository_error)?
            .map(transaction_row)
            .transpose()
    }

    async fn claim_retryably(
        &self,
        transaction: &CredentialTransaction,
        credential_id: &str,
    ) -> Result<Option<InitiationDidcommClaim>, CredentialIssuanceError> {
        if !matches!(
            transaction.status,
            CredentialTransactionStatus::Pending | CredentialTransactionStatus::Authorized
        ) {
            return Ok(None);
        }
        let previous_status = transaction.status;
        let claimed = sqlx::query(CLAIM_FOR_DIDCOMM)
            .bind(&transaction.id)
            .bind(credential_id)
            .bind(&transaction.credential_type)
            .bind(&transaction.issuer_profile_id)
            .bind(&transaction.issuer_mode)
            .bind(&transaction.issuer_did)
            .bind(&transaction.issuer_algorithm)
            .bind(&transaction.signing_service_id)
            .bind(&transaction.organization_id)
            .bind(transaction.status.as_str())
            .bind(
                transaction
                    .issuer_key_binding
                    .as_ref()
                    .map(|binding| json!(binding)),
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(repository_error)?
            .map(transaction_row)
            .transpose()?;
        Ok(claimed.map(|transaction| InitiationDidcommClaim {
            transaction,
            previous_status,
        }))
    }

    async fn release_retryably(
        &self,
        claim: &InitiationDidcommClaim,
    ) -> Result<(), CredentialIssuanceError> {
        let released = sqlx::query(
            "UPDATE issuance_service.issuance_transactions
             SET status = $1, reserved_credential_id = NULL
             WHERE id = $2 AND organization_id = $3 AND status = 'signing'
               AND reserved_credential_id = $4",
        )
        .bind(claim.previous_status.as_str())
        .bind(&claim.transaction.id)
        .bind(&claim.transaction.organization_id)
        .bind(&claim.transaction.reserved_credential_id)
        .execute(&self.pool)
        .await
        .map_err(repository_error)?;
        if released.rows_affected() != 1 {
            return Err(CredentialIssuanceError::RepositoryUnavailable);
        }
        Ok(())
    }

    async fn finalize_delivered(
        &self,
        transaction: &CredentialTransaction,
        credential: &IssuedCredential,
    ) -> Result<(), CredentialIssuanceError> {
        let mut database = self.pool.begin().await.map_err(repository_error)?;
        finalize_credential(&mut database, transaction, credential, None).await?;
        database.commit().await.map_err(repository_error)
    }

    async fn stage_delivery(
        &self,
        transaction: &CredentialTransaction,
        credential: &IssuedCredential,
        delivery: &StagedInitiationDidcommDelivery,
    ) -> Result<(), CredentialIssuanceError> {
        let metadata = json!({
            "protocol": "didcomm_v2",
            "holder_did": delivery.holder_did,
            "service_endpoint": delivery.service_endpoint,
            "didcomm_message_id": delivery.message_id,
            "encrypted_message": delivery.encrypted_message,
        });
        if marty_key_material_policy::contains_private_key(&metadata) {
            return Err(CredentialIssuanceError::RepositoryUnavailable);
        }
        let mut database = self.pool.begin().await.map_err(repository_error)?;
        finalize_credential(&mut database, transaction, credential, None).await?;
        sqlx::query(
            "INSERT INTO issuance_service.credential_delivery_records
                 (id, credential_id, transaction_id, organization_id, delivery_target,
                  delivery_mode, status, last_error, metadata,
                  created_at, updated_at)
             VALUES ($1, $2, $3, $4, 'didcomm_v2', $5, $6, NULL, $7,
                     clock_timestamp(), clock_timestamp())",
        )
        .bind(delivery_record_id(&credential.id, "didcomm_v2", None))
        .bind(&credential.id)
        .bind(&transaction.id)
        .bind(&transaction.organization_id)
        .bind(&transaction.delivery_mode)
        .bind(DIDCOMM_TRANSPORT_READY_STATUS)
        .bind(metadata)
        .execute(&mut *database)
        .await
        .map_err(repository_error)?;
        database.commit().await.map_err(repository_error)
    }

    async fn mark_transport_succeeded(
        &self,
        claim: &InitiationDidcommTransportClaim,
    ) -> Result<(), CredentialIssuanceError> {
        finish_didcomm_transport_claim(&self.pool, claim, "transported", None).await
    }

    async fn mark_transport_unattempted(
        &self,
        claim: &InitiationDidcommTransportClaim,
    ) -> Result<(), CredentialIssuanceError> {
        finish_didcomm_transport_claim(
            &self.pool,
            claim,
            DIDCOMM_TRANSPORT_RETRYABLE_STATUS,
            Some("DIDComm transport failed"),
        )
        .await
    }

    async fn mark_transport_outcome_unknown(
        &self,
        claim: &InitiationDidcommTransportClaim,
        failure: DidcommTransportFailure,
    ) -> Result<(), CredentialIssuanceError> {
        let public_error = failure.public_error();
        finish_didcomm_transport_claim(&self.pool, claim, "delivery_unknown", Some(&public_error))
            .await
    }
}

#[derive(Debug)]
struct ApplicationProjection {
    application_id: String,
    organization_id: String,
    renewal_source: Option<String>,
}

fn random_capability() -> String {
    let mut bytes = [0_u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn missing_issuer_identity(credential_type: &str) -> CredentialIssuanceError {
    CredentialIssuanceError::IssuerUnavailable(format!(
        "The selected credential configuration '{credential_type}' has no active DID-mediated issuer identity."
    ))
}

fn validate_idempotent_recovery(
    existing: Option<CredentialTransaction>,
    request_hash: &str,
) -> Result<Option<CredentialTransaction>, InitiationRepositoryError> {
    let Some(existing) = existing else {
        return Ok(None);
    };
    if !constant_time_secret_eq(
        existing
            .idempotency_request_hash
            .as_deref()
            .unwrap_or_default()
            .as_bytes(),
        request_hash.as_bytes(),
    ) {
        return Err(InitiationRepositoryError::IdempotencyConflict);
    }
    Ok(Some(existing))
}

pub(crate) fn transaction_row(
    row: PgRow,
) -> Result<CredentialTransaction, CredentialIssuanceError> {
    let status = get::<String>(&row, "status")?;
    let transaction = CredentialTransaction {
        issuer_key_binding: get::<Option<Value>>(&row, "issuer_key_binding")?
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| CredentialIssuanceError::RepositoryUnavailable)?,
        id: get(&row, "id")?,
        organization_id: get(&row, "organization_id")?,
        credential_template_id: get(&row, "credential_template_id")?,
        revocation_profile_id: get(&row, "revocation_profile_id")?,
        renewal_of_credential_id: get(&row, "renewal_of_credential_id")?,
        applicant_id: get(&row, "applicant_id")?,
        application_id: get(&row, "application_id")?,
        subject_did: get(&row, "subject_did")?,
        idempotency_key_hash: get(&row, "idempotency_key_hash")?,
        idempotency_request_hash: get(&row, "idempotency_request_hash")?,
        status: CredentialTransactionStatus::try_from(status.as_str())?,
        pre_authorized_code: get(&row, "pre_auth_code")?,
        nonce: get(&row, "c_nonce")?,
        claims: json_map(&row, "claims")?,
        credential_type: get(&row, "credential_type")?,
        selective_disclosure_claims: json_vec(&row, "selective_disclosure_claims")?,
        zk_predicate_claims: json_vec(&row, "zk_predicate_claims")?,
        credential_payload_format: get(&row, "credential_payload_format")?,
        jwt_vc_profile: get::<Option<Value>>(&row, "jwt_vc_profile")?
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| CredentialIssuanceError::RepositoryUnavailable)?,
        jwt_vc_signing_timing: get::<Option<Value>>(&row, "jwt_vc_signing_timing")?
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| CredentialIssuanceError::RepositoryUnavailable)?,
        issuance_intent: get::<Option<Value>>(&row, "issuance_intent")?
            .map(|value| {
                marty_oid4vp_contract::issuance_prerequisite::IssuanceIntentBindingV1::from_json(
                    &value.to_string(),
                )
            })
            .transpose()
            .map_err(|_| CredentialIssuanceError::RepositoryUnavailable)?,
        wallet_configs: json_vec(&row, "wallet_configs")?,
        validity_days: i64::from(get::<i32>(&row, "validity_days")?),
        renewable: get(&row, "renewable")?,
        renewal_window_days: i64::from(get::<i32>(&row, "renewal_window_days")?),
        delivery_mode: get(&row, "delivery_mode")?,
        issuer_profile_id: get(&row, "issuer_profile_id")?,
        issuer_mode: get(&row, "issuer_mode")?,
        issuer_did: get(&row, "issuer_did_override")?,
        issuer_algorithm: get(&row, "issuer_algorithm")?,
        signing_service_id: get(&row, "signing_service_id")?,
        reserved_credential_id: get(&row, "reserved_credential_id")?,
        oid4vci_client_id: get(&row, "oid4vci_client_id")?,
        created_at: get(&row, "created_at")?,
        expires_at: get(&row, "expires_at")?,
    };
    transaction.validate_jwt_vc_profile()?;
    if transaction_contains_private_material(&transaction) {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    Ok(transaction)
}

#[async_trait]
impl RenewalRepository for PostgresCredentialRepository {
    async fn source(&self, id: &str) -> Result<Option<RenewalSource>, RenewalRepositoryError> {
        let row = sqlx::query(
            "SELECT id, organization_id, transaction_id, credential_template_id,
                    applicant_id, subject_did, status, renewed_to_credential_id, expires_at
             FROM issuance_service.issued_credentials WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| RenewalRepositoryError::Unavailable)?;
        row.map(|row| {
            Ok(RenewalSource {
                id: row.try_get("id")?,
                organization_id: row.try_get("organization_id")?,
                transaction_id: row.try_get("transaction_id")?,
                credential_template_id: row.try_get("credential_template_id")?,
                applicant_id: row.try_get("applicant_id")?,
                subject_did: row.try_get("subject_did")?,
                status: row.try_get("status")?,
                renewed_to_credential_id: row.try_get("renewed_to_credential_id")?,
                expires_at: row.try_get("expires_at")?,
            })
        })
        .transpose()
        .map_err(|_: sqlx::Error| RenewalRepositoryError::Unavailable)
    }

    async fn source_transaction(
        &self,
        source: &RenewalSource,
    ) -> Result<Option<CredentialTransaction>, RenewalRepositoryError> {
        sqlx::query(TRANSACTION_BY_ID_AND_ORGANIZATION)
            .bind(&source.transaction_id)
            .bind(&source.organization_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| RenewalRepositoryError::Unavailable)?
            .map(transaction_row)
            .transpose()
            .map_err(|_| RenewalRepositoryError::Unavailable)
    }

    async fn bind_reservation(
        &self,
        transaction: &CredentialTransaction,
        source: &RenewalSource,
        application_id: Option<&str>,
    ) -> Result<CredentialTransaction, RenewalRepositoryError> {
        if transaction.organization_id != source.organization_id {
            return Err(RenewalRepositoryError::BindingConflict);
        }
        let mut database = self
            .pool
            .begin()
            .await
            .map_err(|_| RenewalRepositoryError::Unavailable)?;
        let bound = sqlx::query(BIND_RENEWAL_RESERVATION)
            .bind(&transaction.id)
            .bind(&source.organization_id)
            .bind(&source.id)
            .bind(application_id)
            .bind(&transaction.idempotency_key_hash)
            .bind(&transaction.idempotency_request_hash)
            .fetch_optional(&mut *database)
            .await
            .map_err(|_| RenewalRepositoryError::Unavailable)?
            .map(transaction_row)
            .transpose()
            .map_err(|_| RenewalRepositoryError::Unavailable)?;
        if let Some(bound) = bound {
            bind_renewal_application(&mut database, &bound, source, application_id).await?;
            database
                .commit()
                .await
                .map_err(|_| RenewalRepositoryError::Unavailable)?;
            return Ok(bound);
        }
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM issuance_service.issuance_transactions
             WHERE id = $1 AND organization_id = $2)",
        )
        .bind(&transaction.id)
        .bind(&source.organization_id)
        .fetch_one(&mut *database)
        .await
        .map_err(|_| RenewalRepositoryError::Unavailable)?;
        Err(if exists {
            RenewalRepositoryError::BindingConflict
        } else {
            RenewalRepositoryError::ReservationMissing
        })
    }
}

/// Advance canonical application authority atomically with renewal reservation.
async fn bind_renewal_application(
    database: &mut Transaction<'_, Postgres>,
    candidate: &CredentialTransaction,
    source: &RenewalSource,
    application_id: Option<&str>,
) -> Result<(), RenewalRepositoryError> {
    let Some(application_id) = application_id else {
        return Ok(());
    };
    if application_id.trim().is_empty() {
        return Err(RenewalRepositoryError::BindingConflict);
    }
    let application: Option<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(app) FROM issuance_service.applications app WHERE id=$1 FOR UPDATE",
    )
    .bind(application_id)
    .fetch_optional(&mut **database)
    .await
    .map_err(|_| RenewalRepositoryError::Unavailable)?;
    let Some(application) = application else {
        return Err(RenewalRepositoryError::BindingConflict);
    };
    if !supported_application_delivery_context(&application["integration_context"]) {
        return Err(RenewalRepositoryError::BindingConflict);
    }
    let source_bound: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM issuance_service.issued_credentials source
         JOIN issuance_service.issuance_transactions original
           ON original.id=source.transaction_id AND original.organization_id=source.organization_id
         WHERE source.id=$1 AND source.organization_id=$2 AND source.transaction_id=$3
           AND original.application_id=$4
           AND (source.status='active' AND (source.renewed_to_credential_id IS NULL OR source.renewed_to_credential_id='')
                OR source.status='revoked' AND source.revoked=true AND EXISTS(
                  SELECT 1 FROM issuance_service.issued_credentials successor
                  WHERE successor.id=source.renewed_to_credential_id AND successor.transaction_id=$5
                    AND successor.organization_id=$2 AND successor.renewed_from_credential_id=source.id)))",
    ).bind(&source.id).bind(&source.organization_id).bind(&source.transaction_id)
      .bind(application_id).bind(&candidate.id).fetch_one(&mut **database).await
      .map_err(|_| RenewalRepositoryError::Unavailable)?;
    let current = application["issuance_transaction_id"].as_str();
    if !source_bound
        || application["organization_id"] != source.organization_id
        || !application["status"]
            .as_str()
            .is_some_and(|status| status.eq_ignore_ascii_case("approved"))
        || !matches!(current, Some(id) if id == source.transaction_id || id == candidate.id)
    {
        return Err(RenewalRepositoryError::BindingConflict);
    }
    if let Some(current_credential) = application["credential_id"].as_str() {
        if current_credential != source.id {
            let successor: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM issuance_service.issued_credentials
                 WHERE id=$1 AND transaction_id=$2 AND organization_id=$3 AND renewed_from_credential_id=$4)",
            ).bind(current_credential).bind(&candidate.id).bind(&source.organization_id).bind(&source.id)
              .fetch_one(&mut **database).await.map_err(|_| RenewalRepositoryError::Unavailable)?;
            if !successor {
                return Err(RenewalRepositoryError::BindingConflict);
            }
        }
    }
    if current == Some(candidate.id.as_str()) {
        return Ok(());
    }
    // Advance the credential pointer only with successful finalization.
    let updated = sqlx::query(
        "UPDATE issuance_service.applications SET issuance_transaction_id=$3
         WHERE id=$1 AND organization_id=$2 AND issuance_transaction_id=$4
           AND lower(status)='approved' AND (credential_id IS NULL OR credential_id=$5)",
    )
    .bind(application_id)
    .bind(&source.organization_id)
    .bind(&candidate.id)
    .bind(&source.transaction_id)
    .bind(&source.id)
    .execute(&mut **database)
    .await
    .map_err(|_| RenewalRepositoryError::Unavailable)?;
    if updated.rows_affected() != 1 {
        return Err(RenewalRepositoryError::BindingConflict);
    }
    Ok(())
}

#[async_trait]
impl InitiationRepository for PostgresCredentialRepository {
    async fn recover_idempotently(
        &self,
        organization_id: &str,
        binding: &IdempotencyBinding,
    ) -> Result<Option<CredentialTransaction>, InitiationRepositoryError> {
        let existing = sqlx::query(TRANSACTION_BY_IDEMPOTENCY)
            .bind(organization_id)
            .bind(&binding.key_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| InitiationRepositoryError::Unavailable)?
            .map(transaction_row)
            .transpose()
            .map_err(|_| InitiationRepositoryError::Unavailable)?;
        validate_idempotent_recovery(existing, &binding.request_hash)
    }

    async fn reserve_idempotently(
        &self,
        transaction: &CredentialTransaction,
    ) -> Result<InitiationReservation, InitiationRepositoryError> {
        match (
            transaction.idempotency_key_hash.as_deref(),
            transaction.idempotency_request_hash.as_deref(),
        ) {
            (None, None) | (Some(_), Some(_)) => {}
            _ => return Err(InitiationRepositoryError::IncompleteIdempotencyBinding),
        }
        let created = insert_issuance_transaction(&self.pool, transaction)
            .await
            .map_err(|_| InitiationRepositoryError::Unavailable)?;
        if let Some(transaction) = created {
            return Ok(InitiationReservation {
                transaction,
                created: true,
            });
        }
        let (Some(key_hash), Some(request_hash)) = (
            transaction.idempotency_key_hash.as_deref(),
            transaction.idempotency_request_hash.as_deref(),
        ) else {
            return Err(InitiationRepositoryError::Unavailable);
        };
        let existing = sqlx::query(TRANSACTION_BY_IDEMPOTENCY)
            .bind(&transaction.organization_id)
            .bind(key_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| InitiationRepositoryError::Unavailable)?
            .map(transaction_row)
            .transpose()
            .map_err(|_| InitiationRepositoryError::Unavailable)?;
        let transaction = validate_idempotent_recovery(existing, request_hash)?
            .ok_or(InitiationRepositoryError::Unavailable)?;
        Ok(InitiationReservation {
            transaction,
            created: false,
        })
    }
}

fn authorization_row(
    row: PgRow,
) -> Result<CredentialAuthorizationSession, CredentialIssuanceError> {
    let organization_id = get::<Option<String>>(&row, "organization_id")?
        .filter(|value| !value.is_empty())
        .ok_or(CredentialIssuanceError::RepositoryUnavailable)?;
    Ok(CredentialAuthorizationSession {
        id: get(&row, "id")?,
        client_id: get(&row, "client_id")?,
        organization_id,
        issuer_state: get(&row, "issuer_state")?,
        credential_configuration_ids: json_vec(&row, "credential_configuration_ids")?,
        dpop_jkt: get(&row, "dpop_jkt")?,
        access_token_expires_at: get(&row, "access_token_expires_at")?,
    })
}

fn validate_finalization_input(
    transaction: &CredentialTransaction,
    credential: &IssuedCredential,
) -> Result<(), CredentialIssuanceError> {
    if issued_credential_contains_private_material(credential)
        || transaction.status != CredentialTransactionStatus::Signing
        || transaction.reserved_credential_id.as_deref() != Some(&credential.id)
        || credential.transaction_id != transaction.id
        || credential.organization_id != transaction.organization_id
        || credential.credential_template_id != transaction.credential_template_id
    {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    Ok(())
}

fn issued_credential_contains_private_material(credential: &IssuedCredential) -> bool {
    marty_key_material_policy::contains_private_key(&json!(credential.status_list_entries))
        || marty_key_material_policy::contains_private_key(&Value::String(
            credential.credential.clone(),
        ))
}

async fn finalize_credential(
    database: &mut Transaction<'_, Postgres>,
    transaction: &CredentialTransaction,
    credential: &IssuedCredential,
    notification_id: Option<&str>,
) -> Result<(), CredentialIssuanceError> {
    validate_finalization_input(transaction, credential)?;
    let authoritative = sqlx::query(
        "SELECT organization_id, credential_template_id, application_id, renewal_of_credential_id, status,
                reserved_credential_id
         FROM issuance_service.issuance_transactions WHERE id = $1 FOR UPDATE",
    )
    .bind(&transaction.id)
    .fetch_optional(&mut **database)
    .await
    .map_err(repository_error)?
    .ok_or(CredentialIssuanceError::RepositoryUnavailable)?;
    validate_authoritative_finalization(&authoritative, credential)?;
    if renewal_source_id(
        get::<Option<String>>(&authoritative, "renewal_of_credential_id")?.as_deref(),
    ) != renewal_source_id(credential.renewed_from_credential_id.as_deref())
    {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    if credential_exists(database, &transaction.id).await? {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    let application = prepare_application_projection(
        database,
        get::<Option<String>>(&authoritative, "application_id")?.as_deref(),
        &credential.organization_id,
        &credential.id,
        &transaction.id,
        get::<Option<String>>(&authoritative, "renewal_of_credential_id")?.as_deref(),
    )
    .await?;
    insert_credential(database, transaction, credential).await?;
    if let Some(notification_id) = notification_id {
        insert_notification_binding(database, transaction, credential, notification_id).await?;
    }
    apply_application_projection(database, application.as_ref(), credential).await?;
    let finalized = sqlx::query(
        "UPDATE issuance_service.issuance_transactions
         SET status = 'issued', c_nonce = NULL, issued_at = $3
         WHERE id = $1 AND status = 'signing' AND reserved_credential_id = $2",
    )
    .bind(&transaction.id)
    .bind(&credential.id)
    .bind(credential.issued_at)
    .execute(&mut **database)
    .await
    .map_err(repository_error)?;
    if finalized.rows_affected() != 1 {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    Ok(())
}

fn validate_authoritative_finalization(
    row: &PgRow,
    credential: &IssuedCredential,
) -> Result<(), CredentialIssuanceError> {
    if get::<String>(row, "status")? != "signing"
        || get::<String>(row, "organization_id")? != credential.organization_id
        || get::<String>(row, "credential_template_id")? != credential.credential_template_id
        || get::<Option<String>>(row, "reserved_credential_id")?.as_deref() != Some(&credential.id)
    {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    Ok(())
}

async fn credential_exists(
    database: &mut Transaction<'_, Postgres>,
    transaction_id: &str,
) -> Result<bool, CredentialIssuanceError> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM issuance_service.issued_credentials WHERE transaction_id = $1",
    )
    .bind(transaction_id)
    .fetch_one(&mut **database)
    .await
    .map_err(repository_error)?
        != 0)
}

async fn insert_credential(
    database: &mut Transaction<'_, Postgres>,
    transaction: &CredentialTransaction,
    credential: &IssuedCredential,
) -> Result<(), CredentialIssuanceError> {
    let mdoc_status_reference = if matches!(
        crate::credential::remote_credential_format(&transaction.credential_payload_format)
            .as_deref(),
        Ok("mso_mdoc")
    ) {
        Some(
            marty_mdoc_status_binding::MdocStatusReference::from_issuer_signed_base64(
                &credential.credential,
            )
            .map_err(|_| {
                CredentialIssuanceError::SigningUnavailable(
                    "Invalid authenticated mdoc lifecycle binding".into(),
                )
            })?
            .to_string(),
        )
    } else {
        None
    };
    sqlx::query(
        "INSERT INTO issuance_service.issued_credentials
             (id, transaction_id, organization_id, credential_template_id, applicant_id,
              subject_did, issuer_did, revocation_profile_id, renewed_from_credential_id,
              status_list_entries, credential_jwt, credential_hash, status, status_updated_at,
              revoked, issued_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                 'active', $13, false, $13, $14)",
    )
    .bind(&credential.id)
    .bind(&credential.transaction_id)
    .bind(&credential.organization_id)
    .bind(&credential.credential_template_id)
    .bind(&credential.applicant_id)
    .bind(&credential.subject_did)
    .bind(&credential.issuer_did)
    .bind(&credential.revocation_profile_id)
    .bind(&credential.renewed_from_credential_id)
    .bind(json!(credential.status_list_entries))
    .bind(&credential.credential)
    .bind(&credential.credential_hash)
    .bind(credential.issued_at)
    .bind(credential.expires_at)
    .execute(&mut **database)
    .await
    .map_err(repository_error)?;
    if let Some(reference) = mdoc_status_reference {
        // Same transaction as the issuance row and finalization: collisions
        // abort the whole issuance rather than adopting an older status row.
        let updated = sqlx::query(
            "UPDATE issuance_service.issued_credentials SET mdoc_status_reference=$1
             WHERE id=$2 AND organization_id=$3 AND transaction_id=$4",
        )
        .bind(reference)
        .bind(&credential.id)
        .bind(&credential.organization_id)
        .bind(&credential.transaction_id)
        .execute(&mut **database)
        .await
        .map_err(repository_error)?;
        if updated.rows_affected() != 1 {
            return Err(CredentialIssuanceError::RepositoryUnavailable);
        }
    }
    Ok(())
}

async fn insert_notification_binding(
    database: &mut Transaction<'_, Postgres>,
    transaction: &CredentialTransaction,
    credential: &IssuedCredential,
    notification_id: &str,
) -> Result<(), CredentialIssuanceError> {
    if notification_id.trim().is_empty()
        || marty_key_material_policy::contains_private_key(&Value::String(
            notification_id.to_owned(),
        ))
    {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    sqlx::query(INSERT_NOTIFICATION_BINDING)
        .bind(notification_binding_event_id(&transaction.id))
        .bind(&transaction.id)
        .bind(&credential.id)
        .bind(notification_id)
        .execute(&mut **database)
        .await
        .map_err(repository_error)?;
    let rows = sqlx::query(
        "SELECT id, transaction_id, application_id, event_type, metadata
         FROM issuance_service.issuance_events
         WHERE id = $1
            OR (event_type = 'oid4vci_notification_binding'
                AND metadata ->> 'notification_id' = $2)
         FOR UPDATE",
    )
    .bind(notification_binding_event_id(&transaction.id))
    .bind(notification_id)
    .fetch_all(&mut **database)
    .await
    .map_err(repository_error)?;
    if rows.len() != 1 {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    validate_notification_binding(
        &rows[0],
        &transaction.id,
        &credential.id,
        &transaction.organization_id,
        transaction.application_id.as_deref(),
        notification_id,
    )?;
    Ok(())
}

const INSERT_NOTIFICATION_BINDING: &str = "INSERT INTO issuance_service.issuance_events
         (id, transaction_id, application_id, event_type, metadata, created_at)
     SELECT $1, transaction.id, transaction.application_id,
            'oid4vci_notification_binding',
            jsonb_build_object(
                'notification_id', $4::text,
                'credential_id', credential.id,
                'organization_id', transaction.organization_id
            ),
            clock_timestamp()
     FROM issuance_service.issuance_transactions AS transaction
     JOIN issuance_service.issued_credentials AS credential
       ON credential.transaction_id = transaction.id
      AND credential.id = $3
      AND credential.organization_id = transaction.organization_id
     WHERE transaction.id = $2
     ON CONFLICT DO NOTHING";

async fn insert_notification_binding_record(
    pool: &PgPool,
    transaction_id: &str,
    credential_id: &str,
    notification_id: &str,
) -> Result<String, CredentialIssuanceError> {
    let event_id = notification_binding_event_id(transaction_id);
    let authority = sqlx::query(
        "SELECT transaction.organization_id, transaction.application_id
         FROM issuance_service.issuance_transactions AS transaction
         JOIN issuance_service.issued_credentials AS credential
           ON credential.transaction_id = transaction.id
          AND credential.id = $2
          AND credential.organization_id = transaction.organization_id
         WHERE transaction.id = $1",
    )
    .bind(transaction_id)
    .bind(credential_id)
    .fetch_optional(pool)
    .await
    .map_err(repository_error)?
    .ok_or(CredentialIssuanceError::RepositoryUnavailable)?;
    let organization_id = get::<String>(&authority, "organization_id")?;
    let application_id = get::<Option<String>>(&authority, "application_id")?;
    sqlx::query(INSERT_NOTIFICATION_BINDING)
        .bind(&event_id)
        .bind(transaction_id)
        .bind(credential_id)
        .bind(notification_id)
        .execute(pool)
        .await
        .map_err(repository_error)?;
    let rows = sqlx::query(
        "SELECT id, transaction_id, application_id, event_type, metadata
         FROM issuance_service.issuance_events
         WHERE id = $1
            OR (event_type = 'oid4vci_notification_binding'
                AND metadata ->> 'notification_id' = $2)",
    )
    .bind(&event_id)
    .bind(notification_id)
    .fetch_all(pool)
    .await
    .map_err(repository_error)?;
    if rows.len() != 1 {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    validate_notification_binding(
        &rows[0],
        transaction_id,
        credential_id,
        &organization_id,
        application_id.as_deref(),
        notification_id,
    )?;
    Ok(notification_id.to_owned())
}

fn validate_notification_binding(
    row: &PgRow,
    transaction_id: &str,
    credential_id: &str,
    organization_id: &str,
    application_id: Option<&str>,
    notification_id: &str,
) -> Result<(), CredentialIssuanceError> {
    let metadata = get::<Value>(row, "metadata")?;
    if get::<Option<String>>(row, "transaction_id")?.as_deref() != Some(transaction_id)
        || get::<String>(row, "event_type")? != "oid4vci_notification_binding"
        || get::<Option<String>>(row, "application_id")?.as_deref() != application_id
        || metadata.get("notification_id").and_then(Value::as_str) != Some(notification_id)
        || metadata.get("credential_id").and_then(Value::as_str) != Some(credential_id)
        || metadata.get("organization_id").and_then(Value::as_str) != Some(organization_id)
    {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    Ok(())
}

fn notification_binding_event_id(transaction_id: &str) -> String {
    Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("marty:oid4vci:notification-binding:{transaction_id}").as_bytes(),
    )
    .to_string()
}

fn legacy_notification_id(transaction_id: &str) -> String {
    Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("marty:oid4vci:legacy-notification:{transaction_id}").as_bytes(),
    )
    .to_string()
}

fn metadata_required_text(metadata: &Value, name: &str) -> Result<String, CredentialIssuanceError> {
    metadata
        .get(name)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or(CredentialIssuanceError::RepositoryUnavailable)
}

fn issued_credential_row(row: &PgRow) -> Result<IssuedCredential, CredentialIssuanceError> {
    let credential = IssuedCredential {
        id: get(row, "id")?,
        transaction_id: get(row, "transaction_id")?,
        organization_id: get(row, "organization_id")?,
        credential_template_id: get(row, "credential_template_id")?,
        applicant_id: get(row, "applicant_id")?,
        subject_did: get(row, "subject_did")?,
        issuer_did: get(row, "issuer_did")?,
        revocation_profile_id: get(row, "revocation_profile_id")?,
        renewed_from_credential_id: get(row, "renewed_from_credential_id")?,
        status_list_entries: json_vec(row, "status_list_entries")?,
        credential: get(row, "credential_jwt")?,
        credential_hash: get(row, "credential_hash")?,
        issued_at: get(row, "issued_at")?,
        expires_at: get(row, "expires_at")?,
    };
    if issued_credential_contains_private_material(&credential) {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    Ok(credential)
}

async fn mark_locked_didcomm_outcome_unknown(
    database: &mut Transaction<'_, Postgres>,
    delivery_id: &str,
) -> Result<(), CredentialIssuanceError> {
    let updated = sqlx::query(
        "UPDATE issuance_service.credential_delivery_records
         SET status = 'delivery_unknown',
             last_error = 'DIDComm transport failed',
             metadata = metadata
                 - 'didcomm_transport_attempt_id'
                 - 'didcomm_transport_lease_expires_at',
             updated_at = clock_timestamp()
         WHERE id = $1
           AND delivery_target = 'didcomm_v2'
           AND status IN ('transporting', 'pending', 'failed')",
    )
    .bind(delivery_id)
    .execute(&mut **database)
    .await
    .map_err(repository_error)?;
    if updated.rows_affected() != 1 {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    Ok(())
}

async fn finish_didcomm_transport_claim(
    pool: &PgPool,
    claim: &InitiationDidcommTransportClaim,
    status: &str,
    last_error: Option<&str>,
) -> Result<(), CredentialIssuanceError> {
    let pending = claim.pending();
    let updated = sqlx::query(
        "UPDATE issuance_service.credential_delivery_records
         SET status = $1, last_error = $2,
             metadata = metadata
                 - 'didcomm_transport_attempt_id'
                 - 'didcomm_transport_lease_expires_at',
             updated_at = clock_timestamp()
         WHERE id = $3
           AND credential_id = $4
           AND transaction_id = $5
           AND organization_id = $6
           AND delivery_target = 'didcomm_v2'
           AND status = 'transporting'
           AND metadata ->> 'didcomm_transport_attempt_id' = $7
           AND metadata ->> 'holder_did' = $8
           AND metadata ->> 'service_endpoint' = $9
           AND metadata ->> 'didcomm_message_id' = $10
           AND metadata ->> 'encrypted_message' = $11",
    )
    .bind(status)
    .bind(last_error)
    .bind(claim.delivery_id())
    .bind(&pending.credential.id)
    .bind(&pending.transaction.id)
    .bind(&pending.transaction.organization_id)
    .bind(claim.attempt_id())
    .bind(&pending.delivery.holder_did)
    .bind(&pending.delivery.service_endpoint)
    .bind(&pending.delivery.message_id)
    .bind(&pending.delivery.encrypted_message)
    .execute(pool)
    .await
    .map_err(repository_error)?;
    if updated.rows_affected() != 1 {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    Ok(())
}

async fn prepare_application_projection(
    database: &mut Transaction<'_, Postgres>,
    application_id: Option<&str>,
    organization_id: &str,
    credential_id: &str,
    transaction_id: &str,
    renewal_source: Option<&str>,
) -> Result<Option<ApplicationProjection>, CredentialIssuanceError> {
    let renewal_source = renewal_source_id(renewal_source);
    let Some(application_id) = application_id else {
        return Ok(None);
    };
    if application_id.trim().is_empty() {
        return Err(CredentialIssuanceError::ApplicationEligibilityDenied);
    }
    let application = sqlx::query(
        "SELECT id, organization_id, credential_id, integration_context, issuance_transaction_id, status
         FROM issuance_service.applications
         WHERE id = $1 AND organization_id = $2 FOR UPDATE",
    )
    .bind(application_id)
    .bind(organization_id)
    .fetch_optional(&mut **database)
    .await
    .map_err(repository_error)?;
    let Some(application) = application else {
        return Err(CredentialIssuanceError::ApplicationEligibilityDenied);
    };
    let integration = get::<Value>(&application, "integration_context")?;
    if !integration.as_object().is_some_and(|context| {
        context
            .keys()
            .all(|key| matches!(key.as_str(), "delivery" | "delivery_mode"))
    }) || get::<String>(&application, "status")? != "approved"
        || get::<Option<String>>(&application, "issuance_transaction_id")?.as_deref()
            != Some(transaction_id)
    {
        return Err(CredentialIssuanceError::ApplicationEligibilityDenied);
    }
    if let Some(source_id) = renewal_source {
        let lineage: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM issuance_service.issued_credentials source
             JOIN issuance_service.issuance_transactions original
               ON original.id=source.transaction_id AND original.organization_id=source.organization_id
             JOIN issuance_service.issuance_transactions successor
               ON successor.id=$3 AND successor.organization_id=source.organization_id
              AND successor.renewal_of_credential_id=source.id AND successor.application_id=$4
             WHERE source.id=$1 AND source.organization_id=$2 AND original.application_id=$4)",
        ).bind(source_id).bind(organization_id).bind(transaction_id).bind(application_id)
          .fetch_one(&mut **database).await.map_err(repository_error)?;
        if !lineage
            || get::<Option<String>>(&application, "issuance_transaction_id")?.as_deref()
                != Some(transaction_id)
        {
            return Err(CredentialIssuanceError::RepositoryUnavailable);
        }
    }
    let current_credential = get::<Option<String>>(&application, "credential_id")?;
    if current_credential
        .as_deref()
        .is_some_and(|value| value != credential_id && Some(value) != renewal_source)
    {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    Ok(Some(ApplicationProjection {
        application_id: application_id.to_owned(),
        organization_id: organization_id.to_owned(),
        renewal_source: renewal_source.map(str::to_owned),
    }))
}

async fn apply_application_projection(
    database: &mut Transaction<'_, Postgres>,
    projection: Option<&ApplicationProjection>,
    credential: &IssuedCredential,
) -> Result<(), CredentialIssuanceError> {
    let Some(projection) = projection else {
        return Ok(());
    };
    let application = sqlx::query(
        "UPDATE issuance_service.applications SET credential_id = $3, updated_at = $4
         WHERE id = $1 AND organization_id = $2
           AND (credential_id IS NULL OR credential_id = $3 OR credential_id = $5)",
    )
    .bind(&projection.application_id)
    .bind(&projection.organization_id)
    .bind(&credential.id)
    .bind(credential.issued_at)
    .bind(&projection.renewal_source)
    .execute(&mut **database)
    .await
    .map_err(repository_error)?;
    if application.rows_affected() != 1 {
        return Err(CredentialIssuanceError::RepositoryUnavailable);
    }
    Ok(())
}

fn renewal_source_id(value: Option<&str>) -> Option<&str> {
    // Historical ordinary rows can contain blank links. Meaningful identity
    // bytes are not trimmed or otherwise rewritten by this consistency guard.
    value.filter(|id| !id.trim().is_empty())
}

fn json_map(row: &PgRow, name: &str) -> Result<Map<String, Value>, CredentialIssuanceError> {
    get::<Value>(row, name)?
        .as_object()
        .cloned()
        .ok_or(CredentialIssuanceError::RepositoryUnavailable)
}

fn json_vec<T>(row: &PgRow, name: &str) -> Result<Vec<T>, CredentialIssuanceError>
where
    T: serde::de::DeserializeOwned,
{
    serde_json::from_value(get::<Option<Value>>(row, name)?.unwrap_or_else(|| json!([])))
        .map_err(|cause| row_conversion_error(name, cause))
}

fn get<'row, T>(row: &'row PgRow, name: &str) -> Result<T, CredentialIssuanceError>
where
    T: sqlx::Decode<'row, Postgres> + sqlx::Type<Postgres>,
{
    row.try_get(name).map_err(|cause| {
        error!(%cause, column = name, "credential repository row is invalid");
        CredentialIssuanceError::RepositoryUnavailable
    })
}

fn row_conversion_error(name: &str, cause: serde_json::Error) -> CredentialIssuanceError {
    error!(%cause, column = name, "credential repository JSON is invalid");
    CredentialIssuanceError::RepositoryUnavailable
}

fn repository_error(cause: sqlx::Error) -> CredentialIssuanceError {
    error!(%cause, "credential repository query failed");
    CredentialIssuanceError::RepositoryUnavailable
}

#[cfg(test)]
mod tests {
    use super::{authorization_transaction_id, renewal_source_id};

    #[test]
    fn renewal_lineage_treats_only_absent_or_blank_links_as_absent() {
        for value in [None, Some(""), Some(" \t\n")] {
            assert_eq!(renewal_source_id(value), None);
        }
        for value in ["source", " source", "source ", "other-source"] {
            assert_eq!(renewal_source_id(Some(value)), Some(value));
        }
        assert_ne!(
            renewal_source_id(Some(" source")),
            renewal_source_id(Some("source"))
        );
    }

    #[test]
    fn authorization_transaction_identity_matches_the_python_contract() {
        assert_eq!(
            authorization_transaction_id("authorization-session-race"),
            "dca62a6b-abc0-590d-906b-2582303615e5"
        );
    }

    #[test]
    fn authorization_transaction_identity_preserves_session_bytes() {
        // Independent UUID-v5 vectors retain the existing Python contract.
        for (session, expected) in [
            ("", "f2748c94-ac3a-55be-bfaa-50ac29c8a56e"),
            (
                "authorization-session-other",
                "8e63872b-80ac-5026-ad0a-146587f73a60",
            ),
            (
                " authorization-session-race",
                "02d92c0f-5325-5e96-9cc6-7da0e1af66d8",
            ),
            (
                "authorization-session-race ",
                "902e66f6-d815-5764-beb1-10cfa18cc53d",
            ),
            ("café/雪", "93931080-f4b8-54ea-92e7-a6e844ff2bc8"),
            ("x\0y", "00d4e6d1-f5ab-5990-a94e-ca70f71d713a"),
        ] {
            assert_eq!(authorization_transaction_id(session), expected);
        }
    }
}

fn supported_application_delivery_context(context: &Value) -> bool {
    context.as_object().is_some_and(|context| {
        context
            .keys()
            .all(|key| matches!(key.as_str(), "delivery" | "delivery_mode"))
    })
}
#[cfg(test)]
mod application_context_tests {
    use super::supported_application_delivery_context;
    use serde_json::json;
    #[test]
    fn only_platform_delivery_context_is_supported() {
        assert!(supported_application_delivery_context(&json!({})));
        assert!(supported_application_delivery_context(
            &json!({"delivery_mode":"wallet_only"})
        ));
        for context in [
            json!(null),
            json!([]),
            json!({"canvas":{}}),
            json!({"provider":{}}),
        ] {
            assert!(!supported_application_delivery_context(&context));
        }
    }
}
