use std::sync::Arc;

use async_trait::async_trait;
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use marty_oid4vp_contract::trust_authority::{
    CredentialAuthoritySnapshotRequestV1, CredentialTrustEvaluationRequestV1,
};
use marty_service_contracts::utc_timestamp;
use mmf_security::ServiceTokenAuthenticator;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Map, Value};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    application::validate_registry_sources_for_decision, Change, CreateProfileInput, IssuerEntity,
    IssuerEntityPatch, OrganizationProfilePatch, OrganizationTrustProfile, ProfilePatch,
    RelationshipPatch, RevocationPolicy, TimePolicy, TrustAnchorType, TrustProfile,
    TrustProfileApplication, TrustProfileApplicationError, TrustProfileIssuer,
    TrustProfileRepository, TrustProfileStatus, TrustPurpose, TrustRegistryEntry, TrustSource,
    TrustSourceType, TrustedAssertionFormat, ValidationRules,
};

#[derive(Clone, Debug, thiserror::Error)]
pub enum TrustRegistrySyncError {
    #[error("TRUST_PROFILE.REGISTRY_SYNC_UNAVAILABLE")]
    Unavailable,
    #[error("TRUST_PROFILE.REGISTRY_SYNC_FAILED: {0}")]
    Failed(String),
}

#[async_trait]
pub trait TrustRegistrySynchronizer: Send + Sync {
    async fn synchronize(&self, profile: TrustProfile) -> Result<Value, TrustRegistrySyncError>;
}

#[derive(Clone)]
pub struct TrustProfileHttpState {
    pub flow_owner: Option<Arc<crate::managed_flow_verifier::transport::FlowOwnerClient>>,
    pub application: Arc<TrustProfileApplication>,
    pub repository: Arc<dyn TrustProfileRepository>,
    pub service_authenticator: Arc<ServiceTokenAuthenticator>,
    pub internal_api_key: Option<Arc<str>>,
    pub registry_synchronizer: Arc<dyn TrustRegistrySynchronizer>,
}

/// Only the managed owner operations are exposed on the direct HTTPS listener.
pub fn trust_credential_authority_router(state: TrustProfileHttpState) -> Router {
    credential_authority_routes().with_state(state)
}

fn credential_authority_routes() -> Router<TrustProfileHttpState> {
    Router::new()
        .route(
            "/internal/v1/trust-profiles/{profile_id}/wallet-issuer-authority",
            get(wallet_issuer_authority),
        )
        .route(
            "/internal/v1/trust-profiles/{profile_id}/wallet-managed-verifier-authority",
            get(wallet_managed_verifier_authority),
        )
        .route(
            "/internal/v1/trust-profiles/{profile_id}/wallet-verifier-authority",
            get(wallet_verifier_authority),
        )
        .route(
            "/internal/v1/trust-profiles/{profile_id}/wallet-verifier-profile-admission",
            get(wallet_verifier_profile_admission),
        )
        .route(
            "/internal/v1/trust-profiles/{profile_id}/credential-authority-snapshot",
            post(credential_authority_snapshot),
        )
        .route(
            "/internal/v1/trust-profiles/{profile_id}/credential-trust-evaluations",
            post(credential_trust_evaluation),
        )
        .layer(axum::extract::DefaultBodyLimit::max(
            marty_oid4vp_contract::MAX_FROZEN_REQUEST_BYTES,
        ))
}

pub fn trust_profile_router(state: TrustProfileHttpState) -> Router {
    Router::new()
        .route(
            "/v1/organizations/{organization_id}/trust-profiles",
            get(list_organization_profiles).post(create_organization_profile),
        )
        .route(
            "/v1/organizations/{organization_id}/trust-profiles/{profile_id}",
            get(get_organization_profile).put(update_organization_profile),
        )
        .route(
            "/v1/trust-profiles",
            get(list_profiles).post(create_profile),
        )
        .route(
            "/v1/trust-profiles/{profile_id}",
            get(get_profile)
                .patch(update_profile)
                .delete(delete_profile),
        )
        .route(
            "/v1/trust-profiles/{profile_id}/activate",
            post(activate_profile),
        )
        .route(
            "/v1/trust-profiles/{profile_id}/suspend",
            post(suspend_profile),
        )
        .route(
            "/v1/trust-profiles/{profile_id}/registry-sync",
            post(synchronize_profile),
        )
        .route(
            "/v1/trust-profiles/{profile_id}/issuers",
            get(list_relationships).post(add_relationship),
        )
        .route(
            "/v1/trust-profiles/{profile_id}/issuers/{issuer_id}",
            get(get_relationship)
                .patch(update_relationship)
                .delete(delete_relationship),
        )
        .route(
            "/internal/v1/trust-profiles/{profile_id}",
            get(internal_profile),
        )
        .merge(credential_authority_routes())
        .route(
            "/internal/v1/trust-profiles/{profile_id}/wallet-issuer-keys",
            get(wallet_issuer_keys),
        )
        .route(
            "/internal/v1/resource-owners/trust-profiles/{profile_id}",
            get(profile_owner),
        )
        .route(
            "/internal/v1/resource-owners/issuer-entities/{issuer_entity_id}",
            get(issuer_owner),
        )
        .route("/v1/trust-frameworks", get(list_frameworks))
        .route("/v1/trust-frameworks/{framework_id}", get(get_framework))
        .route("/v1/trust-registry/sync", get(public_registry_sync))
        .route("/v1/trust-registry/csca", get(list_csca))
        .route("/v1/trust-registry/dsc", get(list_dsc))
        .route(
            "/v1/trust-registry/csca/{country_code}",
            get(list_country_csca),
        )
        .route("/v1/trust-registry/status", get(registry_status))
        .route(
            "/v1/issuer-entities",
            get(list_issuer_entities).post(create_issuer_entity),
        )
        .route(
            "/v1/issuer-entities/{issuer_entity_id}",
            get(get_issuer_entity)
                .patch(update_issuer_entity)
                .delete(delete_issuer_entity),
        )
        .with_state(state)
}

#[derive(Debug)]
pub struct TrustProfileHttpError {
    status: StatusCode,
    detail: String,
}

impl IntoResponse for TrustProfileHttpError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({"detail": self.detail}))).into_response()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrySyncConfigInput {
    protocol: String,
    refresh_interval_hours: u16,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustSourceInput {
    #[serde(default, deserialize_with = "present_optional")]
    id: Option<Option<Uuid>>,
    source_type: String,
    #[serde(default, deserialize_with = "present_optional")]
    enabled: Option<Option<bool>>,
    #[serde(default, deserialize_with = "present_optional")]
    registered_verifier: Option<Option<crate::registered_verifier::RegisteredVerifier>>,
    #[serde(default, deserialize_with = "present_optional")]
    managed_flow_verifier: Option<Option<crate::managed_flow_verifier::ManagedFlowVerifier>>,
    url: Option<String>,
    certificate_pem: Option<String>,
    issuer_did: Option<String>,
    organization_id: Option<String>,
    verification_method_ids: Option<Vec<String>>,
    did_resolution: Option<marty_issuer_key_resolution::policy::DidResolutionPolicy>,
    purposes: Option<Vec<TrustPurpose>>,
    description: Option<String>,
    registry_sync: Option<RegistrySyncConfigInput>,
}

// Preserve explicit null so these controls remain rejected on legacy sources.
fn present_optional<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Some(Option::<T>::deserialize(deserializer)?))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TimePolicyInput {
    #[serde(default = "default_clock_skew")]
    clock_skew_seconds: u32,
    #[serde(default)]
    require_freshness: bool,
    freshness_window_seconds: Option<u32>,
    max_credential_age_seconds: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateProfileRequest {
    organization_id: String,
    name: String,
    description: Option<String>,
    #[serde(default = "default_profile_type")]
    profile_type: String,
    #[serde(default = "default_compliance")]
    compliance_status: String,
    trust_purposes: Option<Vec<TrustPurpose>>,
    #[serde(default)]
    trust_sources: Vec<TrustSourceInput>,
    validation_rules: Option<ValidationRules>,
    certificate_policy: Option<crate::CertificatePolicy>,
    allowed_algorithms: Option<Vec<String>>,
    min_key_size_rsa: Option<u16>,
    min_key_size_ec: Option<u16>,
    require_key_usage: Option<bool>,
    max_chain_depth: Option<u8>,
    allow_self_signed: Option<bool>,
    revocation_policy: Option<Value>,
    revocation_services: Option<Value>,
    revocation_profile_id: Option<String>,
    time_policy: Option<TimePolicyInput>,
    supported_formats: Option<Vec<String>>,
    trusted_assertion_formats: Option<Vec<TrustedAssertionFormat>>,
    allowed_issuers: Option<Vec<String>>,
    denied_issuers: Option<Vec<String>>,
    #[serde(default)]
    system_issuer_overrides: Map<String, Value>,
    #[serde(default)]
    compatible_compliance_codes: Vec<String>,
    verification_policy_set_id: Option<String>,
    #[serde(default)]
    auto_generated: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateOrganizationProfileRequest {
    framework_id: Uuid,
    name: String,
    display_name: Option<String>,
    description: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    use_case_tags: Vec<String>,
    #[serde(default = "default_compliance")]
    compliance_status: String,
    #[serde(default)]
    auto_generated: bool,
    revocation_policy: Option<Value>,
    time_policy: Option<Value>,
    allowed_algorithms: Option<Vec<String>>,
    allowed_formats: Option<Vec<String>>,
    allowed_issuers: Option<Vec<String>>,
    denied_issuers: Option<Vec<String>>,
    jurisdiction_filter: Option<Vec<String>>,
    #[serde(default = "empty_object")]
    metadata: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRelationshipRequest {
    issuer_id: Uuid,
    #[serde(default = "default_trust_level")]
    trust_level: u8,
    #[serde(default = "default_relationship_status")]
    relationship_status: String,
    #[serde(default = "default_cascade_policy")]
    cascade_revocation_policy: String,
    #[serde(default = "empty_object")]
    metadata: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateIssuerRequest {
    organization_id: String,
    issuer_id: String,
    #[serde(default = "default_issuer_type")]
    issuer_type: String,
    display_name: String,
    description: Option<String>,
    #[serde(default = "default_issuer_compliance")]
    compliance_status: String,
    accreditation_body: Option<String>,
    #[serde(default)]
    accreditations: Vec<String>,
    accreditation_date: Option<String>,
    valid_from: Option<String>,
    valid_until: Option<String>,
    trust_anchor_id: Option<String>,
    #[serde(default = "empty_object")]
    metadata: Value,
}

#[derive(Debug, Default, Deserialize)]
struct ListProfilesQuery {
    organization_id: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
struct RegistryQuery {
    since: Option<String>,
}

async fn create_profile(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Json(raw): Json<Value>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let user_id = trusted_user(&state, &headers)?;
    let allowed_was_provided = raw.get("allowed_issuers").is_some();
    reject_conflicting_validation_rules(&raw)?;
    let input: CreateProfileRequest = decode(raw)?;
    let now = OffsetDateTime::now_utc();
    let trust_purposes = input.trust_purposes;
    let credential_purpose = trust_purposes
        .as_ref()
        .is_none_or(|purposes| purposes.contains(&TrustPurpose::CredentialIssuer));
    let supported_formats = input
        .supported_formats
        .unwrap_or_else(|| {
            if credential_purpose {
                default_formats()
            } else {
                vec![]
            }
        })
        .into_iter()
        .map(|value| value.to_ascii_uppercase())
        .collect();
    let profile = TrustProfile {
        certificate_policy: input.certificate_policy,
        id: Uuid::new_v4(),
        organization_id: input.organization_id,
        name: input.name,
        description: input.description,
        status: TrustProfileStatus::Draft,
        profile_type: parse_enum(&input.profile_type, "profile_type")?,
        compliance_status: parse_enum(&input.compliance_status, "compliance_status")?,
        trust_purposes,
        trust_sources: input
            .trust_sources
            .into_iter()
            .map(trust_source)
            .collect::<Result<_, _>>()?,
        validation_rules: validation_rules(
            input.validation_rules,
            input.allowed_algorithms,
            input.min_key_size_rsa,
            input.min_key_size_ec,
            input.require_key_usage,
            input.max_chain_depth,
            input.allow_self_signed,
        ),
        allowed_issuers: input.allowed_issuers,
        denied_issuers: input.denied_issuers,
        system_issuer_overrides: input.system_issuer_overrides,
        compatible_compliance_codes: input.compatible_compliance_codes,
        verification_policy_set_id: input.verification_policy_set_id,
        auto_generated: input.auto_generated,
        revocation_policy: revocation_policy(
            input.revocation_policy.as_ref(),
            input.revocation_services.as_ref(),
            RevocationPolicy::default(),
        )?,
        revocation_profile_id: input.revocation_profile_id,
        time_policy: input
            .time_policy
            .map(time_policy)
            .transpose()?
            .unwrap_or_default(),
        supported_formats,
        trusted_assertion_formats: input.trusted_assertion_formats,
        created_at: now,
        updated_at: now,
    };
    let profile = state
        .application
        .create_profile(
            &user_id,
            CreateProfileInput {
                profile,
                allowed_issuers_was_provided: allowed_was_provided,
            },
        )
        .await
        .map_err(application_error)?;
    Ok(Json(profile_response(&profile)?))
}

async fn list_profiles(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Query(query): Query<ListProfilesQuery>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let user_id = trusted_user(&state, &headers)?;
    let organization_id = query
        .organization_id
        .as_deref()
        .ok_or_else(|| unprocessable("organization_id is required"))?;
    let profiles = state
        .application
        .profiles(
            &user_id,
            organization_id,
            query.offset.unwrap_or(0),
            query.limit.unwrap_or(100),
        )
        .await
        .map_err(application_error)?;
    Ok(Json(Value::Array(
        profiles
            .iter()
            .map(profile_response)
            .collect::<Result<Vec<_>, _>>()?,
    )))
}

async fn get_profile(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let profile = if let Some(actor) = gateway_api_key_actor(&state, &headers)? {
        state
            .application
            .profile_for_gateway_api_key(&actor, uuid(&profile_id, "profile_id")?)
            .await
    } else {
        let user_id = trusted_user(&state, &headers)?;
        state
            .application
            .profile(&user_id, uuid(&profile_id, "profile_id")?)
            .await
    }
    .map_err(application_error)?;
    Ok(Json(profile_response(&profile)?))
}

async fn update_profile(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
    Json(raw): Json<Value>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let user_id = trusted_user(&state, &headers)?;
    let profile_id = uuid(&profile_id, "profile_id")?;
    let current = state
        .application
        .profile(&user_id, profile_id)
        .await
        .map_err(application_error)?;
    let object = object(raw)?;
    reject_conflicting_validation_rules(&Value::Object(object.clone()))?;
    reject_unknown(
        &object,
        marty_service_contracts::trust_profile::UPDATE_FIELDS,
    )?;
    if object.is_empty() {
        return Err(unprocessable(
            "at least one Trust Profile field is required",
        ));
    }
    let validation_changed = [
        "validation_rules",
        "allowed_algorithms",
        "min_key_size_rsa",
        "min_key_size_ec",
        "require_key_usage",
        "max_chain_depth",
        "allow_self_signed",
    ]
    .iter()
    .any(|key| object.contains_key(*key));
    let validation_rules = if validation_changed {
        let nested = optional_field::<ValidationRules>(&object, "validation_rules")?;
        Change::Set(validation_rules(
            nested.or_else(|| Some(current.validation_rules.clone())),
            optional_field(&object, "allowed_algorithms")?,
            optional_field(&object, "min_key_size_rsa")?,
            optional_field(&object, "min_key_size_ec")?,
            optional_field(&object, "require_key_usage")?,
            optional_field(&object, "max_chain_depth")?,
            optional_field(&object, "allow_self_signed")?,
        ))
    } else {
        Change::Unchanged
    };
    let patch = ProfilePatch {
        certificate_policy: nullable_change(&object, "certificate_policy")?,
        name: required_change(&object, "name")?,
        description: nullable_change(&object, "description")?,
        profile_type: enum_change(&object, "profile_type")?,
        compliance_status: enum_change(&object, "compliance_status")?,
        trust_purposes: nullable_change(&object, "trust_purposes")?,
        trust_sources: trust_sources_change(&object)?,
        validation_rules,
        revocation_profile_id: nullable_change(&object, "revocation_profile_id")?,
        time_policy: time_policy_change(&object)?,
        supported_formats: uppercase_change(&object, "supported_formats")?,
        trusted_assertion_formats: nullable_change(&object, "trusted_assertion_formats")?,
        allowed_issuers: nullable_change(&object, "allowed_issuers")?,
        denied_issuers: nullable_change(&object, "denied_issuers")?,
        system_issuer_overrides: required_change(&object, "system_issuer_overrides")?,
        compatible_compliance_codes: required_change(&object, "compatible_compliance_codes")?,
        verification_policy_set_id: nullable_change(&object, "verification_policy_set_id")?,
        auto_generated: required_change(&object, "auto_generated")?,
        revocation_policy: if object.contains_key("revocation_policy")
            || object.contains_key("revocation_services")
        {
            Change::Set(revocation_policy(
                object.get("revocation_policy"),
                object.get("revocation_services"),
                current.revocation_policy.clone(),
            )?)
        } else {
            Change::Unchanged
        },
    };
    let profile = state
        .application
        .update_profile(&user_id, profile_id, patch, OffsetDateTime::now_utc())
        .await
        .map_err(application_error)?;
    Ok(Json(profile_response(&profile)?))
}

async fn activate_profile(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let actor = gateway_api_key_actor(&state, &headers)?;
    let profile = if let Some(actor) = actor {
        state
            .application
            .activate_profile_for_gateway_api_key(
                &actor,
                uuid(&profile_id, "profile_id")?,
                OffsetDateTime::now_utc(),
            )
            .await
    } else {
        state
            .application
            .activate_profile(
                &trusted_user(&state, &headers)?,
                uuid(&profile_id, "profile_id")?,
                OffsetDateTime::now_utc(),
            )
            .await
    }
    .map_err(application_error)?;
    Ok(Json(profile_response(&profile)?))
}

async fn suspend_profile(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let actor = gateway_api_key_actor(&state, &headers)?;
    let profile = if let Some(actor) = actor {
        state
            .application
            .suspend_profile_for_gateway_api_key(
                &actor,
                uuid(&profile_id, "profile_id")?,
                OffsetDateTime::now_utc(),
            )
            .await
    } else {
        state
            .application
            .suspend_profile(
                &trusted_user(&state, &headers)?,
                uuid(&profile_id, "profile_id")?,
                OffsetDateTime::now_utc(),
            )
            .await
    }
    .map_err(application_error)?;
    Ok(Json(profile_response(&profile)?))
}

async fn delete_profile(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    state
        .application
        .delete_profile(
            &trusted_user(&state, &headers)?,
            uuid(&profile_id, "profile_id")?,
        )
        .await
        .map_err(application_error)?;
    Ok(Json(json!({"success": true})))
}

async fn synchronize_profile(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let profile = state
        .application
        .profile(
            &trusted_user(&state, &headers)?,
            uuid(&profile_id, "profile_id")?,
        )
        .await
        .map_err(application_error)?;
    let result = state
        .registry_synchronizer
        .synchronize(profile)
        .await
        .map_err(|error| unavailable(error.to_string()))?;
    Ok(Json(result))
}

async fn create_organization_profile(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(organization_id): Path<String>,
    Json(raw): Json<Value>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let user_id = trusted_user(&state, &headers)?;
    let input: CreateOrganizationProfileRequest = decode(raw)?;
    let now = OffsetDateTime::now_utc();
    let profile = OrganizationTrustProfile {
        id: Uuid::new_v4(),
        organization_id,
        framework_id: input.framework_id,
        name: input.name,
        display_name: input.display_name,
        description: input.description,
        enabled: input.enabled,
        use_case_tags: input.use_case_tags,
        compliance_status: parse_enum(&input.compliance_status, "compliance_status")?,
        auto_generated: input.auto_generated,
        revocation_policy: input.revocation_policy,
        time_policy: input.time_policy,
        allowed_algorithms: input.allowed_algorithms,
        allowed_formats: uppercase(input.allowed_formats),
        allowed_issuers: input.allowed_issuers,
        denied_issuers: input.denied_issuers,
        jurisdiction_filter: input.jurisdiction_filter,
        metadata: input.metadata,
        created_at: now,
        updated_at: now,
    };
    let profile = state
        .application
        .create_organization_profile(&user_id, profile)
        .await
        .map_err(application_error)?;
    Ok(Json(serialize_without_nulls(&profile)))
}

async fn list_organization_profiles(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(organization_id): Path<String>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let profiles = state
        .application
        .organization_profiles(&trusted_user(&state, &headers)?, &organization_id)
        .await
        .map_err(application_error)?;
    Ok(Json(Value::Array(
        profiles.iter().map(serialize_without_nulls).collect(),
    )))
}

async fn get_organization_profile(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path((organization_id, profile_id)): Path<(String, String)>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let profile = state
        .application
        .organization_profile(
            &trusted_user(&state, &headers)?,
            &organization_id,
            uuid(&profile_id, "profile_id")?,
        )
        .await
        .map_err(application_error)?;
    Ok(Json(serialize_without_nulls(&profile)))
}

async fn update_organization_profile(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path((organization_id, profile_id)): Path<(String, String)>,
    Json(raw): Json<Value>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let object = object(raw)?;
    reject_unknown(
        &object,
        &[
            "name",
            "display_name",
            "description",
            "enabled",
            "use_case_tags",
            "compliance_status",
            "auto_generated",
            "revocation_policy",
            "time_policy",
            "allowed_algorithms",
            "allowed_formats",
            "allowed_issuers",
            "denied_issuers",
            "jurisdiction_filter",
            "metadata",
        ],
    )?;
    if object.is_empty() {
        return Err(unprocessable(
            "at least one organization Trust Profile field is required",
        ));
    }
    let patch = OrganizationProfilePatch {
        name: required_change(&object, "name")?,
        display_name: nullable_change(&object, "display_name")?,
        description: nullable_change(&object, "description")?,
        enabled: required_change(&object, "enabled")?,
        use_case_tags: required_change(&object, "use_case_tags")?,
        compliance_status: enum_change(&object, "compliance_status")?,
        auto_generated: required_change(&object, "auto_generated")?,
        revocation_policy: nullable_change(&object, "revocation_policy")?,
        time_policy: nullable_change(&object, "time_policy")?,
        allowed_algorithms: nullable_change(&object, "allowed_algorithms")?,
        allowed_formats: nullable_uppercase_change(&object, "allowed_formats")?,
        allowed_issuers: nullable_change(&object, "allowed_issuers")?,
        denied_issuers: nullable_change(&object, "denied_issuers")?,
        jurisdiction_filter: nullable_change(&object, "jurisdiction_filter")?,
        metadata: required_change(&object, "metadata")?,
    };
    let profile = state
        .application
        .update_organization_profile(
            &trusted_user(&state, &headers)?,
            &organization_id,
            uuid(&profile_id, "profile_id")?,
            patch,
            OffsetDateTime::now_utc(),
        )
        .await
        .map_err(application_error)?;
    Ok(Json(serialize_without_nulls(&profile)))
}

async fn add_relationship(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
    Json(raw): Json<Value>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let input: CreateRelationshipRequest = decode(raw)?;
    let now = OffsetDateTime::now_utc();
    let relationship = TrustProfileIssuer {
        id: Uuid::new_v4(),
        trust_profile_id: uuid(&profile_id, "profile_id")?,
        issuer_id: input.issuer_id,
        trust_level: input.trust_level,
        relationship_status: parse_enum(&input.relationship_status, "relationship_status")?,
        cascade_revocation_policy: parse_enum(
            &input.cascade_revocation_policy,
            "cascade_revocation_policy",
        )?,
        metadata: input.metadata,
        created_at: now,
        updated_at: now,
    };
    let relationship = state
        .application
        .add_relationship(&trusted_user(&state, &headers)?, relationship)
        .await
        .map_err(application_error)?;
    Ok(Json(serialize_without_nulls(&relationship)))
}

async fn list_relationships(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
    Query(query): Query<ListProfilesQuery>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let relationships = state
        .application
        .relationships(
            &trusted_user(&state, &headers)?,
            uuid(&profile_id, "profile_id")?,
            query.offset.unwrap_or(0),
            query.limit.unwrap_or(100),
        )
        .await
        .map_err(application_error)?;
    Ok(Json(Value::Array(
        relationships.iter().map(serialize_without_nulls).collect(),
    )))
}

async fn get_relationship(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path((profile_id, issuer_id)): Path<(String, String)>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let relationship = state
        .application
        .relationship(
            &trusted_user(&state, &headers)?,
            uuid(&profile_id, "profile_id")?,
            uuid(&issuer_id, "issuer_id")?,
        )
        .await
        .map_err(application_error)?;
    Ok(Json(serialize_without_nulls(&relationship)))
}

async fn update_relationship(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path((profile_id, issuer_id)): Path<(String, String)>,
    Json(raw): Json<Value>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let object = object(raw)?;
    reject_unknown(
        &object,
        marty_service_contracts::trust_profile::RELATIONSHIP_UPDATE_FIELDS,
    )?;
    if object.is_empty() {
        return Err(unprocessable(
            "at least one trust relationship field is required",
        ));
    }
    let patch = RelationshipPatch {
        trust_level: required_change(&object, "trust_level")?,
        relationship_status: enum_change(&object, "relationship_status")?,
        cascade_revocation_policy: enum_change(&object, "cascade_revocation_policy")?,
        metadata: required_change(&object, "metadata")?,
    };
    let relationship = state
        .application
        .update_relationship(
            &trusted_user(&state, &headers)?,
            uuid(&profile_id, "profile_id")?,
            uuid(&issuer_id, "issuer_id")?,
            patch,
            OffsetDateTime::now_utc(),
        )
        .await
        .map_err(application_error)?;
    Ok(Json(serialize_without_nulls(&relationship)))
}

async fn delete_relationship(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path((profile_id, issuer_id)): Path<(String, String)>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    state
        .application
        .delete_relationship(
            &trusted_user(&state, &headers)?,
            uuid(&profile_id, "profile_id")?,
            uuid(&issuer_id, "issuer_id")?,
        )
        .await
        .map_err(application_error)?;
    Ok(Json(json!({"success": true})))
}

async fn create_issuer_entity(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Json(raw): Json<Value>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let input: CreateIssuerRequest = decode(raw)?;
    let now = OffsetDateTime::now_utc();
    let issuer = IssuerEntity {
        id: Uuid::new_v4(),
        organization_id: Some(input.organization_id),
        issuer_id: input.issuer_id,
        issuer_type: parse_enum(&input.issuer_type, "issuer_type")?,
        display_name: input.display_name,
        description: input.description,
        is_system_issuer: false,
        compliance_status: parse_enum(&input.compliance_status, "compliance_status")?,
        accreditation_body: input.accreditation_body,
        accreditations: input.accreditations,
        accreditation_date: optional_datetime(input.accreditation_date.as_deref())?,
        valid_from: optional_datetime(input.valid_from.as_deref())?.unwrap_or(now),
        valid_until: optional_datetime(input.valid_until.as_deref())?,
        trust_anchor_id: input.trust_anchor_id,
        revoked_at: None,
        revocation_reason: None,
        revoked_by: None,
        metadata: input.metadata,
        created_at: now,
        updated_at: now,
    };
    let issuer = state
        .application
        .create_issuer_entity(&trusted_user(&state, &headers)?, issuer)
        .await
        .map_err(application_error)?;
    Ok(Json(serialize_without_nulls(&issuer)))
}

async fn list_issuer_entities(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Query(query): Query<ListProfilesQuery>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let issuers = state
        .application
        .issuer_entities(
            &trusted_user(&state, &headers)?,
            query.organization_id.as_deref(),
        )
        .await
        .map_err(application_error)?;
    Ok(Json(Value::Array(
        issuers.iter().map(serialize_without_nulls).collect(),
    )))
}

async fn get_issuer_entity(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(issuer_id): Path<String>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let issuer = state
        .application
        .issuer_entity(
            &trusted_user(&state, &headers)?,
            uuid(&issuer_id, "issuer_entity_id")?,
        )
        .await
        .map_err(application_error)?;
    Ok(Json(serialize_without_nulls(&issuer)))
}

async fn update_issuer_entity(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(issuer_id): Path<String>,
    Json(raw): Json<Value>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let object = object(raw)?;
    reject_unknown(
        &object,
        marty_service_contracts::trust_profile::ISSUER_UPDATE_FIELDS,
    )?;
    let organization_id = required_field::<String>(&object, "organization_id")?;
    if object.len() == 1 {
        return Err(unprocessable(
            "at least one issuer entity field is required",
        ));
    }
    let patch = IssuerEntityPatch {
        display_name: required_change(&object, "display_name")?,
        description: nullable_change(&object, "description")?,
        issuer_type: enum_change(&object, "issuer_type")?,
        compliance_status: enum_change(&object, "compliance_status")?,
        accreditation_body: nullable_change(&object, "accreditation_body")?,
        accreditations: required_change(&object, "accreditations")?,
        accreditation_date: nullable_datetime_change(&object, "accreditation_date")?,
        valid_from: datetime_change(&object, "valid_from")?,
        valid_until: nullable_datetime_change(&object, "valid_until")?,
        trust_anchor_id: nullable_change(&object, "trust_anchor_id")?,
        metadata: required_change(&object, "metadata")?,
        revocation_reason: optional_field(&object, "revocation_reason")?,
    };
    let issuer = state
        .application
        .update_issuer_entity(
            &trusted_user(&state, &headers)?,
            &organization_id,
            uuid(&issuer_id, "issuer_entity_id")?,
            patch,
            OffsetDateTime::now_utc(),
        )
        .await
        .map_err(application_error)?;
    Ok(Json(serialize_without_nulls(&issuer)))
}

async fn delete_issuer_entity(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(issuer_id): Path<String>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    state
        .application
        .delete_issuer_entity(
            &trusted_user(&state, &headers)?,
            uuid(&issuer_id, "issuer_entity_id")?,
        )
        .await
        .map_err(application_error)?;
    Ok(Json(json!({"success": true})))
}

async fn list_frameworks(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
) -> Result<Json<Value>, TrustProfileHttpError> {
    trusted_user(&state, &headers)?;
    let frameworks = state
        .application
        .frameworks()
        .await
        .map_err(application_error)?;
    Ok(Json(Value::Array(
        frameworks.iter().map(serialize_without_nulls).collect(),
    )))
}

async fn get_framework(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(framework_id): Path<String>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    trusted_user(&state, &headers)?;
    let framework = state
        .application
        .framework(uuid(&framework_id, "framework_id")?)
        .await
        .map_err(application_error)?;
    Ok(Json(serialize_without_nulls(&framework)))
}

async fn public_registry_sync(
    State(state): State<TrustProfileHttpState>,
    Query(query): Query<RegistryQuery>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let since = query
        .since
        .as_deref()
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| bad_request("Invalid sync token"))
        })
        .transpose()?;
    let entries = state
        .application
        .registry_entries(None, None, true, since)
        .await
        .map_err(application_error)?;
    let status = state
        .application
        .registry_status()
        .await
        .map_err(application_error)?;
    Ok(Json(json!({
        "sync_token": status.current_sequence.to_string(),
        "sequence": status.current_sequence,
        "entries": entries.iter().map(registry_entry_response).collect::<Vec<_>>(),
        "has_more": false,
        "generated_at": utc_timestamp::format(OffsetDateTime::now_utc()).expect("valid UTC timestamp"),
    })))
}

async fn list_csca(
    State(state): State<TrustProfileHttpState>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    registry_entries_response(&state, Some(TrustAnchorType::Csca), None).await
}

async fn list_dsc(
    State(state): State<TrustProfileHttpState>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    registry_entries_response(&state, Some(TrustAnchorType::Dsc), None).await
}

async fn list_country_csca(
    State(state): State<TrustProfileHttpState>,
    Path(country): Path<String>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    registry_entries_response(
        &state,
        Some(TrustAnchorType::Csca),
        Some(country.to_ascii_uppercase()),
    )
    .await
}

async fn registry_entries_response(
    state: &TrustProfileHttpState,
    anchor_type: Option<TrustAnchorType>,
    country: Option<String>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let entries = state
        .application
        .registry_entries(anchor_type, country.as_deref(), true, None)
        .await
        .map_err(application_error)?;
    Ok(Json(Value::Array(
        entries.iter().map(registry_entry_response).collect(),
    )))
}

async fn registry_status(
    State(state): State<TrustProfileHttpState>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    let status = state
        .application
        .registry_status()
        .await
        .map_err(application_error)?;
    Ok(Json(json!({
        "status": "healthy",
        "current_sequence": status.current_sequence,
        "total_entries": status.total_entries,
        "current_entries": status.current_entries,
        "csca_entries": status.csca_entries,
        "dsc_entries": status.dsc_entries,
        "generated_at": utc_timestamp::format(OffsetDateTime::now_utc()).expect("valid UTC timestamp"),
    })))
}

async fn credential_authority_snapshot(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<Uuid>,
    Json(request): Json<CredentialAuthoritySnapshotRequestV1>,
) -> Result<Response, TrustProfileHttpError> {
    credential_authority_service(&state, &headers)?;
    request
        .validate()
        .map_err(|_| unprocessable("TRUST_PROFILE.INVALID_CREDENTIAL_AUTHORITY_REQUEST"))?;
    let snapshot = state
        .repository
        .credential_authority_snapshot(&request.organization_id, profile_id)
        .await
        .map_err(repository_error)?
        .ok_or_else(|| not_found("Trust Profile not found"))?;
    // Revision allocation includes unsupported settings; rejection happens only
    // after that observation is durably recorded by the owner repository.
    crate::credential_authority::validate_supported_configuration(&snapshot.basis)
        .map_err(credential_authority_error)?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(snapshot),
    )
        .into_response())
}

async fn credential_trust_evaluation(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<Uuid>,
    Json(request): Json<CredentialTrustEvaluationRequestV1>,
) -> Result<Response, TrustProfileHttpError> {
    credential_authority_service(&state, &headers)?;
    request
        .validate()
        .map_err(|_| unprocessable("TRUST_PROFILE.INVALID_CREDENTIAL_AUTHORITY_REQUEST"))?;
    if request.expected_profile.id != profile_id.to_string() {
        return Err(unprocessable(
            "TRUST_PROFILE.INVALID_CREDENTIAL_AUTHORITY_REQUEST",
        ));
    }
    let snapshot = state
        .repository
        .credential_authority_snapshot(&request.organization_id, profile_id)
        .await
        .map_err(repository_error)?
        .ok_or_else(|| not_found("Trust Profile not found"))?;
    let result = crate::credential_authority::evaluate_credential_authority(
        &snapshot,
        &request,
        OffsetDateTime::now_utc(),
    )
    .map_err(credential_authority_error)?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(result),
    )
        .into_response())
}

fn credential_authority_service(
    state: &TrustProfileHttpState,
    headers: &HeaderMap,
) -> Result<(), TrustProfileHttpError> {
    if !state.service_authenticator.is_configured()
        || headers.get_all("x-service-token").iter().count() != 1
    {
        return Err(unauthorized(
            "TRUST_PROFILE.SERVICE_AUTHENTICATION_REQUIRED",
        ));
    }
    internal_service(state, headers)
}

fn credential_authority_error(
    error: crate::credential_authority::CredentialAuthorityError,
) -> TrustProfileHttpError {
    use crate::credential_authority::CredentialAuthorityError;
    match error {
        CredentialAuthorityError::InvalidRequest
        | CredentialAuthorityError::UnsupportedConfiguration => unprocessable(error.to_string()),
        CredentialAuthorityError::RevisionMismatch => conflict(error.to_string()),
        CredentialAuthorityError::Unavailable => unavailable(error.to_string()),
    }
}

async fn internal_profile(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    internal_service(&state, &headers)?;
    let profile = state
        .repository
        .profile_by_id(uuid(&profile_id, "profile_id")?)
        .await
        .map_err(repository_error)?
        .ok_or_else(|| not_found("Trust Profile not found"))?;
    validate_registry_sources_for_decision(&profile, OffsetDateTime::now_utc())
        .map_err(decision_error)?;
    let relationships = state
        .repository
        .profile_issuers(profile.id)
        .await
        .map_err(repository_error)?;
    let mut decisions = Vec::with_capacity(relationships.len());
    for relationship in relationships {
        let mut issuer = state
            .repository
            .issuer_entity_by_id(relationship.issuer_id)
            .await
            .map_err(repository_error)?
            .ok_or_else(|| {
                unavailable("Trust Profile contains an unresolved issuer relationship")
            })?;
        if issuer.organization_id.as_deref() != Some(&profile.organization_id)
            && !(issuer.organization_id.is_none() && issuer.is_system_issuer)
        {
            return Err(unavailable(
                "Trust Profile contains a cross-organization issuer relationship",
            ));
        }
        state
            .application
            .ensure_decision_issuer_verification_keys(&mut issuer)
            .await
            .map_err(application_error)?;
        let keys = issuer
            .metadata
            .get("verification_keys")
            .cloned()
            .unwrap_or_else(|| Value::Array(vec![]));
        valid_verification_keys(&keys)?;
        decisions.push(json!({
            "issuer_id": issuer.issuer_id,
            "trust_level": relationship.trust_level,
            "relationship_status": relationship.relationship_status,
            "compliance_status": issuer.compliance_status,
            "accreditation_body": issuer.accreditation_body,
            "accreditations": issuer.accreditations,
            "valid_from": utc_timestamp::format(issuer.valid_from).expect("valid UTC timestamp"),
            "valid_until": issuer.valid_until.map(|value| utc_timestamp::format(value).expect("valid UTC timestamp")),
            "revoked_at": issuer.revoked_at.map(|value| utc_timestamp::format(value).expect("valid UTC timestamp")),
            "verification_keys": keys,
        }));
    }
    let mut response = profile_response(&profile)?;
    response
        .as_object_mut()
        .expect("profile response is an object")
        .insert("issuer_relationships".into(), Value::Array(decisions));
    append_imported_sources(&profile, &mut response)?;
    Ok(Json(strip_nulls(response)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletVerifierAuthorityQuery {
    organization_id: String,
    client_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletVerifierProfileQuery {
    organization_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedWalletVerifierQuery {
    organization_id: String,
    client_id: String,
    request_uri: String,
}

async fn wallet_managed_verifier_authority(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
    Query(query): Query<ManagedWalletVerifierQuery>,
) -> Result<Response, TrustProfileHttpError> {
    let profile = wallet_verifier_profile_for_caller(&state, &headers, &profile_id, true).await?;
    let (source_id, registration) = crate::managed_flow_verifier::select(
        &profile,
        &query.organization_id,
        &query.client_id,
        OffsetDateTime::now_utc(),
    )
    .map_err(application_error)?;
    let instance =
        crate::managed_flow_verifier::instance_for_locator(&registration, &query.request_uri)
            .map_err(application_error)?;
    let request = state
        .flow_owner
        .as_ref()
        .ok_or_else(|| unavailable("Managed Flow owner is not configured"))?
        .fetch(&registration.producer_id, &instance)
        .await
        .map_err(application_error)?;
    // Repeat user authorization and reread owner state after the remote await.
    // A suspended profile, changed pin or lost membership must defeat this read.
    let current = wallet_verifier_profile_for_caller(&state, &headers, &profile_id, true).await?;
    let selected = crate::managed_flow_verifier::select(
        &current,
        &query.organization_id,
        &query.client_id,
        OffsetDateTime::now_utc(),
    )
    .map_err(application_error)?;
    if selected != (source_id, registration) {
        return Err(conflict(
            "Managed Flow producer changed during request lookup",
        ));
    }
    let snapshot = crate::managed_flow_verifier::project(
        &current,
        &query.organization_id,
        &query.client_id,
        &query.request_uri,
        request,
        OffsetDateTime::now_utc(),
    )
    .map_err(application_error)?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(snapshot),
    )
        .into_response())
}

async fn wallet_verifier_profile_for_caller(
    state: &TrustProfileHttpState,
    headers: &HeaderMap,
    profile_id: &str,
    require_user: bool,
) -> Result<TrustProfile, TrustProfileHttpError> {
    credential_authority_service(state, headers)?;
    let id = uuid(profile_id, "profile_id")?;
    let permitted_organization = if require_user || header(headers, "x-user-id").is_some() {
        let user = trusted_user(state, headers)?;
        Some(
            state
                .application
                .profile(&user, id)
                .await
                .map_err(application_error)?
                .organization_id,
        )
    } else {
        None
    };
    // Read after the permission await; do not project a profile captured before
    // a potentially slow authorization call.
    let current = state
        .repository
        .profile_by_id(id)
        .await
        .map_err(repository_error)?
        .ok_or_else(|| not_found("Trust Profile not found"))?;
    if permitted_organization.is_some_and(|organization| organization != current.organization_id) {
        return Err(forbidden("Trust Profile authorization changed"));
    }
    Ok(current)
}

async fn wallet_verifier_profile_admission(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
    Query(query): Query<WalletVerifierProfileQuery>,
) -> Result<Response, TrustProfileHttpError> {
    let profile = wallet_verifier_profile_for_caller(&state, &headers, &profile_id, true).await?;
    let now = OffsetDateTime::now_utc();
    let mut selected = None;
    for source in profile.trust_sources.iter().filter(|source| {
        matches!(
            source.source_type,
            TrustSourceType::RegisteredVerifier | TrustSourceType::ManagedFlowVerifier
        )
    }) {
        if source.source_type == TrustSourceType::ManagedFlowVerifier {
            let registration =
                crate::managed_flow_verifier::registration(source).map_err(application_error)?;
            if source.enabled && registration.valid_from <= now && registration.valid_until > now {
                selected = Some(format!(
                    "decentralized_identifier:{}",
                    registration.verifier_did
                ));
            }
            continue;
        }
        let registration =
            crate::registered_verifier::registration(source).map_err(application_error)?;
        if source.enabled && registration.valid_from <= now && registration.valid_until > now {
            selected = Some(registration.client_id);
        }
    }
    let client =
        selected.ok_or_else(|| unprocessable("No active verifier registration is available"))?;
    if client.starts_with("decentralized_identifier:") {
        let (_, registration) =
            crate::managed_flow_verifier::select(&profile, &query.organization_id, &client, now)
                .map_err(application_error)?;
        return Ok(([(axum::http::header::CACHE_CONTROL,"no-store")], Json(json!({
            "contract":"marty.wallet/verifier-profile-admission/v1",
            "organization_id":profile.organization_id,"trust_profile_id":profile.id,
            "observed_at":utc_timestamp::format(now).expect("valid UTC timestamp"),"expires_at":utc_timestamp::format((now + time::Duration::seconds(60)).min(registration.valid_until)).expect("valid UTC timestamp"),
        }))).into_response());
    }
    let snapshot = crate::registered_verifier::project_wallet_verifier_authority(
        &profile,
        &query.organization_id,
        &client,
        now,
    )
    .map_err(application_error)?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "contract":"marty.wallet/verifier-profile-admission/v1",
            "organization_id":snapshot.organization_id,"trust_profile_id":snapshot.trust_profile_id,
            "observed_at":utc_timestamp::format(snapshot.observed_at).expect("valid UTC timestamp"),"expires_at":utc_timestamp::format(snapshot.expires_at).expect("valid UTC timestamp"),
        })),
    )
        .into_response())
}

async fn wallet_verifier_authority(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
    Query(query): Query<WalletVerifierAuthorityQuery>,
) -> Result<Response, TrustProfileHttpError> {
    let profile = wallet_verifier_profile_for_caller(&state, &headers, &profile_id, false).await?;
    let snapshot = crate::registered_verifier::project_wallet_verifier_authority(
        &profile,
        &query.organization_id,
        &query.client_id,
        OffsetDateTime::now_utc(),
    )
    .map_err(application_error)?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(snapshot),
    )
        .into_response())
}

async fn wallet_issuer_keys(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
) -> Result<Response, TrustProfileHttpError> {
    let Json(decision) = internal_profile(State(state), headers, Path(profile_id)).await?;
    let mut response = Json(project_wallet_issuer_keys(
        &decision,
        OffsetDateTime::now_utc(),
    )?)
    .into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

async fn wallet_issuer_authority(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
    Query(query): Query<WalletVerifierProfileQuery>,
) -> Result<Response, TrustProfileHttpError> {
    let profile = wallet_verifier_profile_for_caller(&state, &headers, &profile_id, true).await?;
    if profile.organization_id != query.organization_id {
        return Err(forbidden("Wallet issuer organization does not match"));
    }
    let observed = state
        .repository
        .wallet_issuer_authority_snapshot(&query.organization_id, profile.id)
        .await
        .map_err(repository_error)?
        .ok_or_else(|| not_found("Trust Profile not found"))?;
    // Repeat user/PDP authorization after the owner read, then compare the full
    // canonical revision/basis. Do not grant from the legacy generic key list.
    let current = wallet_verifier_profile_for_caller(&state, &headers, &profile_id, true).await?;
    if current.organization_id != query.organization_id {
        return Err(forbidden("Wallet issuer authorization changed"));
    }
    let fresh = state
        .repository
        .wallet_issuer_authority_snapshot(&query.organization_id, current.id)
        .await
        .map_err(repository_error)?
        .ok_or_else(|| not_found("Trust Profile not found"))?;
    if observed != fresh {
        return Err(conflict("Wallet issuer authority changed during lookup"));
    }
    let projection = crate::wallet_issuer_authority::project(&fresh, OffsetDateTime::now_utc())
        .map_err(credential_authority_error)?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(projection),
    )
        .into_response())
}

fn project_wallet_issuer_keys(
    decision: &Value,
    now: OffsetDateTime,
) -> Result<Value, TrustProfileHttpError> {
    if decision.get("status").and_then(Value::as_str) != Some("active")
        || decision.get("compliance_status").and_then(Value::as_str) != Some("COMPLIANT")
        || !decision
            .get("trust_purposes")
            .and_then(Value::as_array)
            .is_some_and(|purposes| {
                purposes
                    .iter()
                    .any(|purpose| purpose.as_str() == Some("CREDENTIAL_ISSUER"))
            })
        || !decision
            .get("supported_formats")
            .and_then(Value::as_array)
            .is_some_and(|formats| {
                formats
                    .iter()
                    .any(|format| format.as_str() == Some("SD_JWT_VC"))
            })
        || decision
            .get("trusted_assertion_formats")
            .and_then(Value::as_array)
            .is_some_and(|formats| !formats.iter().any(|format| format.as_str() == Some("JWT")))
    {
        return Err(forbidden(
            "Trust Profile is not active for wallet SD-JWT issuer trust",
        ));
    }
    let organization_id = decision
        .get("organization_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| unavailable("Trust Profile organization is invalid"))?;
    let profile_id = decision
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| Uuid::parse_str(id).is_ok())
        .ok_or_else(|| unavailable("Trust Profile identifier is invalid"))?;
    let issuers = decision
        .get("issuer_relationships")
        .and_then(Value::as_array)
        .ok_or_else(|| unavailable("Trust Profile issuer decisions are invalid"))?;
    let allowed = decision.get("allowed_issuers").and_then(Value::as_array);
    let denied = decision.get("denied_issuers").and_then(Value::as_array);
    let allowed_algorithms = decision
        .get("allowed_algorithms")
        .and_then(Value::as_array)
        .ok_or_else(|| unavailable("Trust Profile algorithms are invalid"))?;
    let mut keys = Vec::new();
    let mut identities = std::collections::BTreeSet::new();
    for issuer in issuers {
        let issuer_id = issuer
            .get("issuer_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| unavailable("Trust Profile issuer identity is invalid"))?;
        if issuer.get("relationship_status").and_then(Value::as_str) != Some("TRUSTED")
            || !matches!(
                issuer.get("compliance_status").and_then(Value::as_str),
                Some("ACCREDITED" | "COMPLIANT")
            )
            || issuer
                .get("revoked_at")
                .is_some_and(|value| !value.is_null())
            || issuer
                .get("trust_level")
                .and_then(Value::as_u64)
                .is_none_or(|level| level == 0)
            || denied
                .is_some_and(|values| values.iter().any(|value| value.as_str() == Some(issuer_id)))
            || allowed
                .is_some_and(|values| !values.iter().any(|value| value.as_str() == Some(issuer_id)))
        {
            continue;
        }
        let valid_from = issuer
            .get("valid_from")
            .and_then(Value::as_str)
            .and_then(utc_timestamp::parse)
            .ok_or_else(|| unavailable("Trust Profile issuer validity is invalid"))?;
        let valid_until = issuer
            .get("valid_until")
            .and_then(Value::as_str)
            .map(|value| {
                utc_timestamp::parse(value)
                    .ok_or_else(|| unavailable("Trust Profile issuer validity is invalid"))
            })
            .transpose()?;
        if valid_from > now || valid_until.is_some_and(|until| until <= now) {
            continue;
        }
        let verification_keys = issuer
            .get("verification_keys")
            .and_then(Value::as_array)
            .ok_or_else(|| unavailable("Trust Profile issuer verification keys are invalid"))?;
        for jwk in verification_keys {
            let object = jwk
                .as_object()
                .ok_or_else(|| unavailable("Trust Profile issuer verification key is invalid"))?;
            let algorithm = match (
                object.get("kty").and_then(Value::as_str),
                object.get("crv").and_then(Value::as_str),
            ) {
                (Some("EC"), Some("P-256")) => "ES256",
                (Some("EC"), Some("P-384")) => "ES384",
                (Some("OKP"), Some("Ed25519")) => "EdDSA",
                (Some("RSA"), _) => "RS256",
                _ => {
                    return Err(unavailable(
                        "Trust Profile issuer key algorithm is unsupported",
                    ))
                }
            };
            if object
                .get("alg")
                .is_some_and(|value| value.as_str() != Some(algorithm))
            {
                return Err(unavailable(
                    "Trust Profile issuer key algorithm is inconsistent",
                ));
            }
            if !allowed_algorithms
                .iter()
                .any(|allowed| allowed.as_str() == Some(algorithm))
            {
                continue;
            }
            let key_id = object.get("kid").and_then(Value::as_str);
            if object.contains_key("kid") && key_id.is_none_or(str::is_empty) {
                return Err(unavailable("Trust Profile issuer key ID is invalid"));
            }
            if !identities.insert((issuer_id, key_id, algorithm)) {
                return Err(unavailable(
                    "Trust Profile issuer key identity is ambiguous",
                ));
            }
            keys.push(json!({
                "issuer": issuer_id,
                "key_id": key_id,
                "algorithm": algorithm,
                "public_jwk": jwk,
            }));
            if keys.len() > 256 {
                return Err(unavailable("Trust Profile has too many wallet issuer keys"));
            }
        }
    }
    if keys.is_empty() {
        return Err(forbidden("Trust Profile has no current wallet issuer keys"));
    }
    Ok(json!({
        "organization_id": organization_id,
        "trust_profile_id": profile_id,
        "generated_at": utc_timestamp::format(now).expect("valid UTC timestamp"),
        "expires_at": utc_timestamp::format(now + time::Duration::minutes(1)).expect("valid UTC timestamp"),
        "issuer_keys": keys,
    }))
}

async fn profile_owner(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    internal_api_key(&state, &headers)?;
    let organization_id = state
        .application
        .profile_owner(uuid(&profile_id, "profile_id")?)
        .await
        .map_err(application_error)?;
    Ok(Json(json!({"organization_id": organization_id})))
}

async fn issuer_owner(
    State(state): State<TrustProfileHttpState>,
    headers: HeaderMap,
    Path(issuer_id): Path<String>,
) -> Result<Json<Value>, TrustProfileHttpError> {
    internal_api_key(&state, &headers)?;
    let organization_id = state
        .application
        .issuer_owner(uuid(&issuer_id, "issuer_entity_id")?)
        .await
        .map_err(application_error)?;
    Ok(Json(json!({"organization_id": organization_id})))
}

fn profile_response(profile: &TrustProfile) -> Result<Value, TrustProfileHttpError> {
    crate::reject_private_custody_metadata(&Value::Object(profile.system_issuer_overrides.clone()))
        .map_err(|_| unavailable("Trust Profile contains private custody metadata"))?;
    let sources = profile
        .trust_sources
        .iter()
        .filter(|source| source.enabled)
        .map(public_trust_source)
        .collect::<Result<Vec<_>, _>>()?;
    let mut methods = Vec::new();
    if profile.revocation_policy.check_crl {
        methods.push("CRL");
    }
    if profile.revocation_policy.check_ocsp {
        methods.push("OCSP");
    }
    if profile.revocation_policy.check_status_list {
        methods.push("STATUS_LIST");
    }
    let freshness = profile.time_policy.credential_freshness_seconds.or(profile
        .time_policy
        .credential_freshness_hours
        .map(|hours| {
            hours
                .checked_mul(3600)
                .ok_or_else(|| unavailable("Trust Profile freshness is out of range"))
        })
        .transpose()?);
    Ok(strip_nulls(json!({
        "id": profile.id,
        "organization_id": profile.organization_id,
        "name": profile.name,
        "description": profile.description,
        "status": profile.status,
        "profile_type": profile.profile_type,
        "compliance_status": profile.compliance_status,
        "trust_purposes": profile.trust_purposes,
        "trust_sources": sources,
        "allowed_algorithms": profile.validation_rules.allowed_algorithms,
        "min_key_size_rsa": profile.validation_rules.min_key_size_rsa,
        "min_key_size_ec": profile.validation_rules.min_key_size_ec,
        "require_key_usage": profile.validation_rules.require_key_usage,
        "max_chain_depth": profile.validation_rules.max_chain_depth,
        "allow_self_signed": profile.validation_rules.allow_self_signed,
        "certificate_policy": profile.certificate_policy,
        "revocation_policy": {
            "check_mode": profile.revocation_policy.check_mode,
            "cache_ttl_seconds": profile.revocation_policy.cache_ttl_seconds.unwrap_or(u32::from(profile.revocation_policy.cache_duration_hours) * 3600),
        },
        "revocation_services": {
            "enabled_methods": methods,
            "auto_discover": false,
            "merge_discovered": false,
        },
        "revocation_profile_id": profile.revocation_profile_id,
        "time_policy": {
            "clock_skew_seconds": profile.time_policy.max_clock_skew_seconds,
            "max_credential_age_seconds": freshness,
            "require_freshness": freshness.is_some(),
            "freshness_window_seconds": freshness,
        },
        "supported_formats": (!profile.supported_formats.is_empty()).then_some(&profile.supported_formats),
        "trusted_assertion_formats": profile.trusted_assertion_formats,
        "allowed_issuers": profile.allowed_issuers,
        "denied_issuers": profile.denied_issuers,
        "system_issuer_overrides": profile.system_issuer_overrides,
        "compatible_compliance_codes": profile.compatible_compliance_codes,
        "verification_policy_set_id": profile.verification_policy_set_id,
        "auto_generated": profile.auto_generated,
        "created_at": utc_timestamp::format(profile.created_at).expect("valid UTC timestamp"),
        "updated_at": utc_timestamp::format(profile.updated_at).expect("valid UTC timestamp"),
    })))
}

fn public_trust_source(source: &TrustSource) -> Result<Value, TrustProfileHttpError> {
    if source.source_type == TrustSourceType::ManagedFlowVerifier {
        let registration =
            crate::managed_flow_verifier::registration(source).map_err(application_error)?;
        return Ok(strip_nulls(
            json!({"id":source.id,"source_type":source.source_type,
            "enabled":source.enabled,"purposes":source.purposes,"description":source.description,
            "managed_flow_verifier":registration}),
        ));
    }
    if source.source_type == TrustSourceType::RegisteredVerifier {
        let registration =
            crate::registered_verifier::registration(source).map_err(application_error)?;
        return Ok(strip_nulls(json!({
            "id":source.id,"source_type":source.source_type,"enabled":source.enabled,
            "purposes":source.purposes,"description":source.description,"registered_verifier":registration,
        })));
    }
    Ok(strip_nulls(json!({
        "source_type": source.source_type,
        "url": source.url,
        "certificate_pem": source.certificate_pem,
        "issuer_did": source.issuer_did,
        "organization_id": source.extensions.get("organization_id"),
        "verification_method_ids": source.extensions.get("verification_method_ids"),
        "did_resolution": source.extensions.get("did_resolution"),
        "purposes": source.purposes,
        "description": source.description,
        "pinned_certificates": source.pinned_certificates,
        "registry_sync": source.registry_sync,
    })))
}

fn registry_entry_response(entry: &TrustRegistryEntry) -> Value {
    strip_nulls(json!({
        "entry_id": entry.id,
        "anchor_type": entry.anchor_type,
        "operation": entry.operation,
        "country_code": entry.country_code,
        "certificate_pem": entry.certificate_pem,
        "subject_key_id": entry.subject_key_id,
        "not_before": entry.not_before.map(|value| marty_service_contracts::utc_timestamp::format(value).expect("service timestamp must be representable in UTC")),
        "not_after": entry.not_after.map(|value| marty_service_contracts::utc_timestamp::format(value).expect("service timestamp must be representable in UTC")),
        "source": entry.source,
    }))
}

fn append_imported_sources(
    profile: &TrustProfile,
    response: &mut Value,
) -> Result<(), TrustProfileHttpError> {
    let sources = response
        .get_mut("trust_sources")
        .and_then(Value::as_array_mut)
        .expect("profile trust_sources is an array");
    for source in profile
        .trust_sources
        .iter()
        .filter(|source| source.enabled && source.registry_sync.is_some())
    {
        let state = marty_verification::trust_sync::RegistryImportState {
            sync_token: source.registry_sync_token.clone(),
            sequence: source.registry_sequence,
            entries: source
                .registry_entries
                .iter()
                .map(|(id, value)| {
                    serde_json::from_value(value.clone())
                        .map(|entry| (id.clone(), entry))
                        .map_err(|_| unavailable("Trust Profile registry state is invalid"))
                })
                .collect::<Result<_, _>>()?,
            synchronized_at: source
                .registry_last_synced_at
                .map(|value| std::time::SystemTime::from(value).into()),
        };
        for entry in state.entries.values() {
            sources.push(json!({
                "source_type": if entry.anchor_type == marty_verification::trust_sync::AnchorType::Csca {
                    "ROOT_CA"
                } else {
                    "PINNED_ISSUER"
                },
                "certificate_pem": entry.certificate_pem,
                "description": format!("Imported {:?} from {}", entry.anchor_type, source.url.as_deref().unwrap_or("registry")),
                "pinned_certificates": [],
            }));
        }
    }
    Ok(())
}

fn valid_verification_keys(value: &Value) -> Result<(), TrustProfileHttpError> {
    let keys = value
        .as_array()
        .filter(|keys| keys.len() <= 32)
        .ok_or_else(|| unavailable("Trust Profile contains invalid issuer verification keys"))?;
    if keys.iter().any(|key| {
        key.as_object()
            .and_then(|key| key.get("kty"))
            .and_then(Value::as_str)
            .is_none_or(|value| value.trim().is_empty())
    }) {
        return Err(unavailable(
            "Trust Profile contains invalid issuer verification keys",
        ));
    }
    crate::reject_private_custody_metadata(value)
        .map_err(|_| unavailable("Trust Profile contains invalid issuer verification keys"))
}

fn trust_source(input: TrustSourceInput) -> Result<TrustSource, TrustProfileHttpError> {
    let source_type = source_type(&input.source_type)?;
    let registered = source_type == TrustSourceType::RegisteredVerifier;
    let managed = source_type == TrustSourceType::ManagedFlowVerifier;
    let verifier = registered || managed;
    if (!verifier && (input.id.is_some() || input.enabled.is_some()))
        || (!registered && input.registered_verifier.is_some())
        || (!managed && input.managed_flow_verifier.is_some())
    {
        return Err(unprocessable(
            "Verifier controls require their explicit verifier source type",
        ));
    }
    if verifier
        && (input.id.as_ref().is_some_and(Option::is_none)
            || input.enabled.as_ref().is_some_and(Option::is_none)
            || input
                .registered_verifier
                .as_ref()
                .is_some_and(Option::is_none)
            || input
                .managed_flow_verifier
                .as_ref()
                .is_some_and(Option::is_none))
    {
        return Err(unprocessable("Registered verifier controls cannot be null"));
    }
    let mut extensions = Map::new();
    if let Some(registration) = input.registered_verifier.flatten() {
        extensions.insert("registered_verifier".into(), json!(registration));
    }
    if let Some(registration) = input.managed_flow_verifier.flatten() {
        extensions.insert("managed_flow_verifier".into(), json!(registration));
    }
    if input.organization_id.is_some()
        || input.verification_method_ids.is_some()
        || input.did_resolution.is_some()
    {
        let did = input
            .issuer_did
            .as_deref()
            .ok_or_else(|| unprocessable("DID resolution controls require issuer_did"))?;
        marty_issuer_key_resolution::policy::validate_source_controls(
            did,
            input.organization_id.as_deref(),
            input.verification_method_ids.as_deref().unwrap_or_default(),
        )
        .map_err(|_| unprocessable("DID resolution controls are invalid"))?;
        if let Some(organization_id) = input.organization_id {
            extensions.insert("organization_id".into(), json!(organization_id));
        }
        if let Some(methods) = input.verification_method_ids {
            extensions.insert("verification_method_ids".into(), json!(methods));
        }
        if let Some(policy) = input.did_resolution {
            extensions.insert("did_resolution".into(), json!(policy));
        }
    }
    let registry_sync = input.registry_sync.map(|config| {
        json!({
            "protocol": config.protocol,
            "refresh_interval_hours": config.refresh_interval_hours,
        })
    });
    let refresh_interval_hours = registry_sync
        .as_ref()
        .and_then(|value| value.get("refresh_interval_hours"))
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .unwrap_or(24);
    Ok(TrustSource {
        id: input.id.flatten().unwrap_or_else(Uuid::new_v4),
        name: input
            .description
            .clone()
            .or_else(|| input.url.clone())
            .or_else(|| input.issuer_did.clone())
            .unwrap_or_else(|| "Trust Source".into()),
        source_type,
        url: input.url,
        certificate_pem: input.certificate_pem,
        issuer_did: input.issuer_did,
        purposes: input.purposes,
        description: input.description,
        pinned_certificates: vec![],
        refresh_interval_hours: if verifier { 0 } else { refresh_interval_hours },
        enabled: if verifier {
            input.enabled.flatten().unwrap_or(false)
        } else {
            true
        },
        registry_sync,
        registry_sync_token: None,
        registry_sequence: 0,
        registry_entries: Map::new(),
        registry_last_synced_at: None,
        extensions,
    })
}

fn source_type(value: &str) -> Result<TrustSourceType, TrustProfileHttpError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "registry" | "trust_list" => Ok(TrustSourceType::TrustList),
        "allowlist" | "pinned_issuer" => Ok(TrustSourceType::PinnedIssuer),
        "pinned_root" | "root_ca" => Ok(TrustSourceType::RootCa),
        "pkd" | "pkd_url" => Ok(TrustSourceType::PkdUrl),
        "registered_verifier" => Ok(TrustSourceType::RegisteredVerifier),
        "managed_flow_verifier" => Ok(TrustSourceType::ManagedFlowVerifier),
        _ => Err(unprocessable("source_type is invalid")),
    }
}

fn reject_conflicting_validation_rules(value: &Value) -> Result<(), TrustProfileHttpError> {
    if let Some(nested) = value.get("validation_rules").and_then(Value::as_object) {
        for field in [
            "allowed_algorithms",
            "min_key_size_rsa",
            "min_key_size_ec",
            "require_key_usage",
            "max_chain_depth",
            "allow_self_signed",
        ] {
            if let (Some(top), Some(legacy)) = (value.get(field), nested.get(field)) {
                if top != legacy {
                    return Err(unprocessable(
                        "conflicting top-level and legacy validation_rules values",
                    ));
                }
            }
        }
        if nested.contains_key("certificate_policy") {
            return Err(unprocessable(
                "certificate_policy must be a top-level property",
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validation_rules(
    nested: Option<ValidationRules>,
    algorithms: Option<Vec<String>>,
    rsa: Option<u16>,
    ec: Option<u16>,
    key_usage: Option<bool>,
    depth: Option<u8>,
    self_signed: Option<bool>,
) -> ValidationRules {
    let mut rules = nested.unwrap_or_default();
    if let Some(value) = algorithms {
        rules.allowed_algorithms = value;
    }
    if let Some(value) = rsa {
        rules.min_key_size_rsa = value;
    }
    if let Some(value) = ec {
        rules.min_key_size_ec = value;
    }
    if let Some(value) = key_usage {
        rules.require_key_usage = value;
    }
    if let Some(value) = depth {
        rules.max_chain_depth = value;
    }
    if let Some(value) = self_signed {
        rules.allow_self_signed = value;
    }
    rules
}

fn time_policy(input: TimePolicyInput) -> Result<TimePolicy, TrustProfileHttpError> {
    if input.clock_skew_seconds > 3600 {
        return Err(unprocessable(
            "clock_skew_seconds exceeds the protocol limit",
        ));
    }
    if input.require_freshness && input.freshness_window_seconds.is_none() {
        return Err(unprocessable(
            "freshness_window_seconds is required when freshness is enabled",
        ));
    }
    if [
        input.freshness_window_seconds,
        input.max_credential_age_seconds,
    ]
    .into_iter()
    .flatten()
    .any(|value| value == 0)
    {
        return Err(unprocessable(
            "credential age and freshness must be positive",
        ));
    }
    let freshness = input
        .max_credential_age_seconds
        .into_iter()
        .chain(
            input
                .require_freshness
                .then_some(input.freshness_window_seconds)
                .flatten(),
        )
        .min();
    Ok(TimePolicy {
        max_clock_skew_seconds: input.clock_skew_seconds,
        credential_freshness_hours: freshness
            .filter(|value| value % 3600 == 0)
            .map(|value| value / 3600),
        credential_freshness_seconds: freshness.filter(|value| value % 3600 != 0),
        require_not_before: true,
        require_expiration: true,
    })
}

// The persisted service model predates the canonical seconds/methods shape.
// Lower both shapes explicitly; never let serde silently discard a configured
// protocol field or round a stricter policy into a broader one. Exact seconds
// are retained in the existing JSON storage envelope when needed.
fn revocation_policy(
    policy: Option<&Value>,
    services: Option<&Value>,
    base: RevocationPolicy,
) -> Result<RevocationPolicy, TrustProfileHttpError> {
    let legacy_fields = [
        "check_mode",
        "check_ocsp",
        "check_crl",
        "check_status_list",
        "offline_grace_period_hours",
        "cache_duration_hours",
    ];
    let mut merged = serde_json::to_value(base)
        .map_err(|_| unavailable("Invalid stored revocation policy"))?
        .as_object()
        .cloned()
        .ok_or_else(|| unavailable("Invalid stored revocation policy"))?;
    let input = policy
        .map(|value| {
            value
                .as_object()
                .ok_or_else(|| unprocessable("revocation_policy must be an object"))
        })
        .transpose()?;
    if let Some(input) = input {
        for (key, value) in input {
            if legacy_fields.contains(&key.as_str()) {
                merged.insert(key.clone(), value.clone());
            } else if key != "cache_ttl_seconds" {
                return Err(unprocessable("unsupported revocation_policy field"));
            }
        }
        if let Some(ttl) = input.get("cache_ttl_seconds") {
            let ttl = ttl
                .as_u64()
                .and_then(|seconds| u32::try_from(seconds).ok())
                .ok_or_else(|| {
                    unprocessable("cache_ttl_seconds must be a supported nonnegative integer")
                })?;
            if input.get("cache_duration_hours").is_some_and(|legacy| {
                legacy.as_u64().and_then(|hours| hours.checked_mul(3600)) != Some(u64::from(ttl))
            }) {
                return Err(unprocessable(
                    "conflicting canonical and legacy revocation cache duration",
                ));
            }
            if ttl % 3600 == 0 && ttl / 3600 <= u32::from(u16::MAX) {
                merged.insert("cache_duration_hours".into(), json!(ttl / 3600));
                merged.remove("cache_ttl_seconds");
            } else {
                merged.insert("cache_duration_hours".into(), json!(0));
                merged.insert("cache_ttl_seconds".into(), json!(ttl));
            }
        } else if input.contains_key("cache_duration_hours") {
            merged.remove("cache_ttl_seconds");
        }
    }
    let mut methods_configured = input.is_some_and(|values| {
        ["check_ocsp", "check_crl", "check_status_list"]
            .iter()
            .any(|field| values.contains_key(*field))
    });
    if let Some(services) = services {
        let services = services
            .as_object()
            .ok_or_else(|| unprocessable("revocation_services must be an object"))?;
        for (key, value) in services {
            match key.as_str() {
                "enabled_methods" => {}
                "auto_discover" | "merge_discovered" if value == &Value::Bool(false) => {}
                "crl_endpoints" | "ocsp_urls" | "status_list_urls"
                    if value.as_array().is_some_and(Vec::is_empty) => {}
                _ => {
                    return Err(unprocessable(
                        "unsupported or unresolved revocation service configuration",
                    ))
                }
            }
        }
        if let Some(methods) = services.get("enabled_methods") {
            let methods: Vec<String> = serde_json::from_value(methods.clone()).map_err(|_| {
                unprocessable("enabled_methods must be a list of supported methods")
            })?;
            let unique = methods.iter().collect::<std::collections::BTreeSet<_>>();
            if unique.len() != methods.len()
                || methods
                    .iter()
                    .any(|method| !matches!(method.as_str(), "CRL" | "OCSP" | "STATUS_LIST"))
            {
                return Err(unprocessable(
                    "enabled_methods must be a unique list of supported methods",
                ));
            }
            for (method, field) in [
                ("CRL", "check_crl"),
                ("OCSP", "check_ocsp"),
                ("STATUS_LIST", "check_status_list"),
            ] {
                let enabled = json!(methods.iter().any(|configured| configured == method));
                if input
                    .and_then(|values| values.get(field))
                    .is_some_and(|legacy| legacy != &enabled)
                {
                    return Err(unprocessable(
                        "conflicting canonical and legacy revocation methods",
                    ));
                }
                merged.insert(field.into(), enabled);
            }
            methods_configured = true;
        }
    }
    if merged.get("check_mode") == Some(&json!("SKIP")) && !methods_configured {
        for field in ["check_crl", "check_ocsp", "check_status_list"] {
            merged.insert(field.into(), Value::Bool(false));
        }
    }
    let resolved: RevocationPolicy = serde_json::from_value(Value::Object(merged))
        .map_err(|_| unprocessable("invalid revocation policy value"))?;
    if resolved.check_mode == crate::RevocationCheckMode::Skip
        && (resolved.check_crl || resolved.check_ocsp || resolved.check_status_list)
    {
        return Err(unprocessable(
            "SKIP conflicts with enabled revocation methods",
        ));
    }
    Ok(resolved)
}

fn gateway_api_key_actor(
    state: &TrustProfileHttpState,
    headers: &HeaderMap,
) -> Result<Option<marty_api_key_policy::GatewayApiKeyActor>, TrustProfileHttpError> {
    if !headers.contains_key("x-api-key-id") && !headers.contains_key("x-api-key-scopes") {
        return Ok(None);
    }
    if !state.service_authenticator.is_configured() {
        return Err(unauthorized(
            "TRUST_PROFILE.SERVICE_AUTHENTICATION_REQUIRED",
        ));
    }
    internal_service(state, headers)?;
    let actor = marty_api_key_policy::GatewayApiKeyActor::parse(
        header(headers, "x-api-key-id").unwrap_or_default(),
        header(headers, "x-organization-id").unwrap_or_default(),
        header(headers, "x-api-key-scopes").unwrap_or_default(),
    )
    .map_err(|_| unauthorized("TRUST_PROFILE.INVALID_GATEWAY_PRINCIPAL"))?;
    Ok(Some(actor))
}

fn trusted_user(
    state: &TrustProfileHttpState,
    headers: &HeaderMap,
) -> Result<String, TrustProfileHttpError> {
    internal_service(state, headers)?;
    header(headers, "x-user-id")
        .map(str::to_owned)
        .ok_or_else(|| unauthorized("TRUST_PROFILE.AUTHENTICATION_REQUIRED"))
}

fn internal_service(
    state: &TrustProfileHttpState,
    headers: &HeaderMap,
) -> Result<(), TrustProfileHttpError> {
    state
        .service_authenticator
        .authenticate(header(headers, "x-service-token"))
        .map_err(|_| unauthorized("TRUST_PROFILE.SERVICE_AUTHENTICATION_REQUIRED"))
}

fn internal_api_key(
    state: &TrustProfileHttpState,
    headers: &HeaderMap,
) -> Result<(), TrustProfileHttpError> {
    let expected = state
        .internal_api_key
        .as_deref()
        .ok_or_else(|| unavailable("Internal API key is not configured"))?;
    let supplied = header(headers, "x-api-key").unwrap_or_default();
    if supplied.len() == expected.len()
        && bool::from(supplied.as_bytes().ct_eq(expected.as_bytes()))
    {
        Ok(())
    } else {
        Err(unauthorized("Invalid internal API key"))
    }
}

fn application_error(error: TrustProfileApplicationError) -> TrustProfileHttpError {
    use crate::TrustAuthorizationError;
    match error {
        TrustProfileApplicationError::NotFound(_) => not_found("Resource not found"),
        TrustProfileApplicationError::Forbidden(message) => forbidden(message),
        TrustProfileApplicationError::Conflict(message) => conflict(message),
        TrustProfileApplicationError::Invalid(message) => unprocessable(message),
        TrustProfileApplicationError::Authorization(
            TrustAuthorizationError::MembershipRequired,
        ) => forbidden("TRUST_PROFILE.MEMBERSHIP_REQUIRED"),
        TrustProfileApplicationError::Authorization(
            TrustAuthorizationError::PermissionRequired { resource, action },
        ) => forbidden(format!("Missing required permission: {resource}:{action}")),
        TrustProfileApplicationError::Authorization(TrustAuthorizationError::Unavailable) => {
            unavailable("TRUST_PROFILE.CONTROL_PLANE_UNAVAILABLE")
        }
        TrustProfileApplicationError::Domain(crate::TrustDomainError::RevokedIssuerTerminal) => {
            bad_request("Revoked issuer cannot be reinstated; create a new IssuerEntity instead")
        }
        TrustProfileApplicationError::Domain(error) => unprocessable(error.to_string()),
        TrustProfileApplicationError::IssuerKeyResolution(
            crate::IssuerKeyResolutionError::Invalid,
        ) => unprocessable("Issuer DID has no valid public assertion verification keys"),
        TrustProfileApplicationError::IssuerKeyResolution(
            crate::IssuerKeyResolutionError::Unavailable,
        ) => unavailable("Issuer DID resolution is unavailable"),
        TrustProfileApplicationError::Repository(error) => repository_error(error),
    }
}

fn decision_error(error: TrustProfileApplicationError) -> TrustProfileHttpError {
    match error {
        TrustProfileApplicationError::Conflict("registry_sync_protocol_missing")
        | TrustProfileApplicationError::Invalid("registry_sync_config")
        | TrustProfileApplicationError::Invalid("registry_sync_protocol")
        | TrustProfileApplicationError::Invalid("registry_sync_interval") => {
            unavailable("Trust Profile registry source has no supported sync protocol")
        }
        TrustProfileApplicationError::Conflict("registry_never_synchronized") => {
            unavailable("Trust Profile registry source has never synchronized")
        }
        TrustProfileApplicationError::Conflict("registry_stale") => {
            unavailable("Trust Profile registry source is stale")
        }
        TrustProfileApplicationError::Conflict("registry_state_invalid") => {
            unavailable("Trust Profile registry state is invalid")
        }
        other => application_error(other),
    }
}

fn repository_error(error: crate::TrustProfileRepositoryError) -> TrustProfileHttpError {
    unavailable(format!("TRUST_PROFILE.REPOSITORY_UNAVAILABLE: {error}"))
}

fn decode<T: DeserializeOwned>(value: Value) -> Result<T, TrustProfileHttpError> {
    serde_json::from_value(value).map_err(|error| unprocessable(error.to_string()))
}

fn object(value: Value) -> Result<Map<String, Value>, TrustProfileHttpError> {
    value
        .as_object()
        .cloned()
        .ok_or_else(|| unprocessable("request body must be an object"))
}

fn reject_unknown(
    object: &Map<String, Value>,
    allowed: &[&str],
) -> Result<(), TrustProfileHttpError> {
    if let Some(field) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(unprocessable(format!("unknown field: {field}")));
    }
    Ok(())
}

fn required_field<T: DeserializeOwned>(
    object: &Map<String, Value>,
    key: &str,
) -> Result<T, TrustProfileHttpError> {
    object
        .get(key)
        .cloned()
        .ok_or_else(|| unprocessable(format!("{key} is required")))
        .and_then(decode)
}

fn optional_field<T: DeserializeOwned>(
    object: &Map<String, Value>,
    key: &str,
) -> Result<Option<T>, TrustProfileHttpError> {
    object.get(key).cloned().map(decode).transpose()
}

fn required_change<T: DeserializeOwned>(
    object: &Map<String, Value>,
    key: &str,
) -> Result<Change<T>, TrustProfileHttpError> {
    object
        .get(key)
        .cloned()
        .map(decode)
        .transpose()
        .map(|value| value.map_or(Change::Unchanged, Change::Set))
}

fn nullable_change<T: DeserializeOwned>(
    object: &Map<String, Value>,
    key: &str,
) -> Result<Change<Option<T>>, TrustProfileHttpError> {
    match object.get(key) {
        None => Ok(Change::Unchanged),
        Some(Value::Null) => Ok(Change::Set(None)),
        Some(value) => decode(value.clone()).map(|value| Change::Set(Some(value))),
    }
}

fn enum_change<T: DeserializeOwned>(
    object: &Map<String, Value>,
    key: &str,
) -> Result<Change<T>, TrustProfileHttpError> {
    match object.get(key) {
        None => Ok(Change::Unchanged),
        Some(Value::String(value)) => parse_enum(value, key).map(Change::Set),
        Some(_) => Err(unprocessable(format!("{key} must be a string"))),
    }
}

fn trust_sources_change(
    object: &Map<String, Value>,
) -> Result<Change<Vec<TrustSource>>, TrustProfileHttpError> {
    let Some(value) = object.get("trust_sources") else {
        return Ok(Change::Unchanged);
    };
    decode::<Vec<TrustSourceInput>>(value.clone())?
        .into_iter()
        .map(trust_source)
        .collect::<Result<Vec<_>, _>>()
        .map(Change::Set)
}

fn uppercase_change(
    object: &Map<String, Value>,
    key: &str,
) -> Result<Change<Vec<String>>, TrustProfileHttpError> {
    required_change::<Vec<String>>(object, key).map(|change| match change {
        Change::Unchanged => Change::Unchanged,
        Change::Set(values) => Change::Set(
            values
                .into_iter()
                .map(|value| value.to_ascii_uppercase())
                .collect(),
        ),
    })
}

fn nullable_uppercase_change(
    object: &Map<String, Value>,
    key: &str,
) -> Result<Change<Option<Vec<String>>>, TrustProfileHttpError> {
    nullable_change::<Vec<String>>(object, key).map(|change| match change {
        Change::Unchanged => Change::Unchanged,
        Change::Set(value) => Change::Set(uppercase(value)),
    })
}

fn time_policy_change(
    object: &Map<String, Value>,
) -> Result<Change<TimePolicy>, TrustProfileHttpError> {
    object
        .get("time_policy")
        .cloned()
        .map(decode::<TimePolicyInput>)
        .transpose()?
        .map(time_policy)
        .transpose()
        .map(|value| value.map_or(Change::Unchanged, Change::Set))
}

fn datetime_change(
    object: &Map<String, Value>,
    key: &str,
) -> Result<Change<OffsetDateTime>, TrustProfileHttpError> {
    match optional_field::<String>(object, key)? {
        None => Ok(Change::Unchanged),
        Some(value) => parse_datetime(&value).map(Change::Set),
    }
}

fn nullable_datetime_change(
    object: &Map<String, Value>,
    key: &str,
) -> Result<Change<Option<OffsetDateTime>>, TrustProfileHttpError> {
    match object.get(key) {
        None => Ok(Change::Unchanged),
        Some(Value::Null) => Ok(Change::Set(None)),
        Some(value) => decode::<String>(value.clone())
            .and_then(|value| parse_datetime(&value))
            .map(|value| Change::Set(Some(value))),
    }
}

fn parse_enum<T: DeserializeOwned>(value: &str, field: &str) -> Result<T, TrustProfileHttpError> {
    serde_json::from_value(Value::String(value.trim().to_ascii_uppercase()))
        .map_err(|_| unprocessable(format!("{field} is invalid")))
}

fn optional_datetime(value: Option<&str>) -> Result<Option<OffsetDateTime>, TrustProfileHttpError> {
    value.map(parse_datetime).transpose()
}

fn parse_datetime(value: &str) -> Result<OffsetDateTime, TrustProfileHttpError> {
    utc_timestamp::parse(value).ok_or_else(|| unprocessable("datetime must be RFC 3339"))
}

fn uuid(value: &str, field: &str) -> Result<Uuid, TrustProfileHttpError> {
    Uuid::parse_str(value).map_err(|_| unprocessable(format!("{field} must be a UUID")))
}

fn serialize_without_nulls<T: serde::Serialize>(value: &T) -> Value {
    strip_nulls(serde_json::to_value(value).expect("domain serialization cannot fail"))
}

fn strip_nulls(mut value: Value) -> Value {
    match &mut value {
        Value::Object(object) => {
            object.retain(|_, value| !value.is_null());
            for value in object.values_mut() {
                *value = strip_nulls(value.take());
            }
        }
        Value::Array(array) => {
            for value in array {
                *value = strip_nulls(value.take());
            }
        }
        _ => {}
    }
    value
}

fn uppercase(values: Option<Vec<String>>) -> Option<Vec<String>> {
    values.map(|values| {
        values
            .into_iter()
            .map(|value| value.to_ascii_uppercase())
            .collect()
    })
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn default_clock_skew() -> u32 {
    300
}
fn default_profile_type() -> String {
    "CUSTOM".into()
}
fn default_compliance() -> String {
    "SETUP_REQUIRED".into()
}
fn default_formats() -> Vec<String> {
    vec!["SD_JWT_VC".into(), "MDOC".into()]
}
fn default_true() -> bool {
    true
}
fn empty_object() -> Value {
    json!({})
}
fn default_trust_level() -> u8 {
    100
}
fn default_relationship_status() -> String {
    "TRUSTED".into()
}
fn default_cascade_policy() -> String {
    "NOTIFY_ONLY".into()
}
fn default_issuer_type() -> String {
    "ORGANIZATION".into()
}
fn default_issuer_compliance() -> String {
    "COMPLIANT".into()
}

fn bad_request(detail: impl Into<String>) -> TrustProfileHttpError {
    TrustProfileHttpError {
        status: StatusCode::BAD_REQUEST,
        detail: detail.into(),
    }
}
fn unauthorized(detail: impl Into<String>) -> TrustProfileHttpError {
    TrustProfileHttpError {
        status: StatusCode::UNAUTHORIZED,
        detail: detail.into(),
    }
}
fn forbidden(detail: impl Into<String>) -> TrustProfileHttpError {
    TrustProfileHttpError {
        status: StatusCode::FORBIDDEN,
        detail: detail.into(),
    }
}
fn not_found(detail: impl Into<String>) -> TrustProfileHttpError {
    TrustProfileHttpError {
        status: StatusCode::NOT_FOUND,
        detail: detail.into(),
    }
}
fn conflict(detail: impl Into<String>) -> TrustProfileHttpError {
    TrustProfileHttpError {
        status: StatusCode::CONFLICT,
        detail: detail.into(),
    }
}
fn unprocessable(detail: impl Into<String>) -> TrustProfileHttpError {
    TrustProfileHttpError {
        status: StatusCode::UNPROCESSABLE_ENTITY,
        detail: detail.into(),
    }
}
fn unavailable(detail: impl Into<String>) -> TrustProfileHttpError {
    TrustProfileHttpError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        detail: detail.into(),
    }
}

#[cfg(test)]
mod certificate_configuration_tests {
    use super::*;

    #[test]
    fn canonical_revocation_methods_are_persisted_and_conflicts_are_rejected() {
        let policy = json!({"check_mode":"HARD_FAIL", "cache_ttl_seconds":3600});
        let services = json!({"enabled_methods":["STATUS_LIST"], "auto_discover":false});
        let resolved =
            revocation_policy(Some(&policy), Some(&services), RevocationPolicy::default()).unwrap();
        assert!(resolved.check_status_list);
        assert!(!resolved.check_crl && !resolved.check_ocsp);
        assert_eq!(resolved.cache_duration_hours, 1);
        assert!(revocation_policy(
            Some(&json!({"check_crl":true})),
            Some(&services),
            RevocationPolicy::default()
        )
        .is_err());
        let precise = revocation_policy(
            Some(&json!({"cache_ttl_seconds":301})),
            None,
            RevocationPolicy::default(),
        )
        .unwrap();
        assert_eq!(precise.cache_ttl_seconds, Some(301));
        assert_eq!(precise.cache_duration_hours, 0);
        assert!(revocation_policy(
            Some(&json!({"cache_ttl_seconds":301,"cache_duration_hours":1})),
            None,
            RevocationPolicy::default()
        )
        .is_err());
        assert!(revocation_policy(
            None,
            Some(&json!({"enabled_methods":["CRL", "CRL"]})),
            RevocationPolicy::default()
        )
        .is_err());
        assert!(revocation_policy(
            None,
            Some(&json!({"auto_discover":true})),
            RevocationPolicy::default()
        )
        .is_err());
        let skipped = revocation_policy(
            Some(&json!({"check_mode":"SKIP"})),
            None,
            RevocationPolicy::default(),
        )
        .unwrap();
        assert!(!skipped.check_crl && !skipped.check_ocsp && !skipped.check_status_list);
    }

    #[test]
    fn canonical_age_constraints_keep_the_stricter_bound_and_never_round_seconds() {
        let policy = |value| time_policy(serde_json::from_value(value).unwrap());
        let resolved = policy(json!({"max_credential_age_seconds":7200, "require_freshness":true, "freshness_window_seconds":3600})).unwrap();
        assert_eq!(resolved.credential_freshness_hours, Some(1));
        let precise = policy(json!({"max_credential_age_seconds":61})).unwrap();
        assert_eq!(precise.credential_freshness_seconds, Some(61));
        assert_eq!(precise.credential_freshness_hours, None);
        assert!(policy(json!({"clock_skew_seconds":3601})).is_err());
        assert!(policy(json!({"require_freshness":true})).is_err());
    }

    #[test]
    fn conflicting_certificate_scalar_wrappers_are_not_silently_overridden() {
        assert!(reject_conflicting_validation_rules(
            &json!({"max_chain_depth":3,"validation_rules":{"max_chain_depth":5}})
        )
        .is_err());
        assert!(reject_conflicting_validation_rules(
            &json!({"max_chain_depth":3,"validation_rules":{"max_chain_depth":3}})
        )
        .is_ok());
        assert!(reject_conflicting_validation_rules(
            &json!({"validation_rules":{"certificate_policy":{}}})
        )
        .is_err());
    }
}
