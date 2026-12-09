use axum::{
    extract::{DefaultBodyLimit, Path, Query},
    http::{header, HeaderMap, StatusCode},
    routing::{post, put},
    Json, Router,
};

use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::{
    application_binding::{require_gateway_tenant, valid_application_id},
    defined_verification::valid_policy_digest,
    definition_references,
    http_read::{authenticate_gateway_service, authorize, FlowRequestState},
    prepare_registered_verification_start, validate_definition_references, FlowDefinitionRecord,
    FlowHttpError, FlowHttpState, RegisteredVerificationProtocol, VerificationDefinitionBinding,
    VerificationRequestResponse, VerificationStartContext,
};

pub(crate) const REGISTRATION_CONTEXT: &str = "_marty_registered_verification_v1";
const PRINCIPAL_CONTEXT: &str = "_marty_verification_principal_id";
const START_NAMESPACE: Uuid = Uuid::from_u128(0x7faddf5ba9d046389b61257dfbf0a49a);

pub(crate) enum RegisteredStart {
    Created,
    Replay(Box<crate::FlowInstanceRecord>),
    Unavailable,
}

const REGISTRATION: &str = "/v1/flows/verification-registrations/{registration_id}";

#[derive(PartialEq)]
pub(crate) struct VerificationRegistration {
    pub id: String,
    pub definition: FlowDefinitionRecord,
    pub issuer_did: String,
    pub policy_digest: String,
    pub protocol: RegisteredVerificationProtocol,
    pub expiry_minutes: Option<u16>,
    pub disabled: bool,
}

impl VerificationRegistration {
    fn binding(&self) -> VerificationDefinitionBinding {
        VerificationDefinitionBinding {
            organization_id: self.definition.organization_id.clone(),
            definition_id: self.definition.id.clone(),
            version: self.definition.version,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Organization {
    organization_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Register {
    organization_id: String,
    definition_id: String,
    definition_version: u32,
    issuer_did: String,
    protocol: RegisteredVerificationProtocol,
    expiry_minutes: Option<u16>,
}

pub(crate) fn routes() -> Router<FlowHttpState> {
    Router::new()
        .route(REGISTRATION, put(register).delete(disable))
        .route(
            "/v1/flows/verification-registrations/{registration_id}/start",
            post(start),
        )
        .layer(DefaultBodyLimit::max(4096))
}

async fn register(
    FlowRequestState(state): FlowRequestState,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Register>,
) -> Result<StatusCode, FlowHttpError> {
    authenticate_gateway_service(&state, &headers)?;
    require_gateway_tenant(&headers, &input.organization_id)?;
    let principal = authorize(
        &state,
        &headers,
        &input.organization_id,
        "flow-definition:activate",
    )
    .await?;
    if !valid_application_id(&id)
        || !input.issuer_did.starts_with("did:")
        || input.issuer_did.len() > 2048
        || input
            .issuer_did
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "FLOW.VERIFICATION_REGISTRATION_INVALID",
            "Invalid registration identifier or issuer DID",
        ));
    }
    let definition = state
        .repository
        .definition(&input.definition_id)
        .await?
        .ok_or_else(unavailable)?;
    VerificationDefinitionBinding {
        organization_id: input.organization_id.clone(),
        definition_id: input.definition_id,
        version: input.definition_version,
    }
    .validate(&definition)
    .map_err(|_| unavailable())?;
    if input.expiry_minutes.is_some_and(|minutes| {
        minutes == 0 || u32::from(minutes) * 60 > definition.default_timeout_seconds
    }) {
        return Err(FlowHttpError::new(
            StatusCode::BAD_REQUEST,
            "FLOW.VERIFICATION_REGISTRATION_EXPIRY",
            "Registration lifetime must be within the selected definition's limit",
        ));
    }
    validate_definition_references(
        &state.providers,
        &principal,
        &input.organization_id,
        &definition_references(&definition),
        true,
    )
    .await?;
    let policy_digest = state
        .providers
        .presentation_policy
        .as_ref()
        .ok_or_else(unavailable)?
        .configuration_digest(
            definition
                .presentation_policy_id
                .as_deref()
                .ok_or_else(unavailable)?,
        )
        .await?;
    if !valid_policy_digest(&policy_digest) {
        return Err(unavailable());
    }
    let registration = VerificationRegistration {
        id,
        definition,
        issuer_did: input.issuer_did,
        protocol: input.protocol,
        expiry_minutes: input.expiry_minutes,
        policy_digest,
        disabled: false,
    };
    if state
        .repository
        .create_verification_registration(&registration)
        .await?
    {
        return Ok(StatusCode::CREATED);
    }
    if state
        .repository
        .verification_registration(&input.organization_id, &registration.id)
        .await?
        .as_ref()
        == Some(&registration)
    {
        return Ok(StatusCode::NO_CONTENT);
    }
    Err(unavailable())
}

async fn disable(
    FlowRequestState(state): FlowRequestState,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(input): Query<Organization>,
) -> Result<StatusCode, FlowHttpError> {
    authenticate_gateway_service(&state, &headers)?;
    require_gateway_tenant(&headers, &input.organization_id)?;
    authorize(
        &state,
        &headers,
        &input.organization_id,
        "flow-definition:activate",
    )
    .await?;
    if !valid_application_id(&id)
        || !state
            .repository
            .disable_verification_registration(&input.organization_id, &id)
            .await?
    {
        return Err(unavailable());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn start(
    FlowRequestState(state): FlowRequestState,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Organization>,
) -> Result<
    (
        StatusCode,
        [(header::HeaderName, &'static str); 1],
        Json<VerificationRequestResponse>,
    ),
    FlowHttpError,
> {
    authenticate_gateway_service(&state, &headers)?;
    require_gateway_tenant(&headers, &input.organization_id)?;
    let principal = authorize(
        &state,
        &headers,
        &input.organization_id,
        "flow-instance:start",
    )
    .await?;
    if !valid_application_id(&id) {
        return Err(unavailable());
    }
    let registration = state
        .repository
        .verification_registration(&input.organization_id, &id)
        .await?
        .filter(|registration| !registration.disabled)
        .ok_or_else(unavailable)?;
    validate_definition_references(
        &state.providers,
        &principal,
        &input.organization_id,
        &definition_references(&registration.definition),
        true,
    )
    .await?;
    let key = start_key(&headers)?;
    let instance_id = registered_instance_id(&input.organization_id, &id, &principal, key);
    let mut prepared = prepare_registered_verification_start(
        &state.providers,
        &state.verification.callback_destinations,
        &registration.definition,
        &registration.binding(),
        &registration.issuer_did,
        &registration.policy_digest,
        registration.protocol,
        registration.expiry_minutes,
        instance_id,
        &state.verification.verification_start,
        VerificationStartContext {
            public_base_url: &state.public_base_url,
            allow_http_loopback: state.verification.allow_http_loopback,
            principal_id: &principal,
            now:
                marty_service_contracts::utc_timestamp::from_unix_micros(
                    marty_service_contracts::utc_timestamp::unix_micros(
                        time::OffsetDateTime::now_utc(),
                    ),
                )
                .ok_or_else(unavailable)?,
        },
    )
    .await
    .map_err(|_| unavailable())?;
    prepared.instance.context[REGISTRATION_CONTEXT] = json!(registration.id);
    let (status, response) = match state
        .repository
        .commit_registered_verification(&registration, &prepared.instance)
        .await?
    {
        RegisteredStart::Created => (StatusCode::CREATED, prepared.response),
        RegisteredStart::Replay(instance) => (
            StatusCode::OK,
            registered_response(&registration, &instance)?,
        ),
        RegisteredStart::Unavailable => return Err(unavailable()),
    };
    Ok((
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(response),
    ))
}

fn start_key(headers: &HeaderMap) -> Result<&str, FlowHttpError> {
    let mut values = headers.get_all("idempotency-key").iter();
    let value = values.next().and_then(|value| value.to_str().ok());
    if values.next().is_none() {
        if let Ok(Some(key)) = crate::validated_client_key(value) {
            return Ok(key);
        }
    }
    Err(FlowHttpError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "FLOW.VERIFICATION_START_KEY_INVALID",
        "Registered verification requires exactly one valid Idempotency-Key",
    ))
}

fn registered_instance_id(organization: &str, id: &str, principal: &str, key: &str) -> Uuid {
    let identity = json!([organization, id, principal, key]).to_string();
    Uuid::new_v5(&START_NAMESPACE, identity.as_bytes())
}

pub(crate) fn is_same_registered_start(
    instance: &crate::FlowInstanceRecord,
    attempted: &crate::FlowInstanceRecord,
    now: time::OffsetDateTime,
) -> bool {
    instance.organization_id == attempted.organization_id
        && instance.flow_definition_id == attempted.flow_definition_id
        && instance.context[REGISTRATION_CONTEXT] == attempted.context[REGISTRATION_CONTEXT]
        && instance.context[PRINCIPAL_CONTEXT] == attempted.context[PRINCIPAL_CONTEXT]
        && instance.status == marty_verification::flow::FlowInstanceStatus::AwaitingWallet
        && instance.expires_at.is_some_and(|expiry| expiry > now)
}

fn registered_response(
    registration: &VerificationRegistration,
    instance: &crate::FlowInstanceRecord,
) -> Result<VerificationRequestResponse, FlowHttpError> {
    let wallet_request = instance.context["qr_code_data"]
        .as_str()
        .ok_or_else(unavailable)?;
    Ok(VerificationRequestResponse {
        instance_id: instance.id.clone(),
        flow_definition_id: instance.flow_definition_id.clone(),
        request_uri: wallet_request.to_owned(),
        qr_code_data: wallet_request.to_owned(),
        presentation_policy_id: registration
            .definition
            .presentation_policy_id
            .clone()
            .ok_or_else(unavailable)?,
        nonce: instance.context["nonce"]
            .as_str()
            .ok_or_else(unavailable)?
            .to_owned(),
        expires_at: marty_service_contracts::utc_timestamp::format(
            instance.expires_at.ok_or_else(unavailable)?,
        )
        .expect("service timestamp must be representable in UTC"),
        status: instance.status.to_string(),
    })
}

fn unavailable() -> FlowHttpError {
    FlowHttpError::new(
        StatusCode::CONFLICT,
        "FLOW.VERIFICATION_REGISTRATION_UNAVAILABLE",
        "Verification registration is absent, changed, or disabled",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_start_key_is_required_unique_and_scoped_to_the_principal_and_registration() {
        let mut headers = HeaderMap::new();
        assert!(start_key(&headers).is_err());
        headers.append("idempotency-key", "request-1".parse().unwrap());
        let key = start_key(&headers).unwrap();
        let id = registered_instance_id("org-1", "oidf", "operator", key);
        assert_eq!(id, registered_instance_id("org-1", "oidf", "operator", key));
        for (organization, registration, principal, key) in [
            ("org-2", "oidf", "operator", "request-1"),
            ("org-1", "other", "operator", "request-1"),
            ("org-1", "oidf", "other", "request-1"),
            ("org-1", "oidf", "operator", "request-2"),
        ] {
            assert_ne!(
                id,
                registered_instance_id(organization, registration, principal, key)
            );
        }
        headers.append("idempotency-key", "ambiguous".parse().unwrap());
        assert!(start_key(&headers).is_err());
    }
}
