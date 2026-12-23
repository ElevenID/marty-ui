use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use marty_oid4vci::presentation_request::PresentationRequestArtifacts;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::Duration;
use uuid::Uuid;

use crate::{
    FlowInstanceRecord, FlowProviderError, FlowProviderRegistry, SigningIdentity, SigningRequest,
};

pub(crate) const REQUEST_FORMAT: &str = "oauth-authz-req+jwt";
pub(crate) const REQUEST_PURPOSE: &str = "oid4vp_request_signing";
pub(crate) const REQUEST_ALGORITHM: &str = "ES256";
const MIP_VERSION: &str = "0.3.1";
pub(crate) const FROZEN_VERIFIER_CERTIFICATE: &str = "oid4vp_client_certificate_b64";

#[derive(Clone, Debug, PartialEq)]
pub struct SignedRequestObject {
    pub instance: FlowInstanceRecord,
    pub compact_jwt: String,
    pub client_id: String,
    pub response_uri: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UnsignedAuthorizationRequest {
    pub instance: FlowInstanceRecord,
    pub authorization_request: String,
    pub client_id: String,
    pub response_uri: String,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VerifierDidMethod {
    #[default]
    Web,
    Jwk,
    Key,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Oid4vpClientIdScheme {
    RedirectUri,
    #[default]
    DecentralizedIdentifier,
    X509Hash,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RequestObjectCompatibility {
    #[default]
    Standard,
    Lissi,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RequestObjectTransport {
    #[default]
    RequestUri,
    DigitalCredentialsApi,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestObjectOptions {
    pub verifier_client_id: Option<String>,
    pub wallet_nonce: Option<String>,
    pub verifier_did_method: VerifierDidMethod,
    pub client_id_scheme: Oid4vpClientIdScheme,
    pub x509_certificate_bundle: Option<String>,
    pub compatibility: RequestObjectCompatibility,
    pub transport: RequestObjectTransport,
    pub expected_origins: Vec<String>,
    pub strict_client_metadata: bool,
    pub verifier_display_name: String,
    pub verifier_logo_uri: Option<String>,
}

impl Default for RequestObjectOptions {
    fn default() -> Self {
        Self {
            verifier_client_id: None,
            wallet_nonce: None,
            verifier_did_method: VerifierDidMethod::Web,
            client_id_scheme: Oid4vpClientIdScheme::DecentralizedIdentifier,
            x509_certificate_bundle: None,
            compatibility: RequestObjectCompatibility::Standard,
            transport: RequestObjectTransport::RequestUri,
            expected_origins: Vec::new(),
            strict_client_metadata: false,
            verifier_display_name: "ElevenID LLC".into(),
            verifier_logo_uri: None,
        }
    }
}

#[derive(Debug, Error)]
pub enum FlowRequestObjectError {
    #[error(transparent)]
    Provider(#[from] FlowProviderError),
    #[error("FLOW.REQUEST_OBJECT_INVALID_INSTANCE: {0}")]
    InvalidInstance(&'static str),
    #[error("FLOW.REQUEST_OBJECT_UNSUPPORTED_PROFILE: {0}")]
    UnsupportedProfile(&'static str),
    #[error("FLOW.REQUEST_OBJECT_SERIALIZATION")]
    Serialization,
    #[error("FLOW.REQUEST_OBJECT_INVALID_CLOCK")]
    InvalidClock,
    #[error("FLOW.REQUEST_OBJECT_TOO_LARGE")]
    TooLarge,
    #[error("FLOW.REQUEST_OBJECT_INVALID_IDENTITY: {0}")]
    InvalidIdentity(String),
}

pub fn build_unsigned_url_query(
    mut instance: FlowInstanceRecord,
    artifacts: &PresentationRequestArtifacts,
    public_base_url: &str,
    options: &RequestObjectOptions,
    maximum_length: usize,
    now: time::OffsetDateTime,
) -> Result<UnsignedAuthorizationRequest, FlowRequestObjectError> {
    let profiled = validate_profiled_query_transport(&instance, artifacts, options)?;
    if maximum_length < 1_024 {
        return Err(FlowRequestObjectError::InvalidInstance(
            "URL-query maximum must be at least 1024 bytes",
        ));
    }
    let context = instance
        .context
        .as_object()
        .ok_or(FlowRequestObjectError::InvalidInstance(
            "context must be an object",
        ))?;
    if context.get("request_transport").and_then(Value::as_str) != Some("url_query")
        || context.get("oid4vp_profile").and_then(Value::as_str) == Some("haip")
        || context.get("flow_type").and_then(Value::as_str) == Some("siop_v2")
    {
        return Err(FlowRequestObjectError::UnsupportedProfile(
            "unsigned URL-query requires a standard OID4VP flow",
        ));
    }
    let nonce = context
        .get("nonce")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or(FlowRequestObjectError::InvalidInstance("nonce is required"))?
        .to_owned();
    let base = public_base_url.trim_end_matches('/');
    let response_uri = format!("{base}/v1/flows/instances/{}/submit", instance.id);
    let client_id = format!("redirect_uri:{response_uri}");
    // An unsigned request cannot inherit a certificate claimed by its caller.
    if context.contains_key(FROZEN_VERIFIER_CERTIFICATE) {
        return Err(FlowRequestObjectError::InvalidIdentity(
            "unsigned request cannot carry a frozen signing certificate".into(),
        ));
    }
    let metadata = selected_client_metadata(base, options, profiled);
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in [
        ("response_type", "vp_token".to_owned()),
        ("client_id", client_id.clone()),
        ("nonce", nonce.clone()),
        ("response_mode", "direct_post".to_owned()),
        ("response_uri", response_uri.clone()),
        ("state", instance.id.clone()),
        (
            "client_metadata",
            serde_json::to_string(&metadata).map_err(|_| FlowRequestObjectError::Serialization)?,
        ),
        (
            "dcql_query",
            serde_json::to_string(&artifacts.dcql_query)
                .map_err(|_| FlowRequestObjectError::Serialization)?,
        ),
    ] {
        serializer.append_pair(name, &value);
    }
    let authorization_request = format!("openid4vp://authorize?{}", serializer.finish());
    if authorization_request.len() > maximum_length {
        return Err(FlowRequestObjectError::TooLarge);
    }
    let instance_id = instance.id.clone();
    let context =
        instance
            .context
            .as_object_mut()
            .ok_or(FlowRequestObjectError::InvalidInstance(
                "context must be an object",
            ))?;
    context.insert("oid4vp_client_id".into(), json!(client_id));
    context.insert("oid4vp_response_uri".into(), json!(response_uri));
    context.insert("oid4vp_response_encryption_jwk".into(), Value::Null);
    context.insert("oid4vp_expected_state".into(), json!(instance_id));
    context.insert("verification_audience".into(), json!(client_id));
    context.insert("oid4vp_verifier_context".into(), json!(true));
    let request = json!({
        "dcql_query": artifacts.dcql_query,
        "response_mode": "direct_post"
    });
    record_presentation_message(
        context,
        &instance_id,
        &client_id,
        &nonce,
        Some(response_uri.as_str()),
        &request,
        now,
    )?;
    instance.updated_at = now;
    Ok(UnsignedAuthorizationRequest {
        instance,
        authorization_request,
        client_id,
        response_uri,
    })
}

pub async fn build_standard_request_object(
    providers: &FlowProviderRegistry,
    instance: FlowInstanceRecord,
    artifacts: Option<&PresentationRequestArtifacts>,
    public_base_url: &str,
    verifier_client_id: Option<&str>,
    wallet_nonce: Option<&str>,
    now: time::OffsetDateTime,
) -> Result<SignedRequestObject, FlowRequestObjectError> {
    build_profiled_request_object(
        providers,
        instance,
        artifacts,
        public_base_url,
        &RequestObjectOptions {
            verifier_client_id: verifier_client_id.map(str::to_owned),
            wallet_nonce: wallet_nonce.map(str::to_owned),
            ..RequestObjectOptions::default()
        },
        now,
    )
    .await
}

pub async fn build_profiled_request_object(
    providers: &FlowProviderRegistry,
    instance: FlowInstanceRecord,
    artifacts: Option<&PresentationRequestArtifacts>,
    public_base_url: &str,
    options: &RequestObjectOptions,
    now: time::OffsetDateTime,
) -> Result<SignedRequestObject, FlowRequestObjectError> {
    build_profiled_request_object_inner(
        providers,
        instance,
        artifacts,
        public_base_url,
        options,
        now,
        false,
    )
    .await
}

pub(crate) async fn build_paired_wallet_request_object(
    providers: &FlowProviderRegistry,
    instance: FlowInstanceRecord,
    artifacts: &PresentationRequestArtifacts,
    public_base_url: &str,
    options: &RequestObjectOptions,
    now: time::OffsetDateTime,
) -> Result<SignedRequestObject, FlowRequestObjectError> {
    build_profiled_request_object_inner(
        providers,
        instance,
        Some(artifacts),
        public_base_url,
        options,
        now,
        true,
    )
    .await
}

async fn build_profiled_request_object_inner(
    providers: &FlowProviderRegistry,
    mut instance: FlowInstanceRecord,
    artifacts: Option<&PresentationRequestArtifacts>,
    public_base_url: &str,
    options: &RequestObjectOptions,
    now: time::OffsetDateTime,
    paired_wallet: bool,
) -> Result<SignedRequestObject, FlowRequestObjectError> {
    let profiled = artifacts
        .map(|artifacts| validate_profiled_query_transport(&instance, artifacts, options))
        .transpose()?
        .flatten();
    let context = instance
        .context
        .as_object()
        .ok_or(FlowRequestObjectError::InvalidInstance(
            "context must be an object",
        ))?;
    if context.get("request_transport").and_then(Value::as_str) == Some("url_query") {
        return Err(FlowRequestObjectError::UnsupportedProfile(
            "url_query has no request object",
        ));
    }
    let haip = context.get("oid4vp_profile").and_then(Value::as_str) == Some("haip");
    let issuer_did = context
        .get("oid4vp_issuer_did")
        .and_then(Value::as_str)
        .filter(|value| value.starts_with("did:"))
        .ok_or(FlowRequestObjectError::InvalidInstance(
            "oid4vp_issuer_did is required",
        ))?
        .to_owned();
    let identity_provider =
        providers
            .signing_identity
            .as_ref()
            .ok_or(FlowProviderError::Unavailable {
                provider: "signing_identity",
            })?;
    let identity = identity_provider
        .resolve(
            &instance.organization_id,
            &issuer_did,
            REQUEST_PURPOSE,
            REQUEST_FORMAT,
            Some(REQUEST_ALGORITHM),
        )
        .await?;
    identity.validate_binding(
        &instance.organization_id,
        &issuer_did,
        REQUEST_PURPOSE,
        REQUEST_FORMAT,
        Some(REQUEST_ALGORITHM),
    )?;
    let is_siop = context.get("flow_type").and_then(Value::as_str) == Some("siop_v2");
    let base = public_base_url.trim_end_matches('/');
    let response_uri = if is_siop {
        format!("{base}/v1/flows/siop/submit")
    } else {
        format!("{base}/v1/flows/instances/{}/submit", instance.id)
    };
    let (client_id, verifier_did, request_x5c) = if is_siop {
        (
            options
                .verifier_client_id
                .as_deref()
                .filter(|value| !value.trim().is_empty())
                .map_or_else(|| format!("{base}/verifier"), str::to_owned),
            None,
            None,
        )
    } else {
        let (client_id, verifier_did, request_x5c) =
            resolve_oid4vp_client_identity(&identity, &response_uri, options)?;
        (client_id, Some(verifier_did), request_x5c)
    };
    let request_leaf = match request_x5c.as_deref() {
        Some(chain) => {
            let leaf = chain.first().ok_or(FlowRequestObjectError::Serialization)?;
            if !certificate_matches_client_id(leaf, &client_id) {
                return Err(FlowRequestObjectError::InvalidIdentity(
                    "request signing certificate does not match the client ID".into(),
                ));
            }
            Some(leaf.as_str())
        }
        None => None,
    };
    if let Some(existing) = context.get(FROZEN_VERIFIER_CERTIFICATE) {
        if request_leaf.is_none() || existing.as_str() != request_leaf {
            return Err(FlowRequestObjectError::InvalidIdentity(
                "verifier signing certificate changed after the request was created".into(),
            ));
        }
    }
    if !is_siop {
        validate_existing_client_identity(
            context.get("oid4vp_client_id").and_then(Value::as_str),
            &client_id,
            verifier_did
                .as_deref()
                .ok_or(FlowRequestObjectError::Serialization)?,
            options.compatibility,
        )?;
    }
    let nonce = context
        .get("nonce")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or(FlowRequestObjectError::InvalidInstance("nonce is required"))?
        .to_owned();
    let expires_at = instance
        .expires_at
        .or_else(|| now.checked_add(Duration::minutes(15)))
        .ok_or(FlowRequestObjectError::InvalidClock)?;
    let dc_api = options.transport == RequestObjectTransport::DigitalCredentialsApi;
    if dc_api && is_siop {
        return Err(FlowRequestObjectError::UnsupportedProfile(
            "Digital Credentials API does not support SIOP",
        ));
    }
    if dc_api && options.expected_origins.is_empty() {
        return Err(FlowRequestObjectError::InvalidInstance(
            "Digital Credentials API requires expected origins",
        ));
    }
    let response_encryption = if !is_siop
        && (haip || (dc_api && options.compatibility == RequestObjectCompatibility::Standard))
    {
        Some(response_encryption_key(providers, &instance).await?)
    } else {
        None
    };
    let mut payload = if is_siop {
        json!({
            "aud": "https://self-issued.me/v2",
            "client_id": client_id,
            "exp": expires_at.unix_timestamp(),
            "iat": now.unix_timestamp(),
            "iss": client_id,
            "nonce": nonce,
            "redirect_uri": response_uri,
            "response_type": "id_token",
            "scope": "openid",
            "state": instance.id,
            "subject_syntax_types_supported": ["urn:ietf:params:oauth:jwk-thumbprint"]
        })
    } else {
        let artifacts = artifacts.ok_or(FlowRequestObjectError::InvalidInstance(
            "OID4VP query artifacts are required",
        ))?;
        let mut payload = json!({
            "aud": "https://self-issued.me/v2",
            "client_id": client_id,
            "exp": expires_at.unix_timestamp(),
            "iat": now.unix_timestamp(),
            "iss": client_id,
            "nonce": nonce,
            "response_mode": "direct_post",
            "response_type": "vp_token",
            "response_uri": response_uri,
            "state": instance.id
        });
        match options.compatibility {
            RequestObjectCompatibility::Standard => {
                payload["client_metadata"] = if paired_wallet {
                    paired_wallet_client_metadata(base, options)
                } else {
                    selected_client_metadata(base, options, profiled)
                };
                payload["dcql_query"] = artifacts.dcql_query.clone();
            }
            RequestObjectCompatibility::Lissi => {
                if haip {
                    return Err(FlowRequestObjectError::UnsupportedProfile(
                        "HAIP is incompatible with LISSI",
                    ));
                }
                payload["client_id_scheme"] = json!("did");
                payload["presentation_definition"] = artifacts.presentation_definition.clone();
            }
        }
        if dc_api {
            payload["response_mode"] = json!("dc_api.jwt");
            payload["expected_origins"] = json!(options.expected_origins);
            let object = payload
                .as_object_mut()
                .ok_or(FlowRequestObjectError::Serialization)?;
            object.remove("response_uri");
            object.remove("state");
        }
        payload
    };
    if let Some((public_jwk, _)) = &response_encryption {
        payload["response_mode"] = json!(if dc_api {
            "dc_api.jwt"
        } else {
            "direct_post.jwt"
        });
        payload["client_metadata"]["encrypted_response_enc_values_supported"] =
            json!(["A128GCM", "A256GCM"]);
        payload["client_metadata"]["jwks"] = json!({"keys": [public_jwk]});
    }
    if let Some(wallet_nonce) = options
        .wallet_nonce
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        payload
            .as_object_mut()
            .ok_or(FlowRequestObjectError::Serialization)?
            .insert("wallet_nonce".into(), json!(wallet_nonce));
    }
    let request_kid = verifier_did
        .as_deref()
        .map(|did| verifier_request_kid(&identity, did, options.verifier_did_method))
        .transpose()?;
    let compact_jwt = sign_payload(
        identity_provider.as_ref(),
        &instance.id,
        &identity,
        &payload,
        request_kid.as_deref(),
        request_x5c.as_deref(),
    )
    .await?;
    let instance_id = instance.id.clone();
    let context =
        instance
            .context
            .as_object_mut()
            .ok_or(FlowRequestObjectError::InvalidInstance(
                "context must be an object",
            ))?;
    if is_siop {
        context.insert("siop_client_id".into(), json!(client_id));
    } else {
        context.insert("oid4vp_client_id".into(), json!(client_id));
        if let Some(leaf) = request_leaf {
            // The exact leaf used in the protected request header, not a
            // later certificate lookup or a wallet-supplied certificate.
            context.insert(FROZEN_VERIFIER_CERTIFICATE.into(), json!(leaf));
        }
        context.insert(
            "oid4vp_response_uri".into(),
            if dc_api {
                Value::Null
            } else {
                json!(response_uri)
            },
        );
        if !dc_api {
            context.insert("oid4vp_expected_state".into(), json!(instance_id));
            context.insert("verification_audience".into(), json!(client_id));
        }
        context.insert("oid4vp_verifier_context".into(), json!(true));
        if let Some((public_jwk, key_reference)) = response_encryption {
            context.insert(
                "haip_response_encryption_public_jwk".into(),
                public_jwk.clone(),
            );
            context.insert(
                "haip_response_encryption_key_reference".into(),
                json!(key_reference),
            );
            context.insert("oid4vp_response_encryption_jwk".into(), public_jwk);
            if dc_api {
                context.insert(
                    "dc_api_expected_origins".into(),
                    json!(options.expected_origins),
                );
                context.insert("dc_api_protocol".into(), json!("openid4vp-v1-signed"));
                context.insert("dc_api_response_mode".into(), json!("dc_api.jwt"));
                context.insert("dc_api_jwe_alg".into(), json!("ECDH-ES"));
                context.insert("dc_api_jwe_enc".into(), json!("A256GCM"));
            } else {
                context.insert("haip_response_mode".into(), json!("direct_post.jwt"));
                context.insert("haip_jwe_alg".into(), json!("ECDH-ES"));
                context.insert("haip_jwe_enc".into(), json!("A256GCM"));
            }
        } else {
            context.insert("oid4vp_response_encryption_jwk".into(), Value::Null);
        }
        record_presentation_message(
            context,
            &instance_id,
            &client_id,
            &nonce,
            (!dc_api).then_some(response_uri.as_str()),
            &payload,
            now,
        )?;
    }
    instance.updated_at = now;
    Ok(SignedRequestObject {
        instance,
        compact_jwt,
        client_id,
        response_uri,
    })
}

/// Read a persisted remote recipient. Both request retrieval and response
/// submission must reject legacy envelopes, incomplete bindings and drifted keys.
pub(crate) fn stored_haip_key(instance: &FlowInstanceRecord) -> Option<(&str, &str, &Value)> {
    let context = instance.context.as_object()?;
    if context.contains_key("haip_response_encryption_key_envelope") {
        return None;
    }
    let reference = context
        .get("haip_response_encryption_key_reference")?
        .as_str()?;
    let version = marty_oid4vp_contract::haip_key::version_for(
        reference,
        &instance.organization_id,
        &instance.id,
    )?;
    let public = context.get("haip_response_encryption_public_jwk")?;
    marty_oid4vp_contract::haip_key::matches_public_jwk(public, version)
        .then_some((reference, version, public))
}

async fn response_encryption_key(
    providers: &FlowProviderRegistry,
    instance: &FlowInstanceRecord,
) -> Result<(Value, String), FlowRequestObjectError> {
    let context = instance
        .context
        .as_object()
        .ok_or(FlowRequestObjectError::InvalidInstance(
            "context must be an object",
        ))?;
    let provider = providers
        .flow_key_envelope
        .as_ref()
        .ok_or(FlowProviderError::Unavailable {
            provider: "flow_key_envelope",
        })?;
    if [
        "haip_response_encryption_key_reference",
        "haip_response_encryption_public_jwk",
        "haip_response_encryption_key_envelope",
    ]
    .iter()
    .any(|key| context.contains_key(*key))
    {
        let (reference, version, public) =
            stored_haip_key(instance).ok_or(FlowRequestObjectError::Serialization)?;
        let remote = provider
            .resolve_haip_key(&instance.organization_id, &instance.id, version)
            .await?;
        if remote.organization_id != instance.organization_id
            || remote.flow_instance_id != instance.id
            || remote.key_reference != reference
            || remote.public_jwk != *public
        {
            return Err(FlowProviderError::InvalidResponse {
                provider: "flow_key_envelope",
                message: "stored response encryption key differs from remote custody".into(),
            }
            .into());
        }
        return Ok((public.clone(), reference.into()));
    }
    let remote = provider
        .create_haip_key(&instance.organization_id, &instance.id)
        .await?;
    let version = marty_oid4vp_contract::haip_key::version_for(
        &remote.key_reference,
        &instance.organization_id,
        &instance.id,
    );
    if remote.organization_id != instance.organization_id
        || remote.flow_instance_id != instance.id
        || !version.is_some_and(|version| {
            marty_oid4vp_contract::haip_key::matches_public_jwk(&remote.public_jwk, version)
        })
    {
        return Err(FlowProviderError::InvalidResponse {
            provider: "flow_key_envelope",
            message: "remote response encryption key binding mismatch".into(),
        }
        .into());
    }
    Ok((remote.public_jwk, remote.key_reference))
}

fn verifier_did(
    identity: &SigningIdentity,
    method: VerifierDidMethod,
) -> Result<String, FlowRequestObjectError> {
    match method {
        VerifierDidMethod::Web => Ok(identity.issuer_did.clone()),
        VerifierDidMethod::Jwk | VerifierDidMethod::Key => {
            let public_jwk = serde_json::to_string(&identity.public_jwk)
                .map_err(|_| FlowRequestObjectError::Serialization)?;
            marty_didcomm::derive_p256_did_identifier(
                &public_jwk,
                if method == VerifierDidMethod::Jwk {
                    "did:jwk"
                } else {
                    "did:key"
                },
            )
            .map_err(|error| FlowRequestObjectError::InvalidIdentity(error.to_string()))
        }
    }
}

pub(crate) fn verifier_request_kid(
    identity: &SigningIdentity,
    verifier_did: &str,
    method: VerifierDidMethod,
) -> Result<String, FlowRequestObjectError> {
    match method {
        VerifierDidMethod::Web => Ok(identity.verification_method_id.clone()),
        VerifierDidMethod::Jwk => Ok(format!("{verifier_did}#0")),
        VerifierDidMethod::Key => {
            let fingerprint = verifier_did.strip_prefix("did:key:").ok_or_else(|| {
                FlowRequestObjectError::InvalidIdentity("derived did:key is malformed".into())
            })?;
            Ok(format!("{verifier_did}#{fingerprint}"))
        }
    }
}

pub(crate) fn resolve_oid4vp_client_identity(
    identity: &SigningIdentity,
    response_uri: &str,
    options: &RequestObjectOptions,
) -> Result<(String, String, Option<Vec<String>>), FlowRequestObjectError> {
    let verifier_did = verifier_did(identity, options.verifier_did_method)?;
    match options.compatibility {
        RequestObjectCompatibility::Lissi => Ok((verifier_did.clone(), verifier_did, None)),
        RequestObjectCompatibility::Standard => match options.client_id_scheme {
            Oid4vpClientIdScheme::RedirectUri => {
                Ok((format!("redirect_uri:{response_uri}"), verifier_did, None))
            }
            Oid4vpClientIdScheme::DecentralizedIdentifier => Ok((
                format!("decentralized_identifier:{verifier_did}"),
                verifier_did,
                None,
            )),
            Oid4vpClientIdScheme::X509Hash => {
                let certificate_bundle = options
                    .x509_certificate_bundle
                    .as_deref()
                    .filter(|value| !value.trim().is_empty())
                    .ok_or_else(|| {
                        FlowRequestObjectError::InvalidIdentity(
                            "x509_hash requires a verifier certificate bundle".into(),
                        )
                    })?;
                let jwk = serde_json::from_value(
                    serde_json::to_value(&identity.public_jwk)
                        .map_err(|_| FlowRequestObjectError::Serialization)?,
                )
                .map_err(|error| FlowRequestObjectError::InvalidIdentity(error.to_string()))?;
                let x509 =
                    marty_verification::oid4vp::x509_hash_client_identity(certificate_bundle, &jwk)
                        .map_err(|error| {
                            FlowRequestObjectError::InvalidIdentity(error.to_string())
                        })?;
                Ok((x509.client_id, verifier_did, Some(x509.x5c)))
            }
        },
    }
}

// RFC 7515 x5c uses standard base64, while the x509_hash client
// identifier uses base64url of the SHA-256 of the exact DER leaf.
fn certificate_matches_client_id(leaf: &str, client_id: &str) -> bool {
    if leaf.is_empty() || leaf.len() > 87_384 {
        return false;
    }
    let Ok(der) = STANDARD.decode(leaf) else {
        return false;
    };
    !der.is_empty()
        && der.len() <= 65_536
        && STANDARD.encode(&der) == leaf
        && client_id.strip_prefix("x509_hash:")
            == Some(URL_SAFE_NO_PAD.encode(Sha256::digest(&der)).as_str())
}

/// Retained certificate data is public but must be bound to the exact
/// authenticated request client ID. Existing pre-migration requests have no
/// certificate here and may continue through their existing verifier.
pub(crate) fn frozen_verifier_certificate<'a>(
    context: &'a Map<String, Value>,
    client_id: &str,
) -> Result<Option<&'a str>, FlowRequestObjectError> {
    let Some(value) = context.get(FROZEN_VERIFIER_CERTIFICATE) else {
        return Ok(None);
    };
    let leaf = value
        .as_str()
        .filter(|leaf| certificate_matches_client_id(leaf, client_id))
        .ok_or_else(|| {
            FlowRequestObjectError::InvalidIdentity(
                "frozen verifier signing certificate does not match the request".into(),
            )
        })?;
    Ok(Some(leaf))
}

fn validate_existing_client_identity(
    existing: Option<&str>,
    client_id: &str,
    verifier_did: &str,
    compatibility: RequestObjectCompatibility,
) -> Result<(), FlowRequestObjectError> {
    let Some(existing) = existing.filter(|value| !value.trim().is_empty()) else {
        return Ok(());
    };
    let valid = match compatibility {
        RequestObjectCompatibility::Standard => existing == client_id,
        RequestObjectCompatibility::Lissi => {
            existing == verifier_did
                || existing == format!("decentralized_identifier:{verifier_did}")
        }
    };
    if valid {
        Ok(())
    } else {
        Err(FlowRequestObjectError::InvalidIdentity(
            "verifier identity changed after the flow was created".into(),
        ))
    }
}

async fn sign_payload(
    provider: &dyn crate::SigningIdentityProvider,
    operation_id: &str,
    identity: &SigningIdentity,
    payload: &Value,
    request_kid: Option<&str>,
    x5c: Option<&[String]>,
) -> Result<String, FlowRequestObjectError> {
    let mut header = json!({
        "alg": REQUEST_ALGORITHM,
        "kid": request_kid.unwrap_or(&identity.verification_method_id),
        "typ": REQUEST_FORMAT
    });
    if let Some(x5c) = x5c.filter(|values| !values.is_empty()) {
        header
            .as_object_mut()
            .ok_or(FlowRequestObjectError::Serialization)?
            .remove("kid");
        header["x5c"] = json!(x5c);
    }
    let protected = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).map_err(|_| FlowRequestObjectError::Serialization)?);
    let payload = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(payload).map_err(|_| FlowRequestObjectError::Serialization)?);
    let signing_input = format!("{protected}.{payload}");
    let request = SigningRequest {
        operation_id: operation_id.to_owned(),
        organization_id: identity.organization_id.clone(),
        issuer_did: identity.issuer_did.clone(),
        verification_method_id: identity.verification_method_id.clone(),
        signing_key_reference: identity.signing_key_reference.clone(),
        key_purpose: REQUEST_PURPOSE.into(),
        credential_format: REQUEST_FORMAT.into(),
        algorithm: REQUEST_ALGORITHM.into(),
        payload_b64url: URL_SAFE_NO_PAD.encode(signing_input.as_bytes()),
    };
    let result = provider.sign(&request).await?;
    result.validate_binding(&request)?;
    Ok(format!("{signing_input}.{}", result.signature_raw_b64url))
}

pub(crate) fn validate_profiled_query_transport(
    instance: &FlowInstanceRecord,
    artifacts: &PresentationRequestArtifacts,
    options: &RequestObjectOptions,
) -> Result<
    Option<marty_oid4vp_contract::jwt_vc_profile::JwtVcProfileBinding>,
    FlowRequestObjectError,
> {
    let query = marty_oid4vp_contract::jwt_vc_profile::profiled_jwt_vc_query(&artifacts.dcql_query)
        .map_err(|_| FlowRequestObjectError::UnsupportedProfile("invalid explicit JWT-VC query"))?;
    if let Some(query) = query {
        if artifacts.presentation_definition != json!({})
            || options.compatibility != RequestObjectCompatibility::Standard
            || options.transport != RequestObjectTransport::RequestUri
            || instance.context["oid4vp_profile"].as_str() == Some("haip")
            || instance.context["flow_type"].as_str() == Some("siop_v2")
        {
            return Err(FlowRequestObjectError::UnsupportedProfile(
                "explicit JWT-VC requires standard OID4VP DCQL",
            ));
        }
        return Ok(Some(query.binding));
    }
    Ok(None)
}

pub(crate) fn paired_wallet_client_metadata(
    base_url: &str,
    options: &RequestObjectOptions,
) -> Value {
    let mut metadata = client_metadata(base_url, options);
    metadata["vp_formats_supported"] = json!({
        "dc+sd-jwt": {
            "sd-jwt_alg_values": ["ES256", "ES384", "EdDSA", "RS256"],
            "kb-jwt_alg_values": ["ES256"]
        }
    });
    metadata
}

fn selected_client_metadata(
    base_url: &str,
    options: &RequestObjectOptions,
    profiled: Option<marty_oid4vp_contract::jwt_vc_profile::JwtVcProfileBinding>,
) -> Value {
    let mut metadata = client_metadata(base_url, options);
    if let Some(binding) = profiled {
        let presentation_format = match binding.securing_profile() {
            marty_oid4vp_contract::jwt_vc_profile::JwtVcSecuringProfile::MartyNestedVc2JwtV1 => {
                "jwt_vp"
            }
            marty_oid4vp_contract::jwt_vc_profile::JwtVcSecuringProfile::W3cVc2Jose2026V1 => {
                "application/vp+jwt"
            }
        };
        metadata["vp_formats_supported"] = json!({
            (binding.credential_format()): {"alg_values_supported": ["ES256", "ES384", "EdDSA", "RS256"]},
            (presentation_format): {"alg_values_supported": ["ES256", "ES384", "EdDSA", "RS256"]}
        });
    }
    metadata
}

fn client_metadata(base_url: &str, options: &RequestObjectOptions) -> Value {
    let mut metadata = json!({
        "vp_formats_supported": {
            "dc+sd-jwt": {
                "kb-jwt_alg_values": ["ES256", "EdDSA"],
                "sd-jwt_alg_values": ["ES256", "EdDSA"]
            },
            "jwt_vc_json": {"alg_values_supported": ["ES256", "EdDSA"]},
            "jwt_vp": {"alg_values_supported": ["ES256", "EdDSA"]},
            "ldp_vp": {"proof_type_values_supported": ["Ed25519Signature2020"]},
            "mso_mdoc": {"issuerauth_alg_values": [-7], "deviceauth_alg_values": [-7]},
            "vc+sd-jwt": {
                "kb-jwt_alg_values": ["ES256", "EdDSA"],
                "sd-jwt_alg_values": ["ES256", "EdDSA"]
            }
        }
    });
    if !options.strict_client_metadata {
        metadata["client_name"] = json!(options.verifier_display_name);
        metadata["logo_uri"] = json!(options
            .verifier_logo_uri
            .clone()
            .unwrap_or_else(|| format!("{base_url}/favicon.svg")));
    }
    metadata
}

fn record_presentation_message(
    context: &mut Map<String, Value>,
    instance_id: &str,
    client_id: &str,
    nonce: &str,
    response_uri: Option<&str>,
    request: &Value,
    now: time::OffsetDateTime,
) -> Result<(), FlowRequestObjectError> {
    let message = json!({
        "mip_version": MIP_VERSION,
        "message_type": "PresentationRequest",
        "message_id": Uuid::new_v4().to_string(),
        "correlation_id": instance_id,
        "timestamp": marty_service_contracts::utc_timestamp::format_with_offset(now),
        "sender_id": client_id,
        "nonce": nonce,
        "payload": {
            "client_id": client_id,
            "response_type": "vp_token",
            "nonce": nonce,
            "presentation_definition": request.get("presentation_definition"),
            "dcql_query": request.get("dcql_query"),
            "mip_flow_instance_id": instance_id,
            "mip_policy_id": context.get("presentation_policy_id"),
            "response_mode": request.get("response_mode"),
            "response_uri": response_uri
        },
        "signature": null
    });
    context
        .entry("mip_messages")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or(FlowRequestObjectError::InvalidInstance(
            "mip_messages must be an object",
        ))?
        .insert("presentation_request".into(), message);
    Ok(())
}

#[cfg(test)]
mod frozen_certificate_tests {
    use super::*;

    #[test]
    fn exact_leaf_is_required_for_frozen_certificate_binding() {
        let leaf = STANDARD.encode(b"synthetic public DER bytes");
        let client_id = format!(
            "x509_hash:{}",
            URL_SAFE_NO_PAD.encode(Sha256::digest(b"synthetic public DER bytes"))
        );
        let mut context = Map::new();
        assert_eq!(
            frozen_verifier_certificate(&context, &client_id).unwrap(),
            None
        );
        context.insert(FROZEN_VERIFIER_CERTIFICATE.into(), json!(leaf));
        assert_eq!(
            frozen_verifier_certificate(&context, &client_id).unwrap(),
            Some(leaf.as_str())
        );
        assert!(frozen_verifier_certificate(&context, "redirect_uri:https://example.org").is_err());
        context.insert(
            FROZEN_VERIFIER_CERTIFICATE.into(),
            json!(STANDARD.encode(b"another leaf")),
        );
        assert!(frozen_verifier_certificate(&context, &client_id).is_err());
        context.insert(FROZEN_VERIFIER_CERTIFICATE.into(), Value::Null);
        assert!(frozen_verifier_certificate(&context, &client_id).is_err());
    }
}
