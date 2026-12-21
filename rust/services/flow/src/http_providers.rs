use std::{collections::BTreeMap, sync::Arc, time::Duration};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use marty_passport_auth::PassportTenantCredentialSource;
#[cfg(test)]
use marty_passport_auth::PassportTenantKeyring;
use marty_signing_grant::{
    minter::{GrantMinter, GrantMinting},
    GrantBinding, SigningOrigin, HEADER_NAME,
};
use reqwest::{Client, Method, StatusCode};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use url::Url;

use crate::{
    FlowKeyEnvelopeProvider, FlowProviderError, FlowReference, FlowReferenceKind,
    FlowReferenceProvider, HaipRemoteKey, PhysicalDocumentOperation, PhysicalDocumentProvider,
    PhysicalDocumentRequest, PhysicalDocumentResult, PhysicalDocumentRoute, SigningIdentity,
    SigningIdentityProvider, SigningRequest, SigningResult,
};

const MAXIMUM_RESPONSE_BYTES: usize = 1024 * 1024;
const HAIP_DECRYPT_PATH: &str = "haip-response-keys/decrypt";
// Signing Keys returns base64url plus two bounded scope identifiers,
// a version and JSON framing. The decoded response stays capped at 1 MiB.
const HAIP_DECRYPT_JSON_BYTES: usize = 4 * MAXIMUM_RESPONSE_BYTES.div_ceil(3) + 512;

#[derive(Default)]
struct RequestContext<'a> {
    principal_id: Option<&'a str>,
    organization_id: Option<&'a str>,
    grant: Option<&'a str>,
    idempotency_key: Option<&'a str>,
    gateway_api_key_actor: Option<&'a marty_api_key_policy::GatewayApiKeyActor>,
}

#[derive(Clone)]
struct BoundedHttpClient {
    client: Client,
    base_url: Url,
    api_key: Option<String>,
    service_token: Option<String>,
    provider: &'static str,
}

impl BoundedHttpClient {
    fn new(
        base_url: &str,
        api_key: &str,
        provider: &'static str,
        timeout: Duration,
    ) -> Result<Self, FlowProviderError> {
        Self::build(base_url, Some(api_key), None, provider, timeout)
    }

    fn build(
        base_url: &str,
        api_key: Option<&str>,
        service_token: Option<&str>,
        provider: &'static str,
        timeout: Duration,
    ) -> Result<Self, FlowProviderError> {
        Self::build_with_ca(base_url, api_key, service_token, provider, timeout, None)
    }

    fn build_with_ca(
        base_url: &str,
        api_key: Option<&str>,
        service_token: Option<&str>,
        provider: &'static str,
        timeout: Duration,
        trusted_ca: Option<&[u8]>,
    ) -> Result<Self, FlowProviderError> {
        let mut base_url = Url::parse(base_url).map_err(|_| invalid_config(provider))?;
        if !matches!(base_url.scheme(), "http" | "https")
            || base_url.host().is_none()
            || !base_url.username().is_empty()
            || base_url.password().is_some()
            || base_url.query().is_some()
            || base_url.fragment().is_some()
            || api_key.is_some_and(|value| value.trim().len() < 16)
            || service_token.is_some_and(|value| value.trim().len() < 16)
            || (trusted_ca.is_some() && base_url.scheme() != "https")
        {
            return Err(invalid_config(provider));
        }
        if !base_url.path().ends_with('/') {
            let path = format!("{}/", base_url.path());
            base_url.set_path(&path);
        }
        let mut builder = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none());
        if let Some(pem) = trusted_ca {
            let text = std::str::from_utf8(pem).map_err(|_| invalid_config(provider))?;
            if pem.is_empty()
                || pem.len() > 65_536
                || !pem.is_ascii()
                || pem.contains(&0)
                || text.contains("PRIVATE KEY")
                || !text.trim().starts_with("-----BEGIN CERTIFICATE-----")
                || !text.trim().ends_with("-----END CERTIFICATE-----")
                || text.matches("-----BEGIN CERTIFICATE-----").count() != 1
                || text.matches("-----END CERTIFICATE-----").count() != 1
            {
                return Err(invalid_config(provider));
            }
            let certificate =
                reqwest::Certificate::from_pem(pem).map_err(|_| invalid_config(provider))?;
            builder = builder
                .tls_certs_only([certificate])
                .https_only(true)
                .no_proxy()
                .retry(reqwest::retry::never());
        }
        let client = builder
            .build()
            .map_err(|_| FlowProviderError::Unavailable { provider })?;
        Ok(Self {
            client,
            base_url,
            api_key: api_key.map(str::to_owned),
            service_token: service_token.map(str::to_owned),
            provider,
        })
    }

    async fn json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Result<T, FlowProviderError> {
        self.json_as(method, path, query, body, None).await
    }

    async fn json_as<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
        principal_id: Option<&str>,
    ) -> Result<T, FlowProviderError> {
        self.json_with_context(
            method,
            path,
            query,
            body,
            RequestContext {
                principal_id,
                ..RequestContext::default()
            },
        )
        .await
    }

    async fn json_for_organization<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
        organization_id: &str,
    ) -> Result<T, FlowProviderError> {
        self.json_for_organization_with_key(method, path, query, body, organization_id, None)
            .await
    }

    async fn json_for_organization_with_key<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
        organization_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<T, FlowProviderError> {
        self.json_with_context(
            method,
            path,
            query,
            body,
            RequestContext {
                organization_id: Some(organization_id),
                idempotency_key,
                ..RequestContext::default()
            },
        )
        .await
    }

    async fn json_with_grant<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
        grant: &str,
    ) -> Result<T, FlowProviderError> {
        self.json_with_context(
            method,
            path,
            query,
            body,
            RequestContext {
                grant: Some(grant),
                ..RequestContext::default()
            },
        )
        .await
    }

    async fn json_with_context<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
        context: RequestContext<'_>,
    ) -> Result<T, FlowProviderError> {
        let url = self
            .base_url
            .join(path)
            .map_err(|_| invalid_config(self.provider))?;
        let mut request = self.client.request(method, url).query(query);
        if let Some(api_key) = &self.api_key {
            request = request.header("X-API-Key", api_key);
        }
        if let Some(service_token) = &self.service_token {
            request = request.header("X-Service-Token", service_token);
        }
        if let Some(idempotency_key) = context.idempotency_key {
            request = request.header("Idempotency-Key", idempotency_key);
        }
        if let Some(actor) = context.gateway_api_key_actor {
            if self.service_token.is_none() {
                return Err(invalid_config(self.provider));
            }
            request = request
                .header("X-API-Key-ID", actor.principal_id())
                .header("X-API-Key-Scopes", actor.scopes_csv());
        }
        if let Some(principal_id) = context.principal_id {
            request = request.header("X-User-ID", principal_id);
        }
        if let Some(organization_id) = context.organization_id {
            request = request.header("X-Organization-ID", organization_id);
        }
        if let Some(grant) = context.grant {
            request = request.header(HEADER_NAME, grant);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut response = request
            .send()
            .await
            .map_err(|_| FlowProviderError::Unavailable {
                provider: self.provider,
            })?;
        if !response.status().is_success() {
            return Err(http_status(self.provider, response.status()));
        }
        let response_limit = if self.provider == "flow_key_envelope" && path == HAIP_DECRYPT_PATH {
            HAIP_DECRYPT_JSON_BYTES
        } else {
            MAXIMUM_RESPONSE_BYTES
        };
        let mut bytes = Vec::new();
        while let Some(chunk) =
            response
                .chunk()
                .await
                .map_err(|_| FlowProviderError::Unavailable {
                    provider: self.provider,
                })?
        {
            if bytes.len().saturating_add(chunk.len()) > response_limit {
                return Err(invalid_response(self.provider));
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| invalid_response(self.provider))
    }
}

#[derive(Clone)]
pub struct HttpFlowReferenceProvider {
    application_templates: BoundedHttpClient,
    delivery_destinations: BoundedHttpClient,
    trust_profiles: BoundedHttpClient,
    deployment_profiles: BoundedHttpClient,
}

impl HttpFlowReferenceProvider {
    pub fn new(
        issuance_native_url: &str,
        issuance_api_key: &str,
        credential_template_url: &str,
        trust_profile_url: &str,
        deployment_profile_url: &str,
        service_token: Option<&str>,
    ) -> Result<Self, FlowProviderError> {
        Self::build(
            issuance_native_url,
            issuance_api_key,
            credential_template_url,
            trust_profile_url,
            deployment_profile_url,
            service_token,
            None,
        )
    }

    /// Use one explicit public workload CA for the fixed HTTPS owner routes.
    /// This does not add an alternate trust source or relax hostname validation.
    pub fn with_trusted_ca(
        issuance_native_url: &str,
        issuance_api_key: &str,
        credential_template_url: &str,
        trust_profile_url: &str,
        deployment_profile_url: &str,
        service_token: Option<&str>,
        trusted_ca: &[u8],
    ) -> Result<Self, FlowProviderError> {
        Self::build(
            issuance_native_url,
            issuance_api_key,
            credential_template_url,
            trust_profile_url,
            deployment_profile_url,
            service_token,
            Some(trusted_ca),
        )
    }

    fn build(
        issuance_native_url: &str,
        issuance_api_key: &str,
        credential_template_url: &str,
        trust_profile_url: &str,
        deployment_profile_url: &str,
        service_token: Option<&str>,
        trusted_ca: Option<&[u8]>,
    ) -> Result<Self, FlowProviderError> {
        Ok(Self {
            application_templates: BoundedHttpClient::build_with_ca(
                issuance_native_url,
                Some(issuance_api_key),
                None,
                "application_template",
                Duration::from_secs(10),
                trusted_ca,
            )?,
            delivery_destinations: BoundedHttpClient::build_with_ca(
                credential_template_url,
                None,
                service_token,
                "delivery_destination",
                Duration::from_secs(10),
                trusted_ca,
            )?,
            trust_profiles: BoundedHttpClient::build_with_ca(
                trust_profile_url,
                None,
                service_token,
                "trust_profile",
                Duration::from_secs(10),
                trusted_ca,
            )?,
            deployment_profiles: BoundedHttpClient::build_with_ca(
                deployment_profile_url,
                None,
                service_token,
                "deployment_profile",
                Duration::from_secs(10),
                trusted_ca,
            )?,
        })
    }

    pub async fn health_check(&self) -> Result<(), FlowProviderError> {
        let (application, delivery, trust, deployment) = tokio::join!(
            self.application_templates
                .json::<Value>(Method::GET, "/health", &[], None),
            self.delivery_destinations
                .json::<Value>(Method::GET, "/health", &[], None),
            self.trust_profiles
                .json::<Value>(Method::GET, "/health", &[], None),
            self.deployment_profiles
                .json::<Value>(Method::GET, "/health", &[], None),
        );
        application?;
        delivery?;
        trust?;
        deployment?;
        Ok(())
    }
}

#[derive(serde::Deserialize)]
struct ReferenceResponse {
    id: String,
    #[serde(default)]
    organization_id: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    is_system: bool,
    #[serde(default)]
    is_enabled: Option<bool>,
}

#[async_trait]
impl FlowReferenceProvider for HttpFlowReferenceProvider {
    async fn resolve(
        &self,
        kind: FlowReferenceKind,
        reference_id: &str,
        principal_id: &str,
        organization_id: &str,
    ) -> Result<FlowReference, FlowProviderError> {
        self.resolve_scoped(kind, reference_id, principal_id, organization_id, None)
            .await
    }

    async fn resolve_for_actor(
        &self,
        kind: FlowReferenceKind,
        reference_id: &str,
        principal_id: &str,
        organization_id: &str,
        actor: Option<&marty_api_key_policy::GatewayApiKeyActor>,
    ) -> Result<FlowReference, FlowProviderError> {
        self.resolve_scoped(kind, reference_id, principal_id, organization_id, actor)
            .await
    }
}

impl HttpFlowReferenceProvider {
    async fn resolve_scoped(
        &self,
        kind: FlowReferenceKind,
        reference_id: &str,
        principal_id: &str,
        organization_id: &str,
        actor: Option<&marty_api_key_policy::GatewayApiKeyActor>,
    ) -> Result<FlowReference, FlowProviderError> {
        if reference_id.trim().is_empty()
            || reference_id.len() > 255
            || principal_id.trim().is_empty()
            || organization_id.trim().is_empty()
        {
            return Err(invalid_config("reference_catalog"));
        }
        let encoded =
            url::form_urlencoded::byte_serialize(reference_id.as_bytes()).collect::<String>();
        let response: ReferenceResponse = match kind {
            FlowReferenceKind::ApplicationTemplate => {
                self.application_templates
                    .json_for_organization(
                        Method::GET,
                        &format!("v1/application-templates/{encoded}"),
                        &[],
                        None,
                        organization_id,
                    )
                    .await?
            }
            FlowReferenceKind::DeliveryDestination => {
                self.delivery_destinations
                    .json_with_context(
                        Method::GET,
                        &format!("v1/delivery-destinations/{encoded}"),
                        &[],
                        None,
                        RequestContext {
                            principal_id: Some(principal_id),
                            organization_id: Some(organization_id),
                            gateway_api_key_actor: actor,
                            ..RequestContext::default()
                        },
                    )
                    .await?
            }
            FlowReferenceKind::TrustProfile => {
                self.trust_profiles
                    .json_with_context(
                        Method::GET,
                        &format!("v1/trust-profiles/{encoded}"),
                        &[],
                        None,
                        RequestContext {
                            principal_id: Some(principal_id),
                            organization_id: Some(organization_id),
                            gateway_api_key_actor: actor,
                            ..RequestContext::default()
                        },
                    )
                    .await?
            }
            FlowReferenceKind::DeploymentProfile => {
                self.deployment_profiles
                    .json_with_context(
                        Method::GET,
                        &format!("v1/deployment-profiles/{encoded}"),
                        &[],
                        None,
                        RequestContext {
                            principal_id: Some(principal_id),
                            organization_id: Some(organization_id),
                            gateway_api_key_actor: actor,
                            ..RequestContext::default()
                        },
                    )
                    .await?
            }
        };
        if response.id != reference_id {
            return Err(invalid_response("reference_catalog"));
        }
        let status = response
            .status
            .or_else(|| {
                response
                    .is_enabled
                    .map(|enabled| if enabled { "enabled" } else { "disabled" }.into())
            })
            .filter(|status| !status.trim().is_empty())
            .ok_or_else(|| invalid_response("reference_catalog"))?;
        Ok(FlowReference {
            kind,
            id: response.id,
            organization_id: response.organization_id,
            status,
            system_owned: response.is_system,
        })
    }
}

#[derive(Clone)]
pub struct HttpSigningProvider {
    signing: BoundedHttpClient,
    issuer_signing: BoundedHttpClient,
    envelopes: BoundedHttpClient,
    grant_minter: Option<Arc<dyn GrantMinting>>,
    demo_holder_grant_minter: Option<Arc<dyn GrantMinting>>,
}

impl HttpSigningProvider {
    pub fn new(
        base_url: &str,
        api_key: &str,
        issuer_sign_key: &str,
    ) -> Result<Self, FlowProviderError> {
        Self::build(base_url, api_key, issuer_sign_key, None)
    }

    pub fn with_trusted_ca(
        base_url: &str,
        api_key: &str,
        issuer_sign_key: &str,
        trusted_ca: &[u8],
    ) -> Result<Self, FlowProviderError> {
        Self::build(base_url, api_key, issuer_sign_key, Some(trusted_ca))
    }

    fn build(
        base_url: &str,
        api_key: &str,
        issuer_sign_key: &str,
        trusted_ca: Option<&[u8]>,
    ) -> Result<Self, FlowProviderError> {
        if api_key == issuer_sign_key {
            return Err(invalid_config("signing_identity"));
        }
        let envelopes = BoundedHttpClient::build_with_ca(
            base_url,
            Some(api_key),
            None,
            "flow_key_envelope",
            Duration::from_secs(10),
            trusted_ca,
        )?;
        let compatibility_url = envelopes
            .base_url
            .join("compat/")
            .map_err(|_| invalid_config("signing_identity"))?;
        Ok(Self {
            signing: BoundedHttpClient::build_with_ca(
                compatibility_url.as_str(),
                Some(api_key),
                None,
                "signing_identity",
                Duration::from_secs(10),
                trusted_ca,
            )?,
            issuer_signing: BoundedHttpClient::build_with_ca(
                compatibility_url.as_str(),
                Some(issuer_sign_key),
                None,
                "signing_identity",
                Duration::from_secs(10),
                trusted_ca,
            )?,
            envelopes,
            grant_minter: None,
            demo_holder_grant_minter: None,
        })
    }

    pub fn with_grant_minter(mut self, grant_minter: GrantMinter) -> Self {
        self.grant_minter = Some(Arc::new(grant_minter));
        self
    }

    /// Separate, optional authority for the synthetic example holder. The
    /// ordinary verifier-request minter is never used as its fallback.
    pub fn with_demo_holder_grant_minter(mut self, grant_minter: GrantMinter) -> Self {
        self.demo_holder_grant_minter = Some(Arc::new(grant_minter));
        self
    }

    pub async fn health_check(&self) -> Result<(), FlowProviderError> {
        let _: Value = self.signing.json(Method::GET, "/health", &[], None).await?;
        Ok(())
    }
}

#[async_trait]
impl SigningIdentityProvider for HttpSigningProvider {
    async fn resolve(
        &self,
        organization_id: &str,
        issuer_did: &str,
        key_purpose: &str,
        credential_format: &str,
        algorithm: Option<&str>,
    ) -> Result<SigningIdentity, FlowProviderError> {
        let body = json!({
            "organization_id": organization_id,
            "issuer_did": issuer_did,
            "key_purpose": key_purpose,
            "credential_format": credential_format,
            "algorithm": algorithm,
        });
        let mut identity: SigningIdentity = self
            .signing
            .json(Method::POST, "resolve-issuer-did", &[], Some(body))
            .await?;
        if identity.credential_format.is_empty() {
            identity.credential_format = credential_format.into();
        }
        identity.validate_binding(
            organization_id,
            issuer_did,
            key_purpose,
            credential_format,
            algorithm,
        )?;
        Ok(identity)
    }

    async fn sign(&self, request: &SigningRequest) -> Result<SigningResult, FlowProviderError> {
        let (origin, minter) = if request.key_purpose == "demo_holder_binding" {
            if request.algorithm != "ES256"
                || !matches!(request.credential_format.as_str(), "dc+sd-jwt")
            {
                return Err(invalid_config("demo_holder_signing"));
            }
            (
                SigningOrigin::FlowDemoHolder,
                &self.demo_holder_grant_minter,
            )
        } else {
            (SigningOrigin::FlowWalletRequest, &self.grant_minter)
        };
        let minter = minter.as_ref().ok_or(FlowProviderError::Unavailable {
            provider: "signing_identity",
        })?;
        let payload = URL_SAFE_NO_PAD
            .decode(&request.payload_b64url)
            .map_err(|_| invalid_config("signing_identity"))?;
        if payload.is_empty() || URL_SAFE_NO_PAD.encode(&payload) != request.payload_b64url {
            return Err(invalid_config("signing_identity"));
        }
        let grant = minter
            .mint(&GrantBinding {
                origin,
                operation_id: &request.operation_id,
                organization_id: &request.organization_id,
                route: "/internal/compat/issuer-dids/sign",
                service_id: None,
                issuer_did: Some(&request.issuer_did),
                key_reference: Some(&request.signing_key_reference),
                key_purpose: &request.key_purpose,
                algorithm: &request.algorithm,
                payload: &payload,
            })
            .await
            .map_err(|_| FlowProviderError::Unavailable {
                provider: "signing_identity",
            })?
            .to_header_value()
            .map_err(|_| FlowProviderError::Unavailable {
                provider: "signing_identity",
            })?;
        let body = json!({
            "organization_id": request.organization_id,
            "issuer_did": request.issuer_did,
            "credential_format": request.credential_format,
            "key_purpose": request.key_purpose,
            "payload_b64": request.payload_b64url,
            "algorithm": request.algorithm,
            "key_reference": request.signing_key_reference,
        });
        let response: Value = self
            .issuer_signing
            .json_with_grant(
                Method::POST,
                "issuer-dids/sign",
                &[("organization_id", &request.organization_id)],
                Some(body),
                &grant,
            )
            .await?;
        let signature = raw_signature(&response)?;
        let result = SigningResult {
            issuer_did: required_string(&response, "issuer_did", "signing_identity")?,
            verification_method_id: required_string(
                &response,
                "verification_method_id",
                "signing_identity",
            )?,
            algorithm: required_string(&response, "algorithm", "signing_identity")?,
            signature_raw_b64url: signature.into(),
        };
        result.validate_binding(request)?;
        Ok(result)
    }
}

#[async_trait]
impl FlowKeyEnvelopeProvider for HttpSigningProvider {
    async fn resolve_haip_key(
        &self,
        organization_id: &str,
        flow_instance_id: &str,
        version: &str,
    ) -> Result<HaipRemoteKey, FlowProviderError> {
        let response: Value = self
            .envelopes
            .json(
                Method::POST,
                "haip-response-keys/resolve",
                &[("organization_id", organization_id)],
                Some(json!({
                    "organization_id": organization_id,
                    "flow_instance_id": flow_instance_id,
                    "version": version,
                })),
            )
            .await?;
        parse_haip_key_response(&response, organization_id, flow_instance_id, Some(version))
    }

    async fn create_haip_key(
        &self,
        organization_id: &str,
        flow_instance_id: &str,
    ) -> Result<HaipRemoteKey, FlowProviderError> {
        let response: Value = self
            .envelopes
            .json(
                Method::POST,
                "haip-response-keys/create",
                &[("organization_id", organization_id)],
                Some(json!({"organization_id": organization_id, "flow_instance_id": flow_instance_id})),
            )
            .await?;
        parse_haip_key_response(&response, organization_id, flow_instance_id, None)
    }

    async fn decrypt_haip_response(
        &self,
        organization_id: &str,
        flow_instance_id: &str,
        version: &str,
        jwe: &str,
    ) -> Result<Vec<u8>, FlowProviderError> {
        let response: Value = self
            .envelopes
            .json(
                Method::POST,
                HAIP_DECRYPT_PATH,
                &[("organization_id", organization_id)],
                Some(json!({
                    "organization_id": organization_id,
                    "flow_instance_id": flow_instance_id,
                    "version": version,
                    "jwe": jwe,
                })),
            )
            .await?;
        if response["organization_id"] != organization_id
            || response["flow_instance_id"] != flow_instance_id
            || response["version"] != version
        {
            return Err(invalid_response("flow_key_envelope"));
        }
        let encoded = response["plaintext_b64"]
            .as_str()
            .ok_or_else(|| invalid_response("flow_key_envelope"))?;
        let plaintext = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| invalid_response("flow_key_envelope"))?;
        if plaintext.is_empty() || plaintext.len() > MAXIMUM_RESPONSE_BYTES {
            return Err(invalid_response("flow_key_envelope"));
        }
        Ok(plaintext)
    }
}

fn parse_haip_key_response(
    response: &Value,
    organization_id: &str,
    flow_instance_id: &str,
    expected_version: Option<&str>,
) -> Result<HaipRemoteKey, FlowProviderError> {
    if response["organization_id"] != organization_id
        || response["flow_instance_id"] != flow_instance_id
    {
        return Err(invalid_response("flow_key_envelope"));
    }
    let reference = response["key_reference"]
        .as_str()
        .ok_or_else(|| invalid_response("flow_key_envelope"))?;
    let version =
        marty_oid4vp_contract::haip_key::version_for(reference, organization_id, flow_instance_id)
            .ok_or_else(|| invalid_response("flow_key_envelope"))?;
    if response["version"] != version
        || expected_version.is_some_and(|expected| expected != version)
        || !marty_oid4vp_contract::haip_key::matches_public_jwk(&response["public_jwk"], version)
    {
        return Err(invalid_response("flow_key_envelope"));
    }
    Ok(HaipRemoteKey {
        organization_id: organization_id.into(),
        flow_instance_id: flow_instance_id.into(),
        key_reference: reference.into(),
        public_jwk: response["public_jwk"].clone(),
    })
}

#[derive(Clone)]
pub struct HttpPhysicalDocumentProvider {
    http: BoundedHttpClient,
    tenant_keys: Option<PassportTenantCredentialSource>,
}

impl HttpPhysicalDocumentProvider {
    pub fn new(base_url: &str, api_key: &str) -> Result<Self, FlowProviderError> {
        Ok(Self {
            http: BoundedHttpClient::new(
                base_url,
                api_key,
                "physical_document",
                Duration::from_secs(30),
            )?,
            tenant_keys: None,
        })
    }

    pub fn new_tenant_bound(
        base_url: &str,
        tenant_keys: impl Into<PassportTenantCredentialSource>,
    ) -> Result<Self, FlowProviderError> {
        Ok(Self {
            http: BoundedHttpClient::build(
                base_url,
                None,
                None,
                "physical_document",
                Duration::from_secs(30),
            )?,
            tenant_keys: Some(tenant_keys.into()),
        })
    }

    pub async fn health_check(&self) -> Result<(), FlowProviderError> {
        let _: Value = self.http.json(Method::GET, "/health", &[], None).await?;
        Ok(())
    }
}

#[async_trait]
impl PhysicalDocumentProvider for HttpPhysicalDocumentProvider {
    async fn execute(
        &self,
        request: &PhysicalDocumentRequest,
    ) -> Result<PhysicalDocumentResult, FlowProviderError> {
        let (method, path, body) = physical_operation(request)?;
        let mut http = self.http.clone();
        if let Some(tenant_keys) = &self.tenant_keys {
            let key = tenant_keys
                .key_for(&request.organization_id)
                .ok_or_else(|| FlowProviderError::Rejected {
                    provider: "physical_document",
                    message: "organization has no physical-document credential".into(),
                })?;
            http.api_key = Some(key.to_owned());
        }
        let route = PhysicalDocumentRoute {
            method: method.as_str().to_owned(),
            path: format!("/{path}"),
        };
        let data: BTreeMap<String, Value> = http
            .json_for_organization_with_key(
                method,
                &path,
                &[],
                body,
                &request.organization_id,
                (request.operation == PhysicalDocumentOperation::Initialize)
                    .then_some(request.start_idempotency_key.as_deref())
                    .flatten(),
            )
            .await?;
        let status = data
            .get("status")
            .and_then(Value::as_str)
            .filter(|status| !status.trim().is_empty())
            .ok_or_else(|| invalid_response("physical_document"))?
            .to_owned();
        Ok(PhysicalDocumentResult {
            operation: request.operation,
            status,
            data,
            route: Some(route),
        })
    }
}

fn physical_operation(
    request: &PhysicalDocumentRequest,
) -> Result<(Method, String, Option<Value>), FlowProviderError> {
    if request.operation == PhysicalDocumentOperation::Initialize {
        let mut body = serde_json::to_value(&request.data)
            .map_err(|_| invalid_response("physical_document"))?;
        let object = body
            .as_object_mut()
            .ok_or_else(|| invalid_response("physical_document"))?;
        object.insert(
            "organization_id".into(),
            Value::String(request.organization_id.clone()),
        );
        object.insert(
            "flow_execution_id".into(),
            Value::String(request.flow_instance_id.clone()),
        );
        return Ok((Method::POST, "v1/passport/applications".into(), Some(body)));
    }
    let application_id = request
        .data
        .get("application_id")
        .and_then(Value::as_str)
        .filter(|id| {
            !id.is_empty()
                && id.len() <= 255
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        })
        .ok_or_else(|| FlowProviderError::Rejected {
            provider: "physical_document",
            message: "application_id is required".into(),
        })?;
    let suffix = match request.operation {
        PhysicalDocumentOperation::GenerateDataGroups => "generate-data-groups",
        PhysicalDocumentOperation::SignSod => "generate-sod",
        PhysicalDocumentOperation::SubmitToPersonalization => "submit-personalization",
        PhysicalDocumentOperation::TrackProduction => "production-status",
        PhysicalDocumentOperation::QualityVerify => "quality-verify",
        PhysicalDocumentOperation::ActivateCredential => "activate",
        PhysicalDocumentOperation::Initialize => unreachable!(),
    };
    let method = if request.operation == PhysicalDocumentOperation::TrackProduction {
        Method::GET
    } else {
        Method::POST
    };
    let body = (request.operation == PhysicalDocumentOperation::QualityVerify).then(|| {
        json!({
            "passed": request.data.get("passed").and_then(Value::as_bool).unwrap_or(false),
            "failure_codes": request.data.get("failure_codes").cloned().unwrap_or_else(|| json!([]))
        })
    });
    Ok((
        method,
        format!("v1/passport/applications/{application_id}/{suffix}"),
        body,
    ))
}

fn invalid_config(provider: &'static str) -> FlowProviderError {
    FlowProviderError::InvalidResponse {
        provider,
        message: "provider URL or credential configuration is invalid".into(),
    }
}
fn required_string(
    value: &Value,
    field: &str,
    provider: &'static str,
) -> Result<String, FlowProviderError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| invalid_response(provider))
}
fn raw_signature(value: &Value) -> Result<&str, FlowProviderError> {
    value
        .get("signature_raw_b64")
        .and_then(Value::as_str)
        .or_else(|| {
            (value.get("signature_encoding").and_then(Value::as_str) == Some("raw_ieee_p1363"))
                .then(|| value.get("signature_b64").and_then(Value::as_str))
                .flatten()
        })
        .filter(|signature| !signature.trim().is_empty())
        .ok_or_else(|| invalid_response("signing_identity"))
}
fn invalid_response(provider: &'static str) -> FlowProviderError {
    FlowProviderError::InvalidResponse {
        provider,
        message: "provider returned an invalid response".into(),
    }
}
fn http_status(provider: &'static str, status: StatusCode) -> FlowProviderError {
    match status.as_u16() {
        404 => FlowProviderError::NotFound {
            provider,
            resource: "resource".into(),
        },
        400 | 401 | 403 | 422 => FlowProviderError::Rejected {
            provider,
            message: "provider rejected the operation".into(),
        },
        409 => FlowProviderError::Conflict {
            provider,
            message: "provider reported a conflict".into(),
        },
        _ => FlowProviderError::Unavailable { provider },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use axum::{
        extract::State,
        http::{HeaderMap, Uri},
        routing::{get, post},
        Json, Router,
    };

    type CapturedRequest = Arc<Mutex<Option<(HeaderMap, Uri, Value)>>>;
    type CapturedRead = Arc<Mutex<Option<(HeaderMap, Uri)>>>;

    // This contract test checks Flow's authorized request binding and HTTP
    // shape. Transit HMAC minting is covered by the connected OpenBao tests.
    use marty_signing_grant_test_support::AnyOriginGrantMinter as ContractGrantMinter;

    async fn signing_resolver(
        State(captured): State<CapturedRequest>,
        headers: HeaderMap,
        uri: Uri,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        *captured.lock().unwrap() = Some((headers, uri, body.clone()));
        Json(json!({
            "organization_id": body["organization_id"],
            "issuer_did": body["issuer_did"],
            "verification_method_id": format!("{}#key-1", body["issuer_did"].as_str().unwrap()),
            "signing_key_reference": "managed-key-1",
            "public_jwk": {"kty": "EC", "crv": "P-256", "x": "x", "y": "y"},
            "key_purpose": body["key_purpose"],
            "credential_format": body["credential_format"],
            "algorithm": body["algorithm"],
        }))
    }

    async fn signing_signer(
        State(captured): State<CapturedRequest>,
        headers: HeaderMap,
        uri: Uri,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        *captured.lock().unwrap() = Some((headers, uri, body.clone()));
        Json(json!({
            "issuer_did": body["issuer_did"],
            "verification_method_id": format!("{}#key-1", body["issuer_did"].as_str().unwrap()),
            "algorithm": body["algorithm"],
            "signature_raw_b64": "c2lnbmF0dXJl",
        }))
    }

    async fn haip_create_capture(
        State(captured): State<CapturedRequest>,
        headers: HeaderMap,
        uri: Uri,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        *captured.lock().unwrap() = Some((headers, uri, body));
        let version = "0123456789abcdef0123456789abcdef";
        Json(json!({
            "organization_id":"org-1", "flow_instance_id":"flow-1",
            "version":version,
            "key_reference":format!("didcomm/haip/keys/org-1/flow-1/versions/{version}"),
            "public_jwk":{
                "kty":"EC","crv":"P-256","alg":"ECDH-ES","use":"enc",
                "kid":format!("oid4vp-haip-{version}"),
                "x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
                "y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
            }
        }))
    }

    async fn haip_decrypt_capture(
        State(captured): State<CapturedRequest>,
        headers: HeaderMap,
        uri: Uri,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        let plaintext = match body["jwe"].as_str() {
            Some("at-limit") => vec![b'x'; MAXIMUM_RESPONSE_BYTES],
            Some("over-limit") => vec![b'x'; MAXIMUM_RESPONSE_BYTES + 1],
            _ => br#"{"vp_token":"fixture"}"#.to_vec(),
        };
        *captured.lock().unwrap() = Some((headers, uri, body));
        Json(json!({
            "organization_id":"org-1", "flow_instance_id":"flow-1",
            "version":"0123456789abcdef0123456789abcdef",
            "plaintext_b64":URL_SAFE_NO_PAD.encode(plaintext),
        }))
    }

    async fn reference_resolver(
        State(captured): State<CapturedRead>,
        headers: HeaderMap,
        uri: Uri,
    ) -> Json<Value> {
        let id = uri.path().rsplit('/').next().unwrap_or_default().to_owned();
        *captured.lock().unwrap() = Some((headers, uri));
        Json(json!({
            "id": id,
            "organization_id": "org-1",
            "status": "active",
        }))
    }

    #[tokio::test]
    async fn reference_delegation_preserves_authenticated_key_scope_without_using_the_operator_key()
    {
        const KEY: &str = "10000000-0000-4000-8000-000000000001";
        const ORG: &str = "20000000-0000-4000-8000-000000000001";
        async fn resolver(
            State(captured): State<CapturedRead>,
            headers: HeaderMap,
            uri: Uri,
        ) -> Json<Value> {
            let id = uri.path().rsplit('/').next().unwrap().to_string();
            *captured.lock().unwrap() = Some((headers, uri));
            Json(json!({"id": id, "organization_id": ORG, "status":"ACTIVE"}))
        }
        let captured = CapturedRead::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .route("/v1/deployment-profiles/{id}", get(resolver))
            .with_state(captured.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let token = "s".repeat(32);
        let actor = marty_api_key_policy::GatewayApiKeyActor::parse(
            KEY,
            ORG,
            "flows:write,deployment:read",
        )
        .unwrap();
        let provider = HttpFlowReferenceProvider::new(
            &base,
            &"a".repeat(32),
            &base,
            &base,
            &base,
            Some(&token),
        )
        .unwrap();
        let result = provider
            .resolve_for_actor(
                FlowReferenceKind::DeploymentProfile,
                "deployment-1",
                KEY,
                ORG,
                Some(&actor),
            )
            .await
            .unwrap();
        assert_eq!(result.organization_id.as_deref(), Some(ORG));
        let (headers, _) = captured.lock().unwrap().take().unwrap();
        assert_eq!(headers["x-service-token"], token);
        assert_eq!(headers["x-api-key-id"], KEY);
        assert_eq!(headers["x-api-key-scopes"], "flows:write,deployment:read");
        assert_eq!(headers["x-organization-id"], ORG);
        assert!(headers.get("x-api-key").is_none());
        let unconfigured =
            HttpFlowReferenceProvider::new(&base, &"a".repeat(32), &base, &base, &base, None)
                .unwrap();
        assert!(unconfigured
            .resolve_for_actor(
                FlowReferenceKind::DeploymentProfile,
                "deployment-1",
                KEY,
                ORG,
                Some(&actor)
            )
            .await
            .is_err());
        assert!(captured.lock().unwrap().is_none());
        server.abort();
    }

    async fn physical_capture(
        State(captured): State<CapturedRequest>,
        headers: HeaderMap,
        uri: Uri,
        body: axum::body::Bytes,
    ) -> Json<Value> {
        let body = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        };
        *captured.lock().unwrap() = Some((headers, uri, body));
        Json(json!({"status": "DRAFT"}))
    }

    fn request(operation: PhysicalDocumentOperation) -> PhysicalDocumentRequest {
        PhysicalDocumentRequest {
            organization_id: "org-1".into(),
            flow_instance_id: "flow-1".into(),
            operation,
            start_idempotency_key: None,
            data: BTreeMap::from([
                ("application_id".into(), json!("application-1")),
                ("passed".into(), json!(true)),
                ("failure_codes".into(), json!([])),
            ]),
        }
    }

    #[test]
    fn provider_configuration_rejects_credentials_and_weak_api_keys() {
        assert!(HttpSigningProvider::new(
            "https://user@example.com/internal/",
            &"a".repeat(32),
            &"b".repeat(32)
        )
        .is_err());
        assert!(HttpSigningProvider::new(
            "https://example.com/internal/",
            "short",
            &"b".repeat(32)
        )
        .is_err());
        assert!(HttpFlowReferenceProvider::new(
            "https://issuance.example",
            &"a".repeat(32),
            "https://credential-template.example",
            "https://trust-profile.example",
            "https://deployment-profile.example",
            Some("short"),
        )
        .is_err());
        let signing = HttpSigningProvider::new(
            "https://example.com/internal/",
            &"a".repeat(32),
            &"b".repeat(32),
        )
        .unwrap();
        assert_eq!(
            signing.signing.base_url.as_str(),
            "https://example.com/internal/compat/"
        );
        assert_eq!(
            signing.envelopes.base_url.as_str(),
            "https://example.com/internal/"
        );
        let client = BoundedHttpClient::new(
            "https://example.com/internal/signing-keys",
            &"a".repeat(32),
            "test",
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(
            client.base_url.join("resolve-issuer-did").unwrap().as_str(),
            "https://example.com/internal/signing-keys/resolve-issuer-did"
        );
        let references = HttpFlowReferenceProvider::new(
            "https://issuance.example",
            &"a".repeat(32),
            "https://credential-template.example",
            "https://trust-profile.example",
            "https://deployment-profile.example",
            Some(&"s".repeat(32)),
        )
        .unwrap();
        assert!(references.delivery_destinations.api_key.is_none());
        assert!(references.trust_profiles.api_key.is_none());
        assert!(references.deployment_profiles.api_key.is_none());
        assert!(references.application_templates.api_key.is_some());
        assert!(references.application_templates.service_token.is_none());
        assert!(references.delivery_destinations.service_token.is_some());
        assert!(references.trust_profiles.service_token.is_some());
        assert!(references.deployment_profiles.service_token.is_some());
    }

    #[tokio::test]
    async fn signing_resolution_posts_the_exact_internal_json_contract() {
        let captured = CapturedRequest::default();
        let router = Router::new()
            .route(
                "/internal/compat/resolve-issuer-did",
                post(signing_resolver),
            )
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let api_key = "0123456789abcdef0123456789abcdef";
        let provider = HttpSigningProvider::new(
            &format!("http://{address}/internal/"),
            api_key,
            &"b".repeat(32),
        )
        .unwrap();

        let identity = provider
            .resolve(
                "org-1",
                "did:web:issuer.example",
                "vc_jwt_issuer",
                "dc+sd-jwt",
                Some("ES256"),
            )
            .await
            .unwrap();
        assert_eq!(identity.organization_id, "org-1");

        let (headers, uri, body) = captured.lock().unwrap().take().unwrap();
        assert_eq!(uri.path(), "/internal/compat/resolve-issuer-did");
        assert!(uri.query().is_none());
        assert_eq!(headers.get("x-api-key").unwrap(), api_key);
        assert_eq!(
            body,
            json!({
                "organization_id": "org-1",
                "issuer_did": "did:web:issuer.example",
                "key_purpose": "vc_jwt_issuer",
                "credential_format": "dc+sd-jwt",
                "algorithm": "ES256",
            })
        );
        server.abort();
    }

    #[tokio::test]
    async fn signing_posts_trusted_organization_scope_in_query_and_body() {
        let captured = CapturedRequest::default();
        let router = Router::new()
            .route("/internal/compat/issuer-dids/sign", post(signing_signer))
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let api_key = "0123456789abcdef0123456789abcdef";
        let unconfigured = HttpSigningProvider::new(
            &format!("http://{address}/internal/"),
            api_key,
            &"b".repeat(32),
        )
        .unwrap();

        let request = SigningRequest {
            operation_id: "instance-1".into(),
            organization_id: "org-1".into(),
            issuer_did: "did:web:issuer.example".into(),
            verification_method_id: "did:web:issuer.example#key-1".into(),
            signing_key_reference: "managed-key-1".into(),
            key_purpose: "oid4vp_request_signing".into(),
            credential_format: "oauth-authz-req+jwt".into(),
            algorithm: "ES256".into(),
            payload_b64url: "cGF5bG9hZA".into(),
        };
        assert!(matches!(
            unconfigured.sign(&request).await,
            Err(FlowProviderError::Unavailable {
                provider: "signing_identity"
            })
        ));
        assert!(captured.lock().unwrap().is_none());
        let mut provider = unconfigured;
        provider.grant_minter = Some(Arc::new(ContractGrantMinter));

        let result = provider.sign(&request).await.unwrap();
        assert_eq!(result.signature_raw_b64url, "c2lnbmF0dXJl");

        let (headers, uri, body) = captured.lock().unwrap().take().unwrap();
        assert_eq!(uri.path(), "/internal/compat/issuer-dids/sign");
        assert_eq!(uri.query(), Some("organization_id=org-1"));
        assert_eq!(headers.get("x-api-key").unwrap(), &"b".repeat(32));
        let grant = marty_signing_grant::GrantEnvelope::from_header_value(
            headers.get(HEADER_NAME).unwrap().to_str().unwrap(),
        )
        .unwrap();
        assert_eq!(grant.claims.operation_id, "instance-1");
        assert_eq!(grant.claims.organization_id, "org-1");
        assert_eq!(grant.claims.route, "/internal/compat/issuer-dids/sign");
        assert_eq!(grant.claims.key_reference.as_deref(), Some("managed-key-1"));
        assert_eq!(
            grant.claims.payload_sha256_b64,
            marty_signing_grant::payload_digest(b"payload")
        );
        assert_eq!(
            body,
            json!({
                "organization_id": "org-1",
                "issuer_did": "did:web:issuer.example",
                "key_purpose": "oid4vp_request_signing",
                "credential_format": "oauth-authz-req+jwt",
                "algorithm": "ES256",
                "key_reference": "managed-key-1",
                "payload_b64": "cGF5bG9hZA",
            })
        );
        let mut demo = request.clone();
        demo.issuer_did = "did:web:example.test:demo-holder".into();
        demo.verification_method_id = format!("{}#key-1", demo.issuer_did);
        demo.signing_key_reference = "managed-demo-holder-key".into();
        demo.key_purpose = "demo_holder_binding".into();
        demo.credential_format = "dc+sd-jwt".into();
        assert!(provider.sign(&demo).await.is_err());
        assert!(
            captured.lock().unwrap().is_none(),
            "normal verifier minter must not be reused"
        );
        provider.demo_holder_grant_minter = Some(Arc::new(ContractGrantMinter));
        provider.sign(&demo).await.unwrap();
        let (headers, _, body) = captured.lock().unwrap().take().unwrap();
        let grant = marty_signing_grant::GrantEnvelope::from_header_value(
            headers.get(HEADER_NAME).unwrap().to_str().unwrap(),
        )
        .unwrap();
        assert_eq!(grant.claims.origin, SigningOrigin::FlowDemoHolder);
        assert_eq!(grant.claims.key_purpose, "demo_holder_binding");
        assert_eq!(body["credential_format"], "dc+sd-jwt");
        demo.credential_format = "oauth-authz-req+jwt".into();
        assert!(provider.sign(&demo).await.is_err());
        assert!(captured.lock().unwrap().is_none());
        server.abort();
    }

    #[tokio::test]
    async fn haip_adapter_sends_exact_scope_and_accepts_only_bound_public_response() {
        let captured = CapturedRequest::default();
        let router = Router::new()
            .route(
                "/internal/haip-response-keys/create",
                post(haip_create_capture),
            )
            .route(
                "/internal/haip-response-keys/resolve",
                post(haip_create_capture),
            )
            .route(
                "/internal/haip-response-keys/decrypt",
                post(haip_decrypt_capture),
            )
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let api_key = "0123456789abcdef0123456789abcdef";
        let provider = HttpSigningProvider::new(
            &format!("http://{address}/internal/"),
            api_key,
            &"b".repeat(32),
        )
        .unwrap();

        let key = provider.create_haip_key("org-1", "flow-1").await.unwrap();
        assert!(key.public_jwk.get("d").is_none());
        let (headers, uri, body) = captured.lock().unwrap().take().unwrap();
        assert_eq!(uri.path(), "/internal/haip-response-keys/create");
        assert_eq!(uri.query(), Some("organization_id=org-1"));
        assert_eq!(headers.get("x-api-key").unwrap(), api_key);
        assert_eq!(
            body,
            json!({"organization_id":"org-1","flow_instance_id":"flow-1"})
        );

        let resolved = provider
            .resolve_haip_key("org-1", "flow-1", "0123456789abcdef0123456789abcdef")
            .await
            .unwrap();
        assert_eq!(resolved.key_reference, key.key_reference);
        let (headers, uri, body) = captured.lock().unwrap().take().unwrap();
        assert_eq!(uri.path(), "/internal/haip-response-keys/resolve");
        assert_eq!(uri.query(), Some("organization_id=org-1"));
        assert_eq!(headers.get("x-api-key").unwrap(), api_key);
        assert_eq!(
            body,
            json!({
                "organization_id":"org-1", "flow_instance_id":"flow-1",
                "version":"0123456789abcdef0123456789abcdef"
            })
        );
        assert!(provider
            .resolve_haip_key("org-1", "flow-1", "0".repeat(32).as_str())
            .await
            .is_err());
        captured.lock().unwrap().take();

        let plaintext = provider
            .decrypt_haip_response(
                "org-1",
                "flow-1",
                "0123456789abcdef0123456789abcdef",
                "compact.jwe",
            )
            .await
            .unwrap();
        assert_eq!(plaintext, br#"{"vp_token":"fixture"}"#);
        let (headers, uri, body) = captured.lock().unwrap().take().unwrap();
        assert_eq!(uri.path(), "/internal/haip-response-keys/decrypt");
        assert_eq!(uri.query(), Some("organization_id=org-1"));
        assert_eq!(headers.get("x-api-key").unwrap(), api_key);
        assert_eq!(
            body,
            json!({
                "organization_id":"org-1", "flow_instance_id":"flow-1",
                "version":"0123456789abcdef0123456789abcdef", "jwe":"compact.jwe"
            })
        );
        let version = "0123456789abcdef0123456789abcdef";
        let at_limit = provider
            .decrypt_haip_response("org-1", "flow-1", version, "at-limit")
            .await
            .unwrap();
        assert_eq!(at_limit.len(), MAXIMUM_RESPONSE_BYTES);
        assert!(provider
            .decrypt_haip_response("org-1", "flow-1", version, "over-limit")
            .await
            .is_err());
        server.abort();
    }

    #[tokio::test]
    async fn delegated_reference_lookup_sends_service_and_user_authentication() {
        let captured = CapturedRead::default();
        let router = Router::new()
            .route("/v1/trust-profiles/{profile_id}", get(reference_resolver))
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let base_url = format!("http://{address}");
        let service_token = "0123456789abcdef0123456789abcdef";
        let provider = HttpFlowReferenceProvider::new(
            &base_url,
            &"a".repeat(32),
            &base_url,
            &base_url,
            &base_url,
            Some(service_token),
        )
        .unwrap();

        let reference = provider
            .resolve(
                FlowReferenceKind::TrustProfile,
                "trust-1",
                "user-1",
                "org-1",
            )
            .await
            .unwrap();
        assert_eq!(reference.organization_id.as_deref(), Some("org-1"));

        let (headers, uri) = captured.lock().unwrap().take().unwrap();
        assert_eq!(uri.path(), "/v1/trust-profiles/trust-1");
        assert!(uri.query().is_none());
        assert_eq!(headers.get("x-service-token").unwrap(), service_token);
        assert_eq!(headers.get("x-user-id").unwrap(), "user-1");
        assert!(headers.get("x-api-key").is_none());
        server.abort();
    }

    #[tokio::test]
    async fn application_template_lookup_uses_native_owner_with_tenant_scope() {
        let captured = CapturedRead::default();
        let router = Router::new()
            .route(
                "/v1/application-templates/{template_id}",
                get(reference_resolver),
            )
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let native_url = format!("http://{address}");
        let api_key = "0123456789abcdef0123456789abcdef";
        let provider = HttpFlowReferenceProvider::new(
            &native_url,
            api_key,
            "https://credential-template.example",
            "https://trust-profile.example",
            "https://deployment-profile.example",
            Some("0123456789abcdef0123456789abcdef"),
        )
        .unwrap();

        provider
            .resolve(
                FlowReferenceKind::ApplicationTemplate,
                "application-template-1",
                "user-1",
                "org-1",
            )
            .await
            .unwrap();

        let (headers, uri) = captured.lock().unwrap().take().unwrap();
        assert_eq!(
            uri.path(),
            "/v1/application-templates/application-template-1"
        );
        assert_eq!(headers.get("x-api-key").unwrap(), api_key);
        assert_eq!(headers.get("x-organization-id").unwrap(), "org-1");
        assert!(headers.get("x-service-token").is_none());
        assert!(headers.get("x-user-id").is_none());
        server.abort();
    }

    #[tokio::test]
    async fn reference_catalog_rejects_unbound_inputs_before_network_io() {
        let references = HttpFlowReferenceProvider::new(
            "https://issuance.example",
            &"a".repeat(32),
            "https://credential-template.example",
            "https://trust-profile.example",
            "https://deployment-profile.example",
            None,
        )
        .unwrap();
        assert!(references
            .resolve(FlowReferenceKind::TrustProfile, "", "user-1", "org-1")
            .await
            .is_err());
        assert!(references
            .resolve(FlowReferenceKind::TrustProfile, "trust-1", "", "org-1")
            .await
            .is_err());
        assert!(references
            .resolve(FlowReferenceKind::TrustProfile, "trust-1", "user-1", "")
            .await
            .is_err());
    }

    #[test]
    fn signature_fallback_must_be_raw_ieee_p1363() {
        let der = json!({
            "signature_b64": "der-signature",
            "signature_encoding": "der"
        });
        assert!(raw_signature(&der).is_err());
        assert_eq!(
            raw_signature(&json!({
                "signature_b64": "raw-signature",
                "signature_encoding": "raw_ieee_p1363"
            }))
            .unwrap(),
            "raw-signature"
        );
    }

    #[test]
    fn physical_document_adapter_preserves_every_python_operation() {
        let contract: Value = serde_json::from_slice(
            &std::fs::read(
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../../contracts/flow-provider-behavior.json"),
            )
            .unwrap(),
        )
        .unwrap();
        let routes = contract["physical_document_operations"]
            .as_object()
            .unwrap();
        let operations = [
            (
                "generate_data_groups",
                PhysicalDocumentOperation::GenerateDataGroups,
            ),
            ("sign_sod", PhysicalDocumentOperation::SignSod),
            (
                "submit_to_personalization",
                PhysicalDocumentOperation::SubmitToPersonalization,
            ),
            (
                "track_production",
                PhysicalDocumentOperation::TrackProduction,
            ),
            ("quality_verify", PhysicalDocumentOperation::QualityVerify),
            (
                "activate_credential",
                PhysicalDocumentOperation::ActivateCredential,
            ),
        ];
        for (name, operation) in operations {
            let (method, path, body) = physical_operation(&request(operation)).unwrap();
            let expected = routes[name].as_array().unwrap();
            assert_eq!(method.as_str(), expected[0].as_str().unwrap());
            assert_eq!(path, expected[1].as_str().unwrap());
            assert_eq!(
                body.is_some(),
                operation == PhysicalDocumentOperation::QualityVerify
            );
        }
        let (method, path, body) =
            physical_operation(&request(PhysicalDocumentOperation::Initialize)).unwrap();
        let expected = routes["initialize"].as_array().unwrap();
        assert_eq!(method.as_str(), expected[0].as_str().unwrap());
        assert_eq!(path, expected[1].as_str().unwrap());
        assert_eq!(body.unwrap()["organization_id"], "org-1");
    }

    #[tokio::test]
    async fn physical_document_http_sends_trusted_organization_on_create_and_read() {
        let captured: CapturedRequest = Arc::new(Mutex::new(None));
        let router = Router::new()
            .route("/v1/passport/applications", post(physical_capture))
            .route(
                "/v1/passport/applications/{application_id}/production-status",
                get(physical_capture),
            )
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let key = "a".repeat(32);
        let provider =
            HttpPhysicalDocumentProvider::new(&format!("http://{address}"), &key).unwrap();

        let mut create = request(PhysicalDocumentOperation::Initialize);
        create
            .data
            .insert("issuer_did".into(), json!("did:web:issuer.example"));
        provider.execute(&create).await.unwrap();
        let (headers, uri, body) = captured.lock().unwrap().take().unwrap();
        assert_eq!(uri.path(), "/v1/passport/applications");
        assert_eq!(headers.get("x-api-key").unwrap().to_str().unwrap(), key);
        assert_eq!(headers.get("x-organization-id").unwrap(), "org-1");
        assert_eq!(body["organization_id"], "org-1");
        assert_eq!(body["issuer_did"], "did:web:issuer.example");

        provider
            .execute(&request(PhysicalDocumentOperation::TrackProduction))
            .await
            .unwrap();
        let (headers, uri, body) = captured.lock().unwrap().take().unwrap();
        assert_eq!(
            uri.path(),
            "/v1/passport/applications/application-1/production-status"
        );
        assert_eq!(headers.get("x-api-key").unwrap().to_str().unwrap(), key);
        assert_eq!(headers.get("x-organization-id").unwrap(), "org-1");
        assert_eq!(body, Value::Null);
        server.abort();
    }

    #[tokio::test]
    async fn physical_document_tenant_keys_follow_the_organization_without_global_fallback() {
        let captured: CapturedRequest = Arc::new(Mutex::new(None));
        let router = Router::new()
            .route("/v1/passport/applications", post(physical_capture))
            .route(
                "/v1/passport/applications/{application_id}/generate-sod",
                post(physical_capture),
            )
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let first_key = "a".repeat(32);
        let second_key = "b".repeat(32);
        let keys = PassportTenantKeyring::from_json(&format!(
            "{{\"org-1\":\"{first_key}\",\"org-2\":\"{second_key}\"}}"
        ))
        .unwrap();
        let provider =
            HttpPhysicalDocumentProvider::new_tenant_bound(&format!("http://{address}"), keys)
                .unwrap();

        provider
            .execute(&request(PhysicalDocumentOperation::Initialize))
            .await
            .unwrap();
        let (headers, _, _) = captured.lock().unwrap().take().unwrap();
        assert_eq!(headers.get("x-api-key").unwrap(), first_key.as_str());

        let mut second_request = request(PhysicalDocumentOperation::Initialize);
        second_request.organization_id = "org-2".into();
        provider.execute(&second_request).await.unwrap();
        let (headers, _, body) = captured.lock().unwrap().take().unwrap();
        assert_eq!(headers.get("x-api-key").unwrap(), second_key.as_str());
        assert_eq!(headers.get("x-organization-id").unwrap(), "org-2");
        assert_eq!(body["organization_id"], "org-2");

        let signed = provider
            .execute(&request(PhysicalDocumentOperation::SignSod))
            .await
            .unwrap();
        assert_eq!(
            signed.route,
            Some(PhysicalDocumentRoute {
                method: "POST".into(),
                path: "/v1/passport/applications/application-1/generate-sod".into(),
            })
        );
        let (headers, uri, _) = captured.lock().unwrap().take().unwrap();
        assert_eq!(
            uri.path(),
            "/v1/passport/applications/application-1/generate-sod"
        );
        assert!(headers.get("x-service-token").is_none());

        second_request.organization_id = "unknown".into();
        assert!(matches!(
            provider.execute(&second_request).await,
            Err(FlowProviderError::Rejected { .. })
        ));
        assert!(captured.lock().unwrap().is_none());
        server.abort();
    }

    #[tokio::test]
    async fn native_sign_sod_uses_public_route_with_tenant_credential() {
        let captured: CapturedRequest = Arc::new(Mutex::new(None));
        let router = Router::new()
            .route("/v1/passport/applications", post(physical_capture))
            .route(
                "/v1/passport/applications/{application_id}/generate-sod",
                post(physical_capture),
            )
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let tenant_key = "a".repeat(32);
        let keys =
            PassportTenantKeyring::from_json(&format!("{{\"org-1\":\"{tenant_key}\"}}")).unwrap();
        let provider =
            HttpPhysicalDocumentProvider::new_tenant_bound(&format!("http://{address}"), keys)
                .unwrap();
        provider
            .execute(&request(PhysicalDocumentOperation::SignSod))
            .await
            .unwrap();
        let (headers, uri, _) = captured.lock().unwrap().take().unwrap();
        assert_eq!(
            uri.path(),
            "/v1/passport/applications/application-1/generate-sod"
        );
        assert_eq!(headers.get("x-api-key").unwrap(), tenant_key.as_str());
        assert!(headers.get("x-service-token").is_none());
        assert_eq!(headers.get("x-organization-id").unwrap(), "org-1");
        provider
            .execute(&request(PhysicalDocumentOperation::Initialize))
            .await
            .unwrap();
        let (headers, uri, _) = captured.lock().unwrap().take().unwrap();
        assert_eq!(uri.path(), "/v1/passport/applications");
        assert!(headers.get("x-service-token").is_none());
        server.abort();
    }

    #[tokio::test]
    async fn physical_document_internal_handoff_preserves_organization_in_header_and_body() {
        let captured: CapturedRequest = Arc::new(Mutex::new(None));
        let router = Router::new()
            .route("/v1/passport/applications", post(physical_capture))
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let token = "synthetic-internal-passport-token-00000001";
        let source = PassportTenantCredentialSource::internal_service_token(token).unwrap();
        let provider =
            HttpPhysicalDocumentProvider::new_tenant_bound(&format!("http://{address}"), source)
                .unwrap();
        let mut operation = request(PhysicalDocumentOperation::Initialize);
        operation.organization_id = "org-2".into();
        provider.execute(&operation).await.unwrap();
        let (headers, _, body) = captured.lock().unwrap().take().unwrap();
        assert_eq!(headers.get("x-api-key").unwrap(), token);
        assert_eq!(headers.get("x-organization-id").unwrap(), "org-2");
        assert_eq!(body["organization_id"], "org-2");
        operation.organization_id = "bad org".into();
        assert!(matches!(
            provider.execute(&operation).await,
            Err(FlowProviderError::Rejected { .. })
        ));
        assert!(captured.lock().unwrap().is_none());
        server.abort();
    }
}
