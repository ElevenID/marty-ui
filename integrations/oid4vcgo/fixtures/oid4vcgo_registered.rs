// One disposable organization. The real Flow router creates, activates,
// registers and starts a definition. Providers describe the fixture identities.
use super::*;
use marty_flow::{
    CredentialTemplateProvider, CredentialTemplateReference, FlowReference, FlowReferenceKind,
    FlowReferenceProvider, HaipRemoteKey, Oid4vpClientIdScheme, RequestObjectOptions,
    SigningIdentity, SigningIdentityProvider, SigningRequest, SigningResult,
    VerificationStartOptions,
};
use marty_trust_profile::TrustProfileRepository;
use std::sync::atomic::AtomicBool;

mod issuance {
    include!("oid4vcgo_issuance.rs");
}

pub(super) mod policy {
    include!("oid4vcgo_policy.rs");
}

const VERIFIER: &str = "did:web:verifier.example";
const ISSUER: &str = "did:web:issuer.example";
const OPERATOR: &str = "pilot-operator";
const ADMIN: &str = "pilot-publisher";

#[derive(Clone, Deserialize)]
pub(super) struct Registration {
    certificate: String,
    document_ref: String,
    request_ref: String,
    verifier: BTreeMap<String, Value>,
    issuer: BTreeMap<String, Value>,
    anchor: String,
    wallet_nonce: String,
    issuer_ca: String,
    adult: bool,
    suspend_pending: bool,
    workload: BTreeMap<String, String>,
}

// The disposable controller supplies only the expected public bindings.
// Signing Keys owns active profile selection, tenant scope and key metadata.
use marty_signing_keys::{
    compat::{IssuerContextRequest, SigningCompatibilityService},
    documents::DocumentStore,
    kms,
    profiles::{normalize_profile, NormalizeProfileRequest, ProfileStore},
    registry::RegistryStore,
};

const MANAGED: &str = "managed-openbao-transit";

struct ManagedGrant {
    version: String,
    store: ProfileStore,
    service: Arc<SigningCompatibilityService>,
    profile: Value,
    public: BTreeMap<String, Value>,
}

impl ManagedGrant {
    async fn provision(
        store: &ProfileStore,
        service: Arc<SigningCompatibilityService>,
        org: &str,
        did: &str,
        purpose: &str,
        reference: &str,
        public: &BTreeMap<String, Value>,
    ) -> Arc<Self> {
        let metadata = kms::managed_openbao_metadata_existing(
            &env::var("BAO_ADDR").unwrap(), reference,
        ).await.unwrap();
        let version = metadata["selected_version"].as_str().unwrap().to_string();
        let id = format!("pilot-{purpose}");
        let profile = normalize_profile(org, NormalizeProfileRequest {
            profile_id: Some(id.clone()),
            existing: None,
            now: None,
            body: json!({
                "issuer_did":did, "key_purpose":purpose, "algorithm":"ES256",
                "issuer_mode":"org_managed","status":"active",
                "signing_service_id":MANAGED,"signing_key_reference":reference,
                "verification_method_id":format!("{did}#{reference}-v{version}"),
                "credential_format":if purpose == "mdoc_dsc" { "MDOC" } else { "VC_JWT" },
            }),
        }).unwrap();
        store.put(org, &id, profile.clone()).await.unwrap();
        Arc::new(Self { version, store: store.clone(), service, profile, public: public.clone() })
    }

    async fn resolve(&self, org: &str, did: &str, purpose: &str, format: &str)
        -> Result<Value, FlowProviderError>
    {
        let denied = || FlowProviderError::Rejected {
            provider: "signing-keys",
            message: "inactive or changed signing profile".into(),
        };
        let mut context = self.service.issuer_context(&IssuerContextRequest {
            organization_id: org.into(),
            issuer_did: Some(did.into()),
            issuer_mode: "org_managed".into(),
            credential_format: Some(format.into()),
            key_purpose: Some(purpose.into()),
            algorithm: Some("ES256".into()),
        }).await.map_err(|_| denied())?;
        if context["issuer_profile"] != self.profile || context["signing_service_id"] != MANAGED {
            return Err(denied());
        }
        let reference = context["signing_key_reference"].as_str().ok_or_else(denied)?;
        // A rotation cannot silently move an already approved operation to
        // the latest key. Read and compare the original version again.
        let mut service_config = context["service"].clone();
        service_config["key_version"] = json!(self.version);
        let metadata = kms::read_managed_openbao(kms::ProviderRequest { service_config })
            .await.map_err(|_| denied())?;
        let public = &metadata["public_jwk"];
        if metadata["status"] != "active" || metadata["selected_version"] != self.version
            || public["kid"] != reference
            || !["kty", "crv", "x", "y"].iter().all(|&name| {
                public[name].is_string() && self.public.get(name) == Some(&public[name])
            })
        {
            return Err(denied());
        }
        context["key_version"] = metadata["selected_version"].clone();
        Ok(context)
    }
}

async fn signing_services() -> (ProfileStore, Arc<SigningCompatibilityService>) {
    let registry = RegistryStore::connect(&env::var("HAIP_PROFILE_REDIS_URL").unwrap())
        .await.unwrap().with_managed_openbao(Some(env::var("BAO_ADDR").unwrap()));
    let store = ProfileStore::from_connection(registry.connection());
    let documents = DocumentStore::from_connection(registry.connection());
    let service = Arc::new(SigningCompatibilityService::new(registry, documents, store.clone(), None));
    (store, service)
}

async fn signing_profiles(org: &str, fixture: &Registration) -> (Arc<ManagedGrant>, Arc<ManagedGrant>) {
    let (store, service) = signing_services().await;
    let issuer = ManagedGrant::provision(&store, service.clone(), org, ISSUER, "mdoc_dsc",
        &fixture.document_ref, &fixture.issuer).await;
    let verifier = ManagedGrant::provision(&store, service, org, VERIFIER, "oid4vp_request_signing",
        &fixture.request_ref, &fixture.verifier).await;
    let foreign = uuid::Uuid::new_v4().to_string();
    assert!(issuer.resolve(&foreign, ISSUER, "mdoc_dsc", "mso_mdoc").await.is_err());
    assert!(issuer.resolve(org, VERIFIER, "oid4vp_request_signing", "oauth-authz-req+jwt").await.is_err());
    (issuer, verifier)
}

struct Catalog {
    document: Arc<ManagedGrant>,
    request: Arc<ManagedGrant>,
    org: String,
    registration: Registration,
    owner: Arc<Owner>,
    changed: AtomicBool,
    instance: std::sync::OnceLock<String>,
}

impl Catalog {
    fn snapshot(&self, changed: bool) -> pp::PresentationPolicy {
        let mut policy = self.owner.policy.clone();
        if changed {
            policy.credential_requirements[0].requested_claims[0].constraints[0].value =
                Some(json!(false));
        }
        policy
    }

    async fn change_rule(&self, changed: bool) {
        self.owner
            .remote
            .as_ref()
            .unwrap()
            .store
            .save_policy(&self.snapshot(changed))
            .await
            .unwrap();
        self.changed.store(changed, Ordering::SeqCst);
    }

    fn exchange(&self, value: Value) -> String {
        exchange(&self.owner.socket, value)
    }
}

// One-shot controller calls. Private signing keys stay with their owners.
fn exchange(socket: &Path, value: Value) -> String {
    let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
    serde_json::to_writer(&mut stream, &value).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    serde_json::from_reader(stream).unwrap()
}

#[async_trait]
impl mmf_security::TenantMembershipProvider for Catalog {
    async fn membership(
        &self,
        principal_id: &str,
        tenant_id: &str,
    ) -> Result<Option<mmf_security::TenantMembership>, SecurityError> {
        let permissions = match principal_id {
            ADMIN => vec!["flow-definition:create", "flow-definition:activate"],
            OPERATOR => vec!["flow-instance:start"],
            _ => return Ok(None),
        };
        Ok(
            (tenant_id == self.org).then(|| mmf_security::TenantMembership {
                principal_id: principal_id.into(),
                tenant_id: tenant_id.into(),
                status: "active".into(),
                role_names: ["member".into()].into(),
                permissions: permissions.into_iter().map(String::from).collect(),
                is_owner: false,
            }),
        )
    }
}

#[async_trait]
impl FlowReferenceProvider for Catalog {
    async fn resolve(
        &self,
        kind: FlowReferenceKind,
        id: &str,
        principal: &str,
        org: &str,
    ) -> Result<FlowReference, FlowProviderError> {
        assert_eq!(kind, FlowReferenceKind::TrustProfile);
        assert_eq!(id, self.owner.policy.trust_profile_id.unwrap().to_string());
        assert!(matches!(principal, ADMIN | OPERATOR));
        assert_eq!(org, self.org);
        let remote = self.owner.remote.as_ref().unwrap();
        let profile = remote
            .profiles
            .profile_by_id(id.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(profile.organization_id, org);
        Ok(FlowReference {
            kind,
            id: id.into(),
            organization_id: Some(org.into()),
            status: json!(profile.status).as_str().unwrap().into(),
            system_owned: false,
        })
    }
}

#[async_trait]
impl CredentialTemplateProvider for Catalog {
    async fn get_template(
        &self,
        id: &str,
    ) -> Result<CredentialTemplateReference, FlowProviderError> {
        let remote = self.owner.remote.as_ref().unwrap();
        let template = remote.templates.template_by_id(id).await.unwrap().unwrap();
        assert_eq!(template.organization_id, self.org);
        assert_eq!(template.claims.len(), 1);
        let claim = &template.claims[0];
        Ok(serde_json::from_value(json!({
            "id":template.id,"organization_id":template.organization_id,
            "status":template.status.as_str().to_ascii_uppercase(),
            "credential_type":template.credential_type,"doctype":template.doctype,
            "supported_formats":template.supported_formats,
            "credential_format":template.credential_payload_format,
            "issuer_did":template.issuer_did,"issuer_algorithm":template.issuer_algorithm,
            "claims":[{"name":claim.name,"mdoc_namespace":claim.mdoc_namespace,
                "mdoc_element_identifier":claim.mdoc_element_identifier}]
        }))
        .unwrap())
    }
    async fn wallet_formats(&self, org: &str) -> Result<Vec<String>, FlowProviderError> {
        assert_eq!(org, self.org);
        Ok(vec!["mso_mdoc".into()])
    }
}

#[async_trait]
impl PresentationPolicyProvider for Catalog {
    async fn get_policy(&self, id: &str) -> Result<PresentationPolicyReference, FlowProviderError> {
        self.owner
            .remote
            .as_ref()
            .unwrap()
            .client
            .get_policy(id)
            .await
    }
    async fn evaluate(
        &self,
        input: &PresentationEvaluationRequest,
    ) -> Result<PresentationEvaluationResult, FlowProviderError> {
        assert!(!self.changed.load(Ordering::SeqCst));
        self.owner.evaluate(input).await
    }
}

#[async_trait]
impl SigningIdentityProvider for Catalog {
    async fn resolve(
        &self,
        org: &str,
        did: &str,
        purpose: &str,
        format: &str,
        alg: Option<&str>,
    ) -> Result<SigningIdentity, FlowProviderError> {
        assert_eq!(org, self.org);
        assert_eq!(alg, Some("ES256"));
        let grant = if did == VERIFIER { &self.request } else { &self.document };
        let context = grant.resolve(org, did, purpose, format).await?;
        Ok(SigningIdentity {
            organization_id: org.into(),
            issuer_did: did.into(),
            verification_method_id: context["verification_method_id"].as_str().unwrap().into(),
            signing_key_reference: context["signing_key_reference"].as_str().unwrap().into(),
            public_jwk: grant.public.clone(),
            key_purpose: purpose.into(),
            credential_format: format.into(),
            algorithm: "ES256".into(),
        })
    }
    async fn sign(&self, request: &SigningRequest) -> Result<SigningResult, FlowProviderError> {
        assert_eq!(&request.operation_id, self.instance.get().unwrap());
        assert_eq!(request.organization_id, self.org);
        assert_eq!(request.issuer_did, VERIFIER);
        assert_eq!(request.key_purpose, "oid4vp_request_signing");
        let context = self.request.resolve(&self.org, VERIFIER, &request.key_purpose,
            &request.credential_format).await?;
        assert_eq!(context["signing_key_reference"], request.signing_key_reference);
        assert_eq!(context["verification_method_id"], request.verification_method_id);
        assert_eq!(request.algorithm, "ES256");
        assert_eq!(request.credential_format, "oauth-authz-req+jwt");
        Ok(SigningResult {
            issuer_did: request.issuer_did.clone(),
            verification_method_id: request.verification_method_id.clone(),
            algorithm: request.algorithm.clone(),
            signature_raw_b64url: self.exchange(json!({
                "ref":context["signing_key_reference"],"version":context["key_version"],
                "payload":request.payload_b64url
            })),
        })
    }
}

#[async_trait]
impl FlowKeyEnvelopeProvider for Catalog {
    async fn create_haip_key(
        &self,
        org: &str,
        flow: &str,
    ) -> Result<HaipRemoteKey, FlowProviderError> {
        assert_eq!(org, self.org);
        assert_eq!(flow, self.instance.get().unwrap());
        let version = self.exchange(json!(flow));
        self.owner
            .observed
            .provider
            .resolve_haip_key(org, flow, &version)
            .await
    }
    async fn decrypt_haip_response(
        &self,
        org: &str,
        flow: &str,
        version: &str,
        jwe: &str,
    ) -> Result<Vec<u8>, FlowProviderError> {
        assert_eq!(org, self.org);
        assert_eq!(flow, self.instance.get().unwrap());
        self.owner
            .observed
            .decrypt_haip_response(org, flow, version, jwe)
            .await
    }
}

async fn management(
    flow: &Router,
    req: axum::http::request::Builder,
    org: &str,
    user: &str,
    body: &Value,
    status: u16,
) -> Value {
    let response = flow
        .clone()
        .oneshot(
            req.header("x-service-token", WORKLOAD)
                .header("x-user-id", user)
                .header("x-organization-id", org)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.status().as_u16(),
        status,
        "management operation for {user}"
    );
    let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
    if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    }
}

async fn register(flow: &Router, catalog: &Catalog) -> Value {
    let org = &catalog.org;
    let policy = &catalog.owner.policy;
    let definition = management(
        flow,
        HttpRequest::post("/v1/flows/definitions"),
        org,
        ADMIN,
        &json!({
            "organization_id":org,"name":"Pilot age verification","flow_type":"oid4vp_presentation",
            "presentation_policy_id":policy.id,"trust_profile_id":policy.trust_profile_id
        }),
        200,
    )
    .await;
    let id = definition["id"].as_str().unwrap();
    let active = management(
        flow,
        HttpRequest::post(format!("/v1/flows/definitions/{id}/activate")),
        org,
        ADMIN,
        &Value::Null,
        200,
    )
    .await;
    let path = format!("/v1/flows/verification-registrations/{id}");
    let post = !catalog.registration.wallet_nonce.is_empty();
    let registration = json!({"organization_id":org,"definition_id":id,"definition_version":active["version"],
        "issuer_did":VERIFIER,"protocol":if post {"haip_signed_post"}else{"haip_signed_get"},"expiry_minutes":5});
    management(
        flow,
        HttpRequest::put(path.as_str()),
        org,
        OPERATOR,
        &registration,
        403,
    )
    .await;
    management(
        flow,
        HttpRequest::put(path.as_str()),
        org,
        ADMIN,
        &registration,
        201,
    )
    .await;
    let key = uuid::Uuid::new_v4().to_string();
    let start =
        || HttpRequest::post(format!("{path}/start")).header("idempotency-key", key.as_str());
    let body = json!({"organization_id":org});
    management(flow, start(), "another-tenant", OPERATOR, &body, 403).await;
    management(flow, start(), org, ADMIN, &body, 403).await;
    catalog.change_rule(true).await;
    management(flow, start(), org, OPERATOR, &body, 409).await;
    catalog.change_rule(false).await;
    let created = management(flow, start(), org, OPERATOR, &body, 201).await;
    let replay = management(flow, start(), org, OPERATOR, &body, 200).await;
    assert!(created == replay);
    assert_eq!(created["flow_definition_id"], id);
    assert_eq!(created["presentation_policy_id"], json!(policy.id));
    created
}

async fn retrieve(
    gateway: &PublicGateway,
    path: &str,
    nonce: Option<&str>,
    expected: u16,
) -> String {
    let request = if let Some(nonce) = nonce {
        HttpRequest::post(path)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("wallet_nonce={nonce}")))
    } else {
        HttpRequest::get(path).body(Body::empty())
    };
    let response = gateway
        .router
        .clone()
        .oneshot(request.unwrap())
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), expected, "wallet retrieval");
    String::from_utf8(
        to_bytes(response.into_body(), 65536)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

pub(super) async fn run(
    mut input: Fixture,
    pool: &PgPool,
    provider: HttpSigningProvider,
    work: &Path,
) {
    sqlx::raw_sql(include_str!(
        "../../../rust/services/flow/migrations/0009_registered_verification.sql"
    ))
    .execute(pool)
    .await
    .unwrap();
    let registration = input.registration.clone().unwrap();
    let observed = Arc::new(Observe {
        provider,
        calls: AtomicUsize::new(0),
        opened: Mutex::new(None),
    });
    let mut owner = Owner::new(&input, registration.anchor.clone(), observed, work);
    let (document, request) = signing_profiles(&input.tenant, &registration).await;
    owner.remote =
        Some(policy::Remote::start(pool, &owner.policy, &registration, &owner.socket, document.clone()).await);
    let owner = Arc::new(owner);
    let request_object = RequestObjectOptions {
        client_id_scheme: Oid4vpClientIdScheme::X509Hash,
        x509_certificate_bundle: Some(registration.certificate.clone()),
        expected_origins: vec![ORIGIN.into()],
        ..Default::default()
    };
    let catalog = Arc::new(Catalog {
        document,
        request,
        org: input.tenant.clone(),
        registration,
        owner: owner.clone(),
        changed: AtomicBool::new(false),
        instance: Default::default(),
    });
    let repository = PostgresFlowRepository::new(pool.clone());
    let flow = flow_read_router(FlowHttpState {
        service_authenticator: Some(Arc::new(
            mmf_security::ServiceTokenAuthenticator::new(Some(WORKLOAD.into()), true).unwrap(),
        )),
        issuance_prerequisite_authenticator: None,
        repository: repository.clone(),
        public_base_url: ORIGIN.into(),
        providers: Arc::new(FlowProviderRegistry {
            tenant_membership: Some(catalog.clone()),
            presentation_policy: Some(catalog.clone()),
            credential_template: Some(catalog.clone()),
            reference_catalog: Some(catalog.clone()),
            signing_identity: Some(catalog.clone()),
            flow_key_envelope: Some(catalog.clone()),
            ..Default::default()
        }),
        verification: FlowHttpVerificationOptions {
            verification_start: VerificationStartOptions {
                haip_enabled: true,
                request_object: request_object.clone(),
                ..Default::default()
            },
            request_object,
            allow_http_loopback: false,
            ..Default::default()
        },
        application_approval: Default::default(),
    });
    let start = register(&flow, &catalog).await;
    input.flow = start["instance_id"].as_str().unwrap().to_owned();
    catalog.instance.set(input.flow.clone()).unwrap();
    let launch = url::Url::parse(start["request_uri"].as_str().unwrap()).unwrap();
    let params: BTreeMap<_, _> = launch.query_pairs().into_owned().collect();
    let path = format!("/v1/flows/instances/{}/request", input.flow);
    assert_eq!(params["request_uri"], format!("{ORIGIN}{path}"));
    let post = !catalog.registration.wallet_nonce.is_empty();
    assert_eq!(
        params.get("request_uri_method").map(String::as_str),
        post.then_some("post")
    );
    let path = if input.dc {
        format!("{path}?transport=dc_api")
    } else {
        path
    };
    let gateway = wrap(flow, ORIGIN, None).await;
    let saved = || repository.instance(&input.flow);
    let before = saved().await.unwrap().unwrap();
    let nonce = post.then_some(catalog.registration.wallet_nonce.as_str());
    if post {
        retrieve(&gateway, &path, None, 405).await;
        retrieve(&gateway, &path, Some(""), 400).await;
    }
    catalog.change_rule(true).await;
    retrieve(&gateway, &path, nonce, 409).await;
    catalog.change_rule(false).await;
    assert!(saved().await.unwrap().unwrap() == before);
    let remote = owner.remote.as_ref().unwrap();
    let jwt = retrieve(&gateway, &path, nonce, 200).await;
    let stored = saved().await.unwrap().unwrap();
    // Ordinary registered age checks cannot double as delegated challenges.
    use marty_delegated_authority::DelegationOid4vpChallengeStore;
    let delegated = marty_flow::FlowDelegationOid4vpChallengeStore::new(repository.clone());
    let challenge = uuid::Uuid::parse_str(&input.flow).unwrap();
    let grant = uuid::Uuid::new_v4();
    let delegation = || delegated.load_active(owner.policy.organization_id, grant, challenge);
    assert!(delegation().await.is_err());
    let context = &stored.context;
    let frozen = &context["_marty_presentation_request_v1"];
    assert!(frozen == &before.context["_marty_presentation_request_v1"]);
    assert!(frozen["nonce"] == start["nonce"]);
    assert_eq!(context["oid4vp_client_id"], params["client_id"]);
    assert!(context["haip_response_encryption_key_reference"].is_string());
    assert!(context["haip_response_encryption_public_jwk"]
        .get("d")
        .is_none());
    let query = &frozen["dcql_query"];
    assert_eq!(
        query["credentials"][0]["id"],
        json!(owner.policy.credential_requirements[0].id)
    );
    assert_eq!(
        query["credentials"][0]["claims"][0]["path"],
        json!([NAMESPACE, CLAIM])
    );
    assert!(owner
        .probe
        .set(Probe {
            nonce: stored.context["nonce"].as_str().unwrap().to_owned(),
            client: params["client_id"].clone(),
            query: query.clone(),
            anchor: owner.anchor.clone()
        })
        .is_ok());
    if input.dc {
        let pair = catalog.exchange(json!({
            "origin": ORIGIN, "nonce": frozen["nonce"],
            "key": context["haip_response_encryption_public_jwk"]
        }));
        let transcripts: [String; 2] = serde_json::from_str(&pair).unwrap();
        assert_ne!(transcripts[0], transcripts[1]);
        owner.dc_transcripts.set(transcripts).unwrap();
    }
    input.jwe = catalog.exchange(
        json!({"jwt":jwt,"query":query,"nonce":frozen["nonce"],"client":params["client_id"]}),
    );
    if catalog.registration.suspend_pending {
        remote.suspend_profile(&owner.policy).await;
        let (status, _) = submit(&gateway, &input).await;
        assert_eq!(status, 403, "suspension after request retrieval");
        assert_eq!(owner.calls.load(Ordering::SeqCst), 0);
        assert_eq!(remote.status_reads.load(Ordering::SeqCst), 0);
        assert!(saved().await.unwrap().unwrap() == stored);
        let untouched: bool = sqlx::query_scalar(
            "SELECT NOT EXISTS (SELECT 1 FROM flow_service.flow_nonce_consumptions
             WHERE flow_instance_id=$1) AND NOT EXISTS (SELECT 1 FROM
             flow_service.flow_callback_outbox WHERE flow_instance_id=$1)",
        )
        .bind(&input.flow)
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(untouched);
        return;
    }
    catalog.change_rule(true).await;
    let (status, _) = submit(&gateway, &input).await;
    assert_eq!(status, 409, "changed policy at submission");
    assert_eq!(owner.calls.load(Ordering::SeqCst), 0);
    assert!(saved().await.unwrap().unwrap() == stored);
    owner.observed.opened.lock().unwrap().take();
    catalog.change_rule(false).await;
    check_decision(&gateway, &input, pool, &owner).await;
    let committed = saved().await.unwrap().unwrap();
    assert!(delegation().await.is_err());
    remote.check_inactive_status().await;
    remote.check_catalog_changes(&owner.policy).await;
    assert!(saved().await.unwrap().unwrap() == committed);
}
