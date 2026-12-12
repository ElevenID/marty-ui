//! Connected private Auth-to-Organization qualification against disposable
//! PostgreSQL and native OpenBao. The existing remote-key transport owns TLS;
//! this test supplies public certificates and scoped non-exportable signers.

use std::{
    collections::BTreeMap, error::Error as _, path::PathBuf, str::FromStr, sync::Arc,
    time::Duration,
};

use marty_organization::{
    oidc_identity_links::{OidcIdentityLinkAction, OidcIdentityLinkCommand},
    organization_proto::{
        organization_service_client::OrganizationServiceClient,
        organization_service_server::OrganizationServiceServer, HealthCheckRequest,
        ResolveExternalOidcPrincipalRequest,
    },
    postgres::PostgresOrganizationStore,
    require_auth_workload, CreateOrganizationCommand, JoinMechanism, OrganizationApplication,
    OrganizationCache, OrganizationGrpcService, OrganizationType,
};
use marty_service_runtime::{
    install_tls_crypto_provider, keyless_incoming, RemoteTlsIdentityFiles, TlsIdentityNames,
};
use mmf_data::MemoryCache;
use mmf_platform::KeylessGrpcTransportOptions;
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool,
};
use time::OffsetDateTime;
use tokio::{net::TcpListener, sync::oneshot, time::timeout};
use tonic::{
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Server},
    Code, Request,
};
use url::Url;
use uuid::Uuid;

const AUTH_IDENTITY: &str = "MARTY_TEST_ORGANIZATION_AUTH_CLIENT_TLS";
const SERVER_IDENTITY: &str = "MARTY_TEST_ORGANIZATION_GRPC_SERVER_TLS";
const RPC_TIMEOUT: Duration = Duration::from_secs(5);

fn identity(
    values: &BTreeMap<String, String>,
    prefix: &str,
    certificate_override: Option<&str>,
) -> RemoteTlsIdentityFiles {
    let certificate_name = format!("{prefix}_CERT_FILE");
    RemoteTlsIdentityFiles::from_values(
        |name| {
            values
                .get(if name == certificate_name {
                    certificate_override.unwrap_or(name)
                } else {
                    name
                })
                .map(String::as_str)
        },
        TlsIdentityNames::files(prefix),
        RPC_TIMEOUT,
        16,
    )
    .expect("the selected fixture identity must be a complete remote signer")
    .expect("the selected fixture must provide each remote workload identity")
}

fn request<T>(body: T, service_token: Option<&str>) -> Request<T> {
    let mut request = Request::new(body);
    request.set_timeout(RPC_TIMEOUT);
    if let Some(token) = service_token {
        request
            .metadata_mut()
            .insert("x-service-token", token.parse().unwrap());
    }
    request
}

fn with_claimed_auth_identity<T>(mut request: Request<T>) -> Request<T> {
    // Caller metadata must never replace the certificate's actual URI SAN.
    request.metadata_mut().insert(
        "x-workload-identity",
        "spiffe://marty.internal/service/auth".parse().unwrap(),
    );
    request
}

fn server_only_endpoint(target: &str, ca: &[u8]) -> Endpoint {
    Endpoint::from_shared(target.to_owned())
        .unwrap()
        .tls_config(ClientTlsConfig::new().ca_certificate(Certificate::from_pem(ca)))
        .unwrap()
        .connect_timeout(RPC_TIMEOUT)
        .timeout(RPC_TIMEOUT)
}

struct WorkloadClients {
    ca: PathBuf,
    ca_pem: Vec<u8>,
    auth_identity: RemoteTlsIdentityFiles,
    wrong_identity: RemoteTlsIdentityFiles,
}

fn fixture_values() -> BTreeMap<String, String> {
    let values: BTreeMap<String, String> = std::env::vars().collect();
    assert_eq!(
        values
            .get("MARTY_TEST_NATIVE_WORKLOAD_PROFILE")
            .map(String::as_str),
        Some("organization-auth"),
        "select the isolated native organization-auth fixture explicitly"
    );
    install_tls_crypto_provider();
    values
}

fn workload_clients(values: &BTreeMap<String, String>) -> WorkloadClients {
    let ca = PathBuf::from(
        values
            .get("MARTY_TEST_ORGANIZATION_WORKLOAD_CA_CERT")
            .expect("the selected fixture must supply the public workload CA"),
    );
    let ca_pem = std::fs::read(&ca).expect("the public workload CA must be readable");
    WorkloadClients {
        ca,
        ca_pem,
        auth_identity: identity(values, AUTH_IDENTITY, None),
        wrong_identity: identity(
            values,
            AUTH_IDENTITY,
            Some("MARTY_TEST_ORGANIZATION_AUTH_CLIENT_WRONG_URI_CERT_FILE"),
        ),
    }
}

async fn fixture_database(values: &BTreeMap<String, String>, expected_name: &str) -> PgPool {
    let database_url = values
        .get("ORGANIZATION_POSTGRES_TEST_URL")
        .expect("the selected contract requires explicit disposable PostgreSQL");
    let database = PgConnectOptions::from_str(database_url)
        .expect("the disposable PostgreSQL URL must be valid");
    assert!(matches!(database.get_host(), "127.0.0.1" | "localhost"));
    assert_eq!(database.get_database(), Some(expected_name));
    PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(RPC_TIMEOUT)
        .connect_with(database)
        .await
        .expect("the disposable Organization PostgreSQL database must connect")
}

fn fixture_application(pool: &PgPool) -> Arc<OrganizationApplication> {
    Arc::new(
        OrganizationApplication::new(
            PostgresOrganizationStore::new(pool.clone()),
            OrganizationCache::new(
                Arc::new(MemoryCache::default()),
                Arc::new(MemoryCache::default()),
                Arc::new(MemoryCache::default()),
            ),
        )
        .expect("the real Organization application must compose"),
    )
}

async fn seed_explicit_link(
    application: &OrganizationApplication,
) -> (String, ResolveExternalOidcPrincipalRequest) {
    let principal_id = Uuid::new_v4().to_string();
    let created = application
        .create_organization(CreateOrganizationCommand {
            name: format!("auth-mtls-contract-{}", Uuid::new_v4()),
            owner_id: principal_id.clone(),
            org_type: OrganizationType::Enterprise,
            display_name: None,
            description: None,
            contact_email: None,
            visibility: "PRIVATE".into(),
            join_mechanism: JoinMechanism::Invite,
            requires_approval: false,
            now: OffsetDateTime::now_utc(),
        })
        .await
        .expect("the fixture must persist the canonical owner and membership");
    let organization_id = created.value.id;
    let member = application
        .store()
        .member_by_user_and_organization(&principal_id, organization_id)
        .await
        .unwrap()
        .expect("the canonical owner membership must be committed");
    assert!(member.is_owner());
    let lookup = ResolveExternalOidcPrincipalRequest {
        organization_id: organization_id.to_string(),
        issuer: "https://provider.example.test/oidc".into(),
        subject: format!("external-subject-{}", Uuid::new_v4()),
    };
    assert!(application
        .store()
        .apply_oidc_identity_link(&OidcIdentityLinkCommand {
            action: OidcIdentityLinkAction::Register,
            organization_id,
            member_id: member.id,
            principal_id: principal_id.clone(),
            issuer: lookup.issuer.clone(),
            subject: lookup.subject.clone(),
        })
        .await
        .expect("the fixture must register an explicit provider-to-member link"));

    (principal_id, lookup)
}

// Keep credentials scoped to canonical, explicit loopback HTTPS endpoints.
// Comparing the canonical form also refuses credentials, paths and URL suffixes.
fn packaged_target(raw: &str) -> Result<(String, u16), &'static str> {
    let target = Url::parse(raw).map_err(|_| "invalid packaged listener URL")?;
    if target.scheme() != "https" {
        return Err("packaged listeners require HTTPS");
    }
    let host = target
        .host_str()
        .ok_or("packaged listener host is required")?;
    if !matches!(host, "127.0.0.1" | "localhost") {
        return Err("packaged listeners require loopback");
    }
    let port = target
        .port_or_known_default()
        .filter(|port| *port != 0)
        .ok_or("packaged listener port is required")?;
    let canonical = format!("https://{host}:{port}");
    if raw != canonical && raw != format!("{canonical}/") {
        return Err(
            "packaged listeners require an explicit port and no credentials or URL suffixes",
        );
    }
    Ok((canonical, port))
}

#[test]
fn packaged_listener_targets_require_explicit_loopback_https() {
    for target in [
        "https://127.0.0.1:19002",
        "https://localhost:9002/",
        "https://localhost:443",
    ] {
        assert!(packaged_target(target).is_ok());
    }
    for target in [
        "http://127.0.0.1:19002",
        "https://example.test:19002",
        "https://127.0.0.2:19002",
        "https://localhost",
        "https://localhost:0",
        "https://user:secret@localhost:9002",
        "https://localhost:9002/path",
        "https://localhost:9002?target=elsewhere",
        "https://localhost:9002#fragment",
        "https://2130706433:9002",
    ] {
        assert!(
            packaged_target(target).is_err(),
            "unsafe fixture endpoint accepted"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires native OpenBao --profile organization-auth and fresh marty_organization_tls_test PostgreSQL"]
async fn real_auth_lookup_requires_kms_backed_mutual_tls_and_service_token() {
    timeout(Duration::from_secs(90), qualify_private_auth_lookup())
        .await
        .expect("the connected Auth/Organization contract must finish within its bound");
}

async fn qualify_private_auth_lookup() {
    let values = fixture_values();
    let clients = workload_clients(&values);
    let server_identity = identity(&values, SERVER_IDENTITY, None);
    let pool = fixture_database(&values, "marty_organization_tls_test").await;
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT to_regnamespace('organization_service') IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap(),
        "the qualification requires a fresh Organization database"
    );
    let application = fixture_application(&pool);
    application
        .initialize()
        .await
        .expect("Organization and transactional outbox migrations must pass");
    let (principal_id, lookup) = seed_explicit_link(&application).await;

    let service_token = Uuid::new_v4().simple().to_string();
    let service =
        OrganizationGrpcService::new(Arc::clone(&application), Some(service_token.clone()), true)
            .unwrap();
    let private_acceptor = server_identity
        .grpc_acceptor(&clients.ca, 64, Duration::from_secs(15))
        .await
        .expect("the private listener must load the remote Organization signer");
    let private_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let private_target = format!("https://{}", private_listener.local_addr().unwrap());
    let private_service = service.clone();
    let (private_stop, private_stopped) = oneshot::channel::<()>();
    let private_server = tokio::spawn(async move {
        Server::builder()
            .add_service(OrganizationServiceServer::with_interceptor(
                private_service,
                require_auth_workload,
            ))
            .serve_with_incoming_shutdown(
                keyless_incoming(private_listener, private_acceptor),
                async {
                    let _ = private_stopped.await;
                },
            )
            .await
    });

    // This is the established production listener: server-only remote TLS,
    // ordinary RPC service-token checks, and the handler's own lookup guard.
    let existing_acceptor = server_identity.acceptor().await.unwrap();
    let existing_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let existing_target = format!("https://{}", existing_listener.local_addr().unwrap());
    let (existing_stop, existing_stopped) = oneshot::channel::<()>();
    let existing_server = tokio::spawn(async move {
        Server::builder()
            .add_service(OrganizationServiceServer::new(service))
            .serve_with_incoming_shutdown(
                keyless_incoming(existing_listener, existing_acceptor),
                async {
                    let _ = existing_stopped.await;
                },
            )
            .await
    });

    assert_private_auth_lookup(
        &clients,
        &private_target,
        &existing_target,
        &service_token,
        lookup,
        &principal_id,
    )
    .await;
    private_stop.send(()).unwrap();
    existing_stop.send(()).unwrap();
    private_server.await.unwrap().unwrap();
    existing_server.await.unwrap().unwrap();
    drop(application);
    pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a started packaged Organization image, native organization-auth fixture and marty_organization_image_tls_test PostgreSQL"]
async fn packaged_auth_lookup_requires_kms_backed_mutual_tls_and_service_token() {
    timeout(Duration::from_secs(90), qualify_packaged_auth_lookup())
        .await
        .expect("the packaged Auth/Organization contract must finish within its bound");
}

async fn qualify_packaged_auth_lookup() {
    let values = fixture_values();
    assert_eq!(
        values
            .get("MARTY_TEST_ORGANIZATION_PACKAGED_FIXTURE")
            .map(String::as_str),
        Some("1"),
        "the caller must own the fresh packaged Organization fixture"
    );
    let (private_target, private_port) = packaged_target(
        values
            .get("MARTY_TEST_ORGANIZATION_PACKAGED_PRIVATE_TARGET")
            .expect("the packaged private listener is required"),
    )
    .expect("the private listener must be an explicit loopback HTTPS endpoint");
    let (existing_target, existing_port) = packaged_target(
        values
            .get("MARTY_TEST_ORGANIZATION_PACKAGED_ORDINARY_TARGET")
            .expect("the packaged ordinary listener is required"),
    )
    .expect("the ordinary listener must be an explicit loopback HTTPS endpoint");
    assert_ne!(
        private_port, existing_port,
        "packaged listeners must use distinct ports"
    );
    let service_token = std::fs::read_to_string(
        values
            .get("MARTY_TEST_ORGANIZATION_PACKAGED_SERVICE_TOKEN_FILE")
            .expect("the packaged fixture must provide its scoped service-token file"),
    )
    .expect("the packaged service-token file must be readable");
    let service_token = service_token.trim();
    assert!(
        service_token.len() >= 32,
        "the fixture service token must be strong"
    );
    let clients = workload_clients(&values);
    let pool = fixture_database(&values, "marty_organization_image_tls_test").await;
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT to_regnamespace('organization_service') IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap(),
        "the packaged process must have created its schema before the probe"
    );
    // Never initialize/migrate here: the real image owns startup and listeners.
    // This existing application/store path supplies only explicit canonical data.
    let application = fixture_application(&pool);
    let (principal_id, lookup) = seed_explicit_link(&application).await;
    assert_private_auth_lookup(
        &clients,
        &private_target,
        &existing_target,
        service_token,
        lookup,
        &principal_id,
    )
    .await;
    drop(application);
    pool.close().await;
}

async fn assert_private_auth_lookup(
    clients: &WorkloadClients,
    private_target: &str,
    existing_target: &str,
    service_token: &str,
    lookup: ResolveExternalOidcPrincipalRequest,
    principal_id: &str,
) {
    let channel = clients
        .auth_identity
        .grpc_channel_connected(
            private_target,
            &clients.ca,
            KeylessGrpcTransportOptions::default(),
        )
        .await
        .expect("Auth must establish real mutual TLS with its non-exportable signer");
    let mut auth_client = OrganizationServiceClient::new(channel);
    let resolved = auth_client
        .resolve_external_oidc_principal(request(lookup.clone(), Some(service_token)))
        .await
        .expect("the exact Auth workload and token must resolve the explicit link")
        .into_inner();
    assert_eq!(resolved.organization_id, lookup.organization_id);
    assert_eq!(resolved.principal_id, principal_id);
    assert_ne!(resolved.principal_id, lookup.subject);

    assert_eq!(
        auth_client
            .resolve_external_oidc_principal(request(lookup.clone(), None))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated,
        "the Auth workload certificate cannot replace the service token"
    );

    // TLS 1.3 may deliver the missing-client-certificate alert during the first
    // RPC rather than connect(). The status code depends on how HTTP/2 observes
    // the connection closing, so require the concrete transport source instead.
    // Statuses decoded from server replies carry no source and cannot satisfy
    // this transport-refusal assertion.
    match server_only_endpoint(private_target, &clients.ca_pem)
        .connect()
        .await
    {
        Ok(channel) => {
            let mut no_certificate = OrganizationServiceClient::new(channel);
            let rejected = no_certificate
                .resolve_external_oidc_principal(with_claimed_auth_identity(request(
                    lookup.clone(),
                    Some(service_token),
                )))
                .await
                .expect_err("the private transport must reject clients without certificates");
            let transport_error = rejected
                .source()
                .and_then(|source| source.downcast_ref::<tonic::transport::Error>())
                .expect("the refusal must carry a local Tonic transport error source");
            assert!(
                transport_error.source().is_some(),
                "the transport error must retain its underlying connection failure"
            );
        }
        Err(transport_error) => assert!(
            transport_error.source().is_some(),
            "the failed connection must retain its underlying transport cause"
        ),
    }

    // A fresh authenticated connection immediately after either refusal path
    // confirms the same listener and application remain available.
    auth_client = OrganizationServiceClient::new(
        clients
            .auth_identity
            .grpc_channel_connected(
                private_target,
                &clients.ca,
                KeylessGrpcTransportOptions::default(),
            )
            .await
            .expect("the private listener must remain available to an exact Auth workload"),
    );
    let resolved_after_refusal = auth_client
        .resolve_external_oidc_principal(request(lookup.clone(), Some(service_token)))
        .await
        .expect("the same listener must still resolve the explicit canonical link")
        .into_inner();
    assert_eq!(
        resolved_after_refusal.organization_id,
        lookup.organization_id
    );
    assert_eq!(resolved_after_refusal.principal_id, principal_id);

    let wrong_channel = clients
        .wrong_identity
        .grpc_channel_connected(
            private_target,
            &clients.ca,
            KeylessGrpcTransportOptions::default(),
        )
        .await
        .expect("the trusted same-key Gateway certificate must pass TLS verification");
    let mut wrong_client = OrganizationServiceClient::new(wrong_channel);
    assert_eq!(
        wrong_client
            .resolve_external_oidc_principal(with_claimed_auth_identity(request(
                lookup.clone(),
                Some(service_token),
            )))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied,
        "the actual non-Auth URI must be denied despite claimed Auth metadata"
    );
    assert_eq!(
        wrong_client
            .health_check(request(HealthCheckRequest {}, Some(service_token)))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied,
        "the private listener interceptor must guard ordinary RPCs too"
    );

    let existing_channel: Channel = server_only_endpoint(existing_target, &clients.ca_pem)
        .connect()
        .await
        .expect("existing consumers must retain server-only TLS access");
    let mut existing_client = OrganizationServiceClient::new(existing_channel);
    assert_eq!(
        existing_client
            .health_check(request(HealthCheckRequest {}, Some(service_token)))
            .await
            .unwrap()
            .into_inner()
            .status,
        "serving"
    );
    assert_eq!(
        existing_client
            .resolve_external_oidc_principal(with_claimed_auth_identity(request(
                lookup,
                Some(service_token),
            )))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated,
        "the existing listener must not expose identity lookup through metadata"
    );

    drop(auth_client);
    drop(wrong_client);
    drop(existing_client);
}
