use marty_service_runtime::{keyless_incoming, shutdown_signal, wait_for_shutdown};
use std::{error::Error, future::Future, pin::Pin, sync::Arc, time::Duration};
use time::OffsetDateTime;

use marty_organization::{
    midpoint::MidpointClient,
    midpoint_mapping::MidpointBindings,
    migration::{migrate_organization_schema, validate_organization_schema},
    organization_core_router,
    organization_proto::organization_service_server::OrganizationServiceServer,
    postgres::PostgresOrganizationStore,
    reconcile_organization_startup, EventStreamTransport, MembershipPolicy,
    OrganizationApplication, OrganizationCache, OrganizationDependency, OrganizationGrpcService,
    OrganizationHttpState, OrganizationRuntime, OrganizationServiceConfig,
    ORGANIZATION_CEDAR_SCHEMA,
};
use mmf_data::{CacheBackend, CacheConfig, RedisCache};
use mmf_messaging::{run_outbox_dispatcher, MessageTransport};
use mmf_security::{CedarConfig, CedarPolicyValidator, ServiceTokenAuthenticator};
use sqlx::postgres::PgPoolOptions;
use tokio::{net::TcpListener, sync::watch};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

// Kept out of the Debug-derived service config. The mounted observer
// credential is never accepted over HTTP, in the UI or from a login claim.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectoryPilot {
    instance_id: uuid::Uuid,
    #[serde(
        alias = "organization_id",
        deserialize_with = "marty_organization::midpoint::one_or_many"
    )]
    organization_ids: Vec<uuid::Uuid>,
    #[serde(default)]
    bindings: MidpointBindings,
    rest_url: String,
    username: String,
    password: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    marty_service_runtime::install_tls_crypto_provider();
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let [command] = arguments.as_slice() {
        if command == "installer-auth-bootstrap" {
            return marty_organization::installer_auth_bootstrap::run_installer_auth_bootstrap()
                .await;
        }
        if command == "oidc-bootstrap-inspect" {
            return marty_organization::oidc_bootstrap_inspect::run_oidc_bootstrap_inspect().await;
        }
        if command == "oidc-bootstrap-status" {
            return marty_organization::oidc_bootstrap_status::run_oidc_bootstrap_status().await;
        }
        if command == "oidc-identity-link" {
            // Trusted local migration operation. Never accept these requests
            // from an Auth callback or a public HTTP endpoint.
            use std::io::Read as _;
            let mut body = Vec::new();
            std::io::stdin()
                .take(16 * 1024 + 1)
                .read_to_end(&mut body)?;
            if body.len() > 16 * 1024 {
                return Err("OIDC identity link input exceeds its limit".into());
            }
            let input: marty_organization::oidc_identity_links::OidcIdentityLinkCommand =
                serde_json::from_slice(&body).map_err(|_| "invalid OIDC identity link input")?;
            if matches!(
                input.action,
                marty_organization::oidc_identity_links::OidcIdentityLinkAction::BootstrapAdmin
            ) && std::env::var("MARTY_ORG_ID")
                .ok()
                .and_then(|value| uuid::Uuid::parse_str(&value).ok())
                != Some(input.organization_id)
            {
                return Err(
                    "OIDC administrator bootstrap requires the exact installation organization"
                        .into(),
                );
            }
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&std::env::var("DATABASE_URL")?)
                .await?;
            validate_organization_schema(&pool).await?;
            let changed = PostgresOrganizationStore::new(pool.clone())
                .apply_oidc_identity_link(&input)
                .await?;
            pool.close().await;
            if !changed {
                return Err("OIDC identity link was not changed; reconcile the exact member and existing link".into());
            }
            println!("OIDC identity link operation confirmed");
            return Ok(());
        }
        if command == "migrate" || command == "verify-owned-schema" {
            let database_url = std::env::var("DATABASE_URL")?;
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&database_url)
                .await?;
            if command == "migrate" {
                migrate_organization_schema(&pool).await?;
            } else {
                validate_organization_schema(&pool).await?;
            }
            pool.close().await;
            return Ok(());
        }
    }
    let compare = matches!(arguments.as_slice(), [command] if command == "midpoint-compare");
    if !arguments.is_empty() && !compare {
        return Err("unsupported Organization command".into());
    }

    let config = OrganizationServiceConfig::from_env().map_err(|error| {
        error!(%error, "invalid Organization configuration");
        error
    })?;
    let runtime = OrganizationRuntime::new(&config)?;
    let pool = PgPoolOptions::new()
        .max_connections(config.database_max_connections)
        .connect(&config.database_url)
        .await?;
    runtime.mark_healthy(OrganizationDependency::Database)?;

    let redis = RedisCache::connect(
        CacheConfig {
            backend: CacheBackend::Redis,
            url: Some(config.redis_url.clone()),
            database: config.redis_database,
            namespace: "organization".into(),
            ..CacheConfig::default()
        },
        config.environment == marty_organization::OrganizationEnvironment::Production,
    )
    .await?;
    let cache = OrganizationCache::from_redis(&redis)?;
    runtime.mark_healthy(OrganizationDependency::Redis)?;

    let validator = Arc::new(CedarPolicyValidator::from_human_schema(
        ORGANIZATION_CEDAR_SCHEMA,
        CedarConfig::default(),
    )?);
    runtime.mark_healthy(OrganizationDependency::PolicyValidation)?;
    let membership_policy = MembershipPolicy::new(
        Some(config.marty_organization_id),
        config.marty_admin_email.clone(),
    );
    let mut application =
        OrganizationApplication::new(PostgresOrganizationStore::new(pool), cache)?
            .with_membership_policy(membership_policy)
            .with_policy_validator(validator);
    let mut bindings = MidpointBindings::default();
    if let Some(file) = std::env::var_os("MARTY_MIDPOINT_DIRECTORY_FILE") {
        if config.environment.is_deployed() {
            return Err("midPoint directory pilot requires development or test".into());
        }
        let pilot: DirectoryPilot = serde_json::from_slice(&std::fs::read(file)?)
            .map_err(|_| "invalid midPoint directory configuration")?;
        bindings = pilot.bindings;
        let client = MidpointClient::new(
            pilot.instance_id,
            url::Url::parse(&pilot.rest_url).map_err(|_| "invalid midPoint REST URL")?,
            pilot.username,
            pilot.password,
        )?;
        application = application.with_midpoint_directory(
            config.environment,
            pilot.organization_ids,
            client,
        )?;
    }
    if compare {
        let reports = application.compare_midpoint_bindings(&bindings).await?;
        println!("{}", serde_json::to_string(&reports)?);
        return Ok(());
    }
    let application = Arc::new(application);
    let targets = application
        .initialize_with_midpoint_bindings(&bindings)
        .await?;
    drop(bindings);
    application.outbox().health().await?;
    runtime.mark_healthy(OrganizationDependency::TransactionalOutbox)?;

    let startup = reconcile_organization_startup(
        application.store(),
        config.marty_organization_id,
        &config.marty_organization_name,
        &config.marty_organization_slug,
        config.marty_admin_email.as_deref(),
        config.marty_reviewer_email.as_deref(),
        OffsetDateTime::now_utc(),
    )
    .await?;
    info!(
        default_organization_created = startup.default_organization_created,
        organizations = startup.organizations_reconciled,
        bootstrap_memberships = startup.bootstrap_memberships_reconciled,
        "Organization startup state reconciled"
    );

    let event_transport = Arc::new(
        EventStreamTransport::new(
            &config.event_stream_target,
            Duration::from_secs(config.event_stream_timeout_seconds),
        )
        .with_ca_certificate(config.event_stream_ca_certificate.clone())
        .with_service_token(config.service_token.clone()),
    );
    match event_transport.connect().await {
        Ok(()) => runtime.mark_healthy(OrganizationDependency::EventStream)?,
        Err(error) => {
            warn!(%error, "event stream unavailable; durable outbox will retry");
            runtime.mark_degraded(OrganizationDependency::EventStream, error.to_string())?;
        }
    }

    let service_authenticator = Arc::new(ServiceTokenAuthenticator::new(
        config.service_token.clone(),
        config.environment.is_deployed(),
    )?);
    let http_state = OrganizationHttpState {
        application: Arc::clone(&application),
        service_authenticator,
        organization_creation_enabled: config.organization_creation_enabled,
    };
    let agent_admin = if config.agent_admin_enabled {
        let mut directory = marty_organization::agent_directory::AgentDirectoryService::new(
            application.store().clone(),
        );
        if let Some(enrollment) = &config.agent_enrollment {
            directory = directory.with_enrollment(enrollment.clone());
        }
        marty_organization::agent_directory_http::organization_agent_admin_router(
            marty_organization::agent_directory_http::AgentDirectoryHttpState::new(
                directory,
                config
                    .service_token
                    .clone()
                    .ok_or("candidate agent administration requires service authentication")?,
            )?,
        )
    } else {
        axum::Router::new()
    };
    let grpc_service = OrganizationGrpcService::new(
        Arc::clone(&application),
        config.service_token.clone(),
        config.environment.is_deployed() || config.auth_grpc.is_some(),
    )?;

    let http_listener = TcpListener::bind(config.http_addr).await?;
    runtime.mark_healthy(OrganizationDependency::HttpListener)?;
    let grpc_listener = TcpListener::bind(config.grpc_addr).await?;
    let auth_grpc = if let Some((address, ca)) = &config.auth_grpc {
        let identity = config
            .grpc_server_tls
            .as_ref()
            .ok_or("private Auth listener requires the Organization server identity")?;
        let acceptor = identity
            .grpc_acceptor(ca, 64, Duration::from_secs(15))
            .await?;
        Some((TcpListener::bind(address).await?, acceptor))
    } else {
        None
    };
    runtime.mark_healthy(OrganizationDependency::GrpcListener)?;

    let (worker_shutdown_tx, worker_shutdown_rx) = watch::channel(false);
    let outbox_worker = tokio::spawn(run_outbox_dispatcher(
        Arc::new(application.outbox().clone()),
        event_transport as Arc<dyn MessageTransport>,
        config.outbox.clone(),
        worker_shutdown_rx,
    ));
    let http = axum::serve(
        http_listener,
        runtime
            .operational_router()
            .merge(organization_core_router(http_state))
            .merge(agent_admin),
    );
    let (health_reporter, health_service) = tonic_health::server::health_reporter();
    let auth_server = OrganizationServiceServer::with_interceptor(
        grpc_service.clone(),
        marty_organization::require_auth_workload,
    );
    let organization_server = OrganizationServiceServer::new(grpc_service);
    let tls_acceptor = if let Some(files) = &config.grpc_server_tls {
        Some(files.acceptor().await?)
    } else {
        None
    };
    let (listener_shutdown_tx, listener_shutdown_rx) = watch::channel(false);
    let mut http_shutdown = listener_shutdown_rx.clone();
    let mut auth_grpc_shutdown = listener_shutdown_rx.clone();
    let mut grpc_shutdown = listener_shutdown_rx;
    let http = http.with_graceful_shutdown(async move {
        wait_for_shutdown(&mut http_shutdown).await;
    });
    let grpc_router = Server::builder()
        .add_service(health_service)
        .add_service(organization_server);
    let grpc: Pin<Box<dyn Future<Output = Result<(), tonic::transport::Error>> + Send>> =
        if let Some(acceptor) = tls_acceptor {
            let incoming = keyless_incoming(grpc_listener, acceptor);
            Box::pin(
                grpc_router.serve_with_incoming_shutdown(incoming, async move {
                    wait_for_shutdown(&mut grpc_shutdown).await;
                }),
            )
        } else {
            Box::pin(
                grpc_router.serve_with_incoming_shutdown(
                    TcpListenerStream::new(grpc_listener),
                    async move { wait_for_shutdown(&mut grpc_shutdown).await },
                ),
            )
        };

    // Existing consumers keep server-only TLS on the established listener.
    // The optional private listener requires the Auth workload certificate in
    // addition to each RPC's existing service-token authorization.
    let private_grpc = async move {
        if let Some((listener, acceptor)) = auth_grpc {
            Server::builder()
                .add_service(auth_server)
                .serve_with_incoming_shutdown(keyless_incoming(listener, acceptor), async move {
                    wait_for_shutdown(&mut auth_grpc_shutdown).await
                })
                .await?;
        }
        Ok::<(), tonic::transport::Error>(())
    };

    runtime.activate()?;
    health_reporter
        .set_serving::<OrganizationServiceServer<OrganizationGrpcService>>()
        .await;
    info!(
        http_address = %config.http_addr,
        grpc_address = %config.grpc_addr,
        release_version = %config.release_version,
        build_revision = %config.build_revision,
        "native Rust Organization service active"
    );

    let servers = async {
        tokio::try_join!(
            async {
                http.await
                    .map_err(|error| Box::new(error) as Box<dyn Error>)
            },
            async {
                grpc.await
                    .map_err(|error| Box::new(error) as Box<dyn Error>)
            },
            async {
                private_grpc
                    .await
                    .map_err(|error| Box::new(error) as Box<dyn Error>)
            },
        )
        .map(|_| ())
    };
    // Poll only explicit, reviewed pairs. Dropping this future on shutdown
    // cancels the observer and rolls back any unfinished transaction.
    let reconcile = async {
        loop {
            for (index, target) in targets.iter().enumerate() {
                match target.reconcile().await {
                    Ok(result) if !result.warnings.is_empty() => {
                        warn!(index, "midPoint membership cache invalidation failed");
                    }
                    Ok(_) => {}
                    Err(_) => warn!(index, "midPoint membership reconciliation deferred"),
                }
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    };
    tokio::pin!(servers);
    let result = tokio::select! {
        result = &mut servers => result,
        () = reconcile, if !targets.is_empty() => unreachable!(),
        () = shutdown_signal() => {
            info!("Organization shutdown requested");
            runtime.drain()?;
            health_reporter
                .set_not_serving::<OrganizationServiceServer<OrganizationGrpcService>>()
                .await;
            let _ = listener_shutdown_tx.send(true);
            servers.await
        }
    };

    let _ = listener_shutdown_tx.send(true);
    let _ = worker_shutdown_tx.send(true);
    health_reporter
        .set_not_serving::<OrganizationServiceServer<OrganizationGrpcService>>()
        .await;
    match outbox_worker.await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => error!(%error, "Organization outbox dispatcher stopped with an error"),
        Err(error) => error!(%error, "Organization outbox dispatcher task failed"),
    }
    runtime.stop()?;
    result?;
    Ok(())
}
