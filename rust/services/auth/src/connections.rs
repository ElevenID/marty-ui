use std::{sync::Arc, time::Duration};

use mmf_data::{CacheBackend, CacheConfig, CacheStore, RedisCache};
use mmf_messaging::{MessageTransport, PostgresOutboxStore};
use mmf_platform::{
    GrpcChannelConfig, GrpcChannelFactory, GrpcTlsMaterial, GrpcTransportSecurity, GrpcTrustMode,
    KeylessGrpcTlsAcceptor, KeylessGrpcTransportOptions,
};
use mmf_security::RedisRateLimiter;
use sqlx::{postgres::PgPoolOptions, PgPool};
use thiserror::Error;

use crate::{
    event_stream_proto::event_stream_service_client::EventStreamServiceClient, migrate_auth_schema,
    validate_auth_schema, AuthDependency, AuthGrpcClients, AuthRuntime, AuthServiceConfig,
    GrpcEventStreamTransport, OidcClient, ReqwestOidcHttpClient,
};

const OUTBOX_PARTITIONS: u32 = 32;

#[derive(Debug, Error)]
pub enum AuthConnectionError {
    #[error("AUTH.STARTUP_DATABASE: {0}")]
    Database(String),
    #[error("AUTH.STARTUP_CACHE: {0}")]
    Cache(String),
    #[error("AUTH.STARTUP_OIDC: {0}")]
    Oidc(String),
    #[error("AUTH.STARTUP_GRPC: {0}")]
    Grpc(String),
    #[error("AUTH.STARTUP_OUTBOX: {0}")]
    Outbox(String),
    #[error("AUTH.STARTUP_RUNTIME: {0}")]
    Runtime(String),
}

pub struct AuthConnections {
    pub pool: PgPool,
    pub cache: Arc<dyn CacheStore>,
    pub rate_limiter: Arc<RedisRateLimiter>,
    pub oidc: Arc<dyn crate::OidcProvider>,
    pub provider_registry: Option<Arc<crate::RegisteredOidcProviders>>,
    pub grpc_clients: crate::AuthGrpcClients,
    pub outbox: Arc<PostgresOutboxStore>,
    pub event_transport: Arc<GrpcEventStreamTransport>,
}

impl AuthConnections {
    pub async fn connect(
        config: &AuthServiceConfig,
        runtime: &AuthRuntime,
    ) -> Result<Self, AuthConnectionError> {
        let pool = PgPoolOptions::new()
            .max_connections(config.database_max_connections)
            .connect(&config.database_url)
            .await
            .map_err(|error| AuthConnectionError::Database(error.to_string()))?;
        migrate_auth_schema(&pool)
            .await
            .map_err(|error| AuthConnectionError::Database(error.to_string()))?;
        validate_auth_schema(&pool)
            .await
            .map_err(|error| AuthConnectionError::Database(error.to_string()))?;
        runtime_health(runtime, AuthDependency::Database)?;

        let cache: Arc<dyn CacheStore> = Arc::new(
            RedisCache::connect(
                CacheConfig {
                    backend: CacheBackend::Redis,
                    url: Some(config.redis_url.clone()),
                    database: config.redis_database,
                    namespace: "auth".into(),
                    ..CacheConfig::default()
                },
                config.environment == "production",
            )
            .await
            .map_err(|error| AuthConnectionError::Cache(error.to_string()))?,
        );
        runtime_health(runtime, AuthDependency::SessionCache)?;
        let rate_limiter = Arc::new(
            RedisRateLimiter::connect(&config.redis_url, "auth:rate_limit")
                .await
                .map_err(|error| AuthConnectionError::Cache(error.to_string()))?,
        );
        rate_limiter
            .health_check()
            .await
            .map_err(|error| AuthConnectionError::Cache(error.to_string()))?;
        runtime_health(runtime, AuthDependency::RateLimit)?;

        let legacy_oidc = if config.provider_registry.is_none() {
            let oidc = Arc::new(if let Some(native) = &config.supabase_native {
                OidcClient::discover_external(
                    config.oidc.clone(),
                    Arc::new(
                        ReqwestOidcHttpClient::new()
                            .map_err(|error| AuthConnectionError::Oidc(error.to_string()))?,
                    ),
                )
                .await
                .and_then(|client| client.with_supabase_native(native.clone()))
                .map_err(|error| AuthConnectionError::Oidc(error.to_string()))?
            } else {
                OidcClient::with_reqwest(config.oidc.clone())
                    .map_err(|error| AuthConnectionError::Oidc(error.to_string()))?
            });
            oidc.health_check()
                .await
                .map_err(|error| AuthConnectionError::Oidc(error.to_string()))?;
            Some(oidc)
        } else {
            None
        };

        let flow_channel = if let Some(tls) = &config.workload_client_tls {
            let target = config.flow_grpc_target.replacen("http://", "https://", 1);
            tls.identity
                .grpc_channel_connected(
                    &target,
                    &tls.ca_certificate,
                    KeylessGrpcTransportOptions::default(),
                )
                .await
                .map_err(|error| AuthConnectionError::Grpc(error.to_string()))?
        } else {
            workload_channel_factory(&config.flow_grpc_target)?
                .connect()
                .await
                .map_err(|error| AuthConnectionError::Grpc(error.to_string()))?
        };
        let organization_channel = if let Some(tls) = &config.workload_client_tls {
            // Registry deployments also use Organization's private Auth listener.
            if config.supabase_native.is_some() || config.provider_registry.is_some() {
                tls.identity
                    .grpc_channel_connected(
                        &config.organization_grpc_target,
                        &tls.ca_certificate,
                        KeylessGrpcTransportOptions::default(),
                    )
                    .await
                    .map_err(|error| AuthConnectionError::Grpc(error.to_string()))?
            } else {
                GrpcChannelFactory::new(
                    GrpcChannelConfig {
                        target: config.organization_grpc_target.clone(),
                        security: GrpcTransportSecurity::ServerTls,
                        trust: GrpcTrustMode::CustomCa,
                        ..GrpcChannelConfig::default()
                    },
                    GrpcTlsMaterial::from_ca_pem_file(Some(&tls.ca_certificate))
                        .map_err(|error| AuthConnectionError::Grpc(error.to_string()))?,
                )
                .map_err(|error| AuthConnectionError::Grpc(error.to_string()))?
                .connect()
                .await
                .map_err(|error| AuthConnectionError::Grpc(error.to_string()))?
            }
        } else {
            workload_channel_factory(&config.organization_grpc_target)?
                .connect()
                .await
                .map_err(|error| AuthConnectionError::Grpc(error.to_string()))?
        };
        let grpc_clients = AuthGrpcClients::new(
            flow_channel,
            organization_channel,
            config.grpc_service_token.clone(),
        );
        runtime_health(runtime, AuthDependency::Flow)?;
        runtime_health(runtime, AuthDependency::Organization)?;

        let outbox = Arc::new(
            PostgresOutboxStore::new(pool.clone(), "auth", OUTBOX_PARTITIONS)
                .map_err(|error| AuthConnectionError::Outbox(error.to_string()))?,
        );
        outbox
            .migrate()
            .await
            .map_err(|error| AuthConnectionError::Outbox(error.to_string()))?;
        outbox
            .health()
            .await
            .map_err(|error| AuthConnectionError::Outbox(error.to_string()))?;
        runtime_health(runtime, AuthDependency::EventOutbox)?;

        let event_channel = if let Some(tls) = &config.workload_client_tls {
            GrpcChannelFactory::new(
                GrpcChannelConfig {
                    target: config.event_stream_grpc_target.clone(),
                    security: GrpcTransportSecurity::ServerTls,
                    trust: GrpcTrustMode::CustomCa,
                    ..GrpcChannelConfig::default()
                },
                GrpcTlsMaterial::from_ca_pem_file(Some(&tls.ca_certificate))
                    .map_err(|error| AuthConnectionError::Grpc(error.to_string()))?,
            )
            .map_err(|error| AuthConnectionError::Grpc(error.to_string()))?
            .connect()
            .await
            .map_err(|error| AuthConnectionError::Grpc(error.to_string()))?
        } else {
            workload_channel_factory(&config.event_stream_grpc_target)?
                .connect()
                .await
                .map_err(|error| AuthConnectionError::Grpc(error.to_string()))?
        };
        let event_transport = Arc::new(GrpcEventStreamTransport::new(
            EventStreamServiceClient::new(event_channel),
            config.grpc_service_token.clone(),
        ));
        event_transport
            .connect()
            .await
            .map_err(|error| AuthConnectionError::Grpc(error.to_string()))?;
        runtime_health(runtime, AuthDependency::EventStream)?;

        let provider_registry = match &config.provider_registry {
            Some(registry) => Some(Arc::new(
                crate::RegisteredOidcProviders::connect(
                    registry.clone(),
                    config.provider_credentials_file.as_deref(),
                    &config.oidc.redirect_uri,
                )
                .await
                .map_err(|error| AuthConnectionError::Oidc(error.to_string()))?,
            )),
            None => None,
        };
        let oidc: Arc<dyn crate::OidcProvider> = if let Some(registry) = &provider_registry {
            use crate::ManagedOidcAuthenticationConsumer;
            let selection = grpc_clients
                .managed_oidc_authentication()
                .resolve_provider(&config.authentication_context)
                .await
                .map_err(|error| AuthConnectionError::Oidc(error.to_string()))?;
            registry
                .resolve_selection(&selection)
                .map_err(|error| AuthConnectionError::Oidc(error.to_string()))?
                .provider
        } else {
            legacy_oidc
                .ok_or_else(|| AuthConnectionError::Oidc("OIDC provider is unavailable".into()))?
        };
        runtime_health(runtime, AuthDependency::Oidc)?;

        Ok(Self {
            pool,
            cache,
            rate_limiter,
            oidc,
            provider_registry,
            grpc_clients,
            outbox,
            event_transport,
        })
    }
}

pub fn workload_channel_factory(target: &str) -> Result<GrpcChannelFactory, AuthConnectionError> {
    let (security, trust, material) = if target.starts_with("https://") {
        (
            GrpcTransportSecurity::ServerTls,
            GrpcTrustMode::NativeRoots,
            GrpcTlsMaterial::default(),
        )
    } else {
        (
            GrpcTransportSecurity::Plaintext,
            GrpcTrustMode::NativeRoots,
            GrpcTlsMaterial::default(),
        )
    };
    GrpcChannelFactory::new(
        GrpcChannelConfig {
            target: target.to_owned(),
            security,
            trust,
            ..GrpcChannelConfig::default()
        },
        material,
    )
    .map_err(|error| AuthConnectionError::Grpc(error.to_string()))
}

pub async fn workload_server_tls(
    config: &AuthServiceConfig,
) -> Result<Option<KeylessGrpcTlsAcceptor>, AuthConnectionError> {
    let Some(tls) = &config.workload_server_tls else {
        return Ok(None);
    };
    tls.identity
        .grpc_acceptor(&tls.ca_certificate, 64, Duration::from_secs(15))
        .await
        .map(Some)
        .map_err(|error| AuthConnectionError::Grpc(error.to_string()))
}

fn runtime_health(
    runtime: &AuthRuntime,
    dependency: AuthDependency,
) -> Result<(), AuthConnectionError> {
    runtime
        .mark_healthy(dependency)
        .map_err(|error| AuthConnectionError::Runtime(error.to_string()))
}
