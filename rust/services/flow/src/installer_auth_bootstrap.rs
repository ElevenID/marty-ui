//! Local, installation-owned bootstrap of the canonical managed OIDC binding.
//!
//! The signed installer verifies the authorization before invoking this command
//! with the existing database-owner setup job. This is not a network endpoint
//! or a replacement for installer signature/provenance verification.

use std::{
    error::Error,
    io::{self, Read},
    time::Duration,
};

use marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{postgres::PgPoolOptions, ConnectOptions};
use time::OffsetDateTime;

use crate::{
    create_definition_record, ApplicationFlowBinding, ApplicationFlowBindingError,
    DefinitionStatus, FlowDefinitionRecord, PostgresFlowRepository, VerificationDefinitionBinding,
    EXISTING_PRINCIPAL_SUBJECT,
};

const REQUEST_SCHEMA: &str = "elevenid.installer-managed-auth-flow/v1";
const RECEIPT_SCHEMA: &str = "elevenid.installer-managed-auth-flow-receipt/v1";
const MAX_REQUEST_BYTES: u64 = 65_536;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallerAuthBootstrapOperation {
    Apply,
    Inspect,
    Rollback,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallerAuthBootstrapRequest {
    pub schema: String,
    pub operation: InstallerAuthBootstrapOperation,
    pub installation_id: String,
    pub request_id: String,
    pub authorization_sha256: String,
    pub organization_id: String,
    pub principal_id: String,
    pub application_id: String,
    pub issuer: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_registration: Option<OidcProviderRegistrationReference>,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub expires_at: OffsetDateTime,
    pub flow_definition_id: String,
    pub flow_definition_version: u32,
    pub flow_definition_name: String,
    pub expected_binding_revision: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallerAuthBootstrapReceipt {
    pub schema: String,
    pub operation: InstallerAuthBootstrapOperation,
    pub installation_id: String,
    pub request_id: String,
    pub authorization_sha256: String,
    pub organization_id: String,
    pub principal_id: String,
    pub application_id: String,
    pub issuer: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_registration: Option<OidcProviderRegistrationReference>,
    pub flow_definition_id: String,
    pub flow_definition_version: u32,
    pub binding_revision: u64,
    pub configuration_digest: String,
    pub enabled: bool,
    pub automatic_replay_allowed: bool,
}

impl InstallerAuthBootstrapRequest {
    pub(crate) fn validate_shape(&self) -> Result<(), ApplicationFlowBindingError> {
        let lifetime = self.expires_at - self.created_at;
        if self.schema != REQUEST_SCHEMA
            || ![
                &self.installation_id,
                &self.request_id,
                &self.organization_id,
                &self.principal_id,
                &self.flow_definition_id,
            ]
            .into_iter()
            .all(|value| canonical_uuid(value))
            || !is_sha256(&self.authorization_sha256)
            || self.application_id != "oidc-login"
            || self.flow_definition_version != 1
            || self.expected_binding_revision != 0
            || self.flow_definition_name.trim() != self.flow_definition_name
            || self.flow_definition_name.is_empty()
            || self.flow_definition_name.len() > 255
            || self.flow_definition_name.chars().any(char::is_control)
            || !(time::Duration::seconds(1)..=time::Duration::seconds(900)).contains(&lifetime)
        {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        self.oidc_configuration()?.validate(&self.organization_id)
    }

    pub(crate) fn request_digest(&self) -> Result<String, ApplicationFlowBindingError> {
        let mut owner = self.clone();
        // Inspect and rollback refer to the original signed authorization;
        // neither changes its lifetime, identity or ownership.
        owner.operation = InstallerAuthBootstrapOperation::Apply;
        crate::oidc_authentication::digest(
            "marty.flow/installer-auth-bootstrap/v1",
            &serde_json::to_value(owner).map_err(|_| ApplicationFlowBindingError::Invalid)?,
        )
    }

    fn oidc_configuration(
        &self,
    ) -> Result<crate::OidcApplicationConfiguration, ApplicationFlowBindingError> {
        serde_json::from_value(json!({
            "client_id": self.client_id,
            "identity_provider": null,
            "external_issuer": self.issuer,
            "provider_registration": self.provider_registration,
        }))
        .map_err(|_| ApplicationFlowBindingError::Invalid)
    }

    fn resolved_oidc_configuration(
        &self,
    ) -> Result<crate::OidcApplicationConfiguration, ApplicationFlowBindingError> {
        use marty_service_contracts::oidc_provider_registry::configured_registry;
        match (
            configured_registry().map_err(|_| ApplicationFlowBindingError::Unavailable)?,
            &self.provider_registration,
        ) {
            (Some(registry), Some(reference)) => {
                let provider = registry
                    .resolve_reference(&self.organization_id, &self.application_id, reference)
                    .map_err(|_| ApplicationFlowBindingError::Unavailable)?;
                if provider.issuer != self.issuer || provider.client_id != self.client_id {
                    return Err(ApplicationFlowBindingError::Changed);
                }
                serde_json::from_value(json!({
                    "client_id": self.client_id, "identity_provider": null,
                    "external_issuer": provider.external_issuer(), "provider_registration": reference,
                })).map_err(|_| ApplicationFlowBindingError::Invalid)
            }
            (None, None) => self.oidc_configuration(),
            _ => Err(ApplicationFlowBindingError::Unavailable),
        }
    }

    pub(crate) fn prepare(
        &self,
        now: OffsetDateTime,
    ) -> Result<(FlowDefinitionRecord, ApplicationFlowBinding), ApplicationFlowBindingError> {
        self.validate_shape()?;
        if self.operation != InstallerAuthBootstrapOperation::Apply
            || self.created_at > now + time::Duration::seconds(30)
            || now >= self.expires_at
        {
            return Err(ApplicationFlowBindingError::Unavailable);
        }
        let oidc = self.resolved_oidc_configuration()?;
        oidc.validate_registration(&self.organization_id, &self.application_id)?;
        let now = now
            .replace_nanosecond(now.nanosecond() / 1_000 * 1_000)
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        let created_at = self
            .created_at
            .replace_nanosecond(self.created_at.nanosecond() / 1_000 * 1_000)
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        let create = serde_json::from_value(json!({
            "organization_id": self.organization_id,
            "name": self.flow_definition_name,
            "flow_type": "custom",
            "approval_strategy": "AUTO",
            "extension": {
                "extension_uri": crate::oidc_authentication::OIDC_AUTHENTICATION_EXTENSION,
                "extension_version": "1",
                "extends_flow_type": "custom",
                "entry_step_id": "authenticate",
                "steps": [
                    {"step_id": "authenticate", "action": "oidc_authenticate"},
                    {"step_id": "verify_membership", "action": "verify_existing_membership"}
                ],
                "transitions": [{
                    "from_step_id": "authenticate", "to_step_id": "verify_membership", "outcome": "SUCCESS"
                }]
            }
        })).map_err(|_| ApplicationFlowBindingError::Invalid)?;
        let mut definition = create_definition_record(create, created_at)
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        definition.id.clone_from(&self.flow_definition_id);
        definition.status = DefinitionStatus::Active;
        definition
            .kernel()
            .map_err(|_| ApplicationFlowBindingError::Invalid)?;
        let selected = VerificationDefinitionBinding {
            organization_id: self.organization_id.clone(),
            definition_id: self.flow_definition_id.clone(),
            version: self.flow_definition_version,
        };
        // The canonical adapter proves there are no hidden hooks, approvals,
        // unvalidated remote references or arbitrary graphs in this local job.
        crate::oidc_authentication::validate_oidc_definition(&selected, &definition)?;
        let digest = crate::oidc_authentication::configuration_digest(
            &selected,
            &self.application_id,
            &oidc,
        )?;
        let binding = ApplicationFlowBinding {
            organization_id: self.organization_id.clone(),
            application_id: self.application_id.clone(),
            definition: selected,
            issuer_did: String::new(),
            oidc: Some(oidc),
            policy_configuration_digest: digest.clone(),
            account_policy: EXISTING_PRINCIPAL_SUBJECT.to_owned(),
            enabled: true,
            revision: 1,
            updated_at: now,
            definition_snapshot: definition.clone(),
            dependency_configuration_digest: digest,
            composition_definition_snapshot: None,
        };
        binding.validate_selection(&self.organization_id, &self.application_id, &definition)?;
        Ok((definition, binding))
    }

    pub(crate) fn receipt(
        &self,
        binding: &ApplicationFlowBinding,
    ) -> InstallerAuthBootstrapReceipt {
        InstallerAuthBootstrapReceipt {
            schema: RECEIPT_SCHEMA.into(),
            operation: self.operation,
            installation_id: self.installation_id.clone(),
            request_id: self.request_id.clone(),
            authorization_sha256: self.authorization_sha256.clone(),
            organization_id: self.organization_id.clone(),
            principal_id: self.principal_id.clone(),
            application_id: self.application_id.clone(),
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
            provider_registration: self.provider_registration.clone(),
            flow_definition_id: self.flow_definition_id.clone(),
            flow_definition_version: self.flow_definition_version,
            binding_revision: binding.revision,
            configuration_digest: binding.policy_configuration_digest.clone(),
            enabled: binding.enabled,
            automatic_replay_allowed: false,
        }
    }
}

fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value)
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub async fn run_installer_auth_bootstrap() -> Result<(), Box<dyn Error>> {
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("Managed authentication bootstrap request exceeds 64 KiB".into());
    }
    let request: InstallerAuthBootstrapRequest = serde_json::from_slice(&bytes)?;
    request.validate_shape()?;
    let organization = std::env::var("MARTY_ORG_ID")?;
    if organization != request.organization_id {
        return Err(
            "Managed authentication bootstrap requires the exact installation organization".into(),
        );
    }
    let outcome = tokio::time::timeout(Duration::from_secs(120), async {
        let options = std::env::var("DATABASE_URL")?
            .parse::<sqlx::postgres::PgConnectOptions>()?
            .disable_statement_logging();
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(options)
            .await?;
        let result = async {
            crate::validate_flow_schema_for_organization(&pool, organization.parse()?).await?;
            let receipt = PostgresFlowRepository::new(pool.clone())
                .installer_auth_bootstrap(&request, OffsetDateTime::now_utc())
                .await?;
            Ok::<_, Box<dyn Error>>(receipt)
        }
        .await;
        pool.close().await;
        result
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "Managed authentication bootstrap timed out; inspect the owned receipt before retrying",
        )
    })??;
    println!("{}", serde_json::to_string(&outcome)?);
    Ok(())
}
