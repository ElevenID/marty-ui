//! One retained external selection projected through the shared deployment
//! registry contract. The installer does not invent another provider adapter.
#![cfg(target_os = "linux")]

use crate::{
    installer_compose::{BoundFile, ComposeInputs},
    installer_host_fs as fs,
    installer_oidc::{ClientAuthMethod, ExternalOidc},
    installer_release,
    installer_state::{ExecutionScope, InstallerState, Phase},
};
use marty_service_contracts::oidc_provider_registry::{
    OidcProviderAdapter, OidcProviderRegistration, OidcProviderScope, QualifiedOidcCapability,
    TrustedOidcProviderRegistry,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};

type Result<T> = std::result::Result<T, String>;
const REFUSED: &str =
    "Managed provider registry projection differs from its retained installation selection";
pub(crate) const LAYER: &str = "deploy-config/compose/selfhost-installer/compose.oidc-registry.yml";
pub(crate) const DIRECTORY: &str = "auth-provider-inputs";
pub(crate) const REGISTRY: &str = "oidc-provider-registry.json";
const CREDENTIALS: &str = "oidc-provider-credentials.json";
const NATIVE_KEY: &str = "native-publishable-key";
const FILES: [&str; 3] = [REGISTRY, CREDENTIALS, NATIVE_KEY];
pub(crate) const TARGET: &str = "/etc/marty/oidc-provider-registry.json";
const CREDENTIAL_SOURCE: &str = "/etc/marty/oidc-provider-credentials.json";
const KEY_SOURCE: &str = "/etc/marty/oidc-native-publishable-key";
pub(crate) const REVIEWED_CA: &str = "reviewed-issuer-ca.pem";
const REVIEWED_CA_SOURCE: &str = "/etc/marty/oidc-reviewed-issuer-ca.pem";
const TRUST_LAYER: &str =
    "deploy-config/compose/selfhost-installer/compose.oidc-qualification-trust.yml";
const PRIVATE: &str = "/run/marty-oidc-private";
const START: &str = "scripts/installer-auth-registry-start.sh";

fn require(value: bool) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(REFUSED.into())
    }
}
fn encode(value: &impl serde::Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| REFUSED.into())
}

fn projection(
    oidc: &ExternalOidc,
    organization: &str,
    origin: &str,
) -> Result<BTreeMap<String, Vec<u8>>> {
    oidc.validate_managed_transport()?;
    let public =
        marty_selfhost_identity::origin::PublicOrigin::parse(origin).map_err(|_| REFUSED)?;
    require(public.as_str() == origin)?;
    let native = oidc.native_supabase_totp.as_ref().ok_or(REFUSED)?;
    let method = match oidc.client_auth_method.ok_or(REFUSED)? {
        ClientAuthMethod::None => "none",
        ClientAuthMethod::ClientSecretPost => "client_secret_post",
        ClientAuthMethod::ClientSecretBasic => "client_secret_basic",
    };
    use QualifiedOidcCapability::*;
    let registration = OidcProviderRegistration {
        id: "external-login".into(),
        revision: 1,
        display_name: "Organization login".into(),
        adapter: OidcProviderAdapter::SupabaseTotp,
        issuer: oidc.issuer_url.clone(),
        client_id: oidc.client_id.clone(),
        redirect_uri: format!("{origin}/v1/auth/callback"),
        client_authentication: method.into(),
        credentials_reference: Some("external-login-credentials".into()),
        scopes: oidc
            .scopes
            .clone()
            .unwrap_or_else(|| vec!["openid".into(), "profile".into(), "email".into()]),
        allowed_algorithms: oidc.allowed_algorithms.clone(),
        leeway_seconds: 30,
        jwks_cache_seconds: 300,
        qualified_capabilities: vec![
            AuthorizationCodePkce,
            SignedIdToken,
            FreshAuthentication,
            ExistingMemberLogin,
            NativePasswordTotp,
        ],
        authorized_scopes: vec![OidcProviderScope {
            organization_id: organization.into(),
            application_id: "oidc-login".into(),
        }],
        native_authorization_origin: Some(native.authorization_origin.clone()),
    };
    let registry = TrustedOidcProviderRegistry {
        schema_version: 1,
        registrations: vec![registration],
    };
    registry.validate().map_err(|_| REFUSED)?;
    let mut credential = json!({
        "reference":"external-login-credentials", "provider_registration_id":"external-login",
        "provider_registration_revision":1, "issuer":oidc.issuer_url, "client_id":oidc.client_id,
        "native_publishable_key_file":format!("{PRIVATE}/native-publishable-key"),
    });
    if oidc.client_secret_file.is_some() {
        credential["client_secret_file"] = json!(format!("{PRIVATE}/client-secret"));
    }
    Ok(BTreeMap::from([
        (REGISTRY.into(), encode(&registry)?),
        (
            CREDENTIALS.into(),
            encode(&json!({"schema_version":1,"credentials":[credential]}))?,
        ),
        (
            NATIVE_KEY.into(),
            native.publishable_key.as_bytes().to_vec(),
        ),
    ]))
}

pub(crate) fn stage(state: &mut InstallerState, organization: &str, origin: &str) -> Result<bool> {
    let Some(selection) = state.with_inspection(crate::installer_oidc::load)? else {
        return Ok(false);
    };
    state.require_live_phase(Phase::Provisioning)?;
    require(
        matches!(
            state.journal().execution_scope(),
            ExecutionScope::Unclassified | ExecutionScope::ManagedAuthOwnerReview(_)
        ) && state.journal().feature_profile_sha256().is_none()
            && state
                .journal()
                .external_postgres_selection_sha256()
                .is_none(),
    )?;
    if selection
        .configuration
        .external_oidc
        .client_secret_file
        .is_some()
    {
        let secret =
            state.with_inspection(|view| view.read_secret("external_oidc_client_secret"))?;
        let secret = std::str::from_utf8(&secret)
            .map_err(|_| REFUSED)?
            .trim_end_matches(['\r', '\n']);
        require(
            !secret.is_empty()
                && secret.len() <= 16 * 1024
                && !secret.chars().any(char::is_control),
        )?;
    }
    let mut values = projection(&selection.configuration.external_oidc, organization, origin)?;
    if matches!(
        state.journal().execution_scope(),
        ExecutionScope::ManagedAuthOwnerReview(_)
    ) {
        let roots =
            state.with_inspection(crate::installer_managed_auth::reviewed_provider_roots)?;
        values.insert(REVIEWED_CA.into(), roots);
    }
    state.stage_auth_provider_inputs(&values)?;
    Ok(true)
}

fn read_inputs(installation: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let directory = fs::directory(&installation.join(DIRECTORY), REFUSED)?;
    let observed = fs::file_names(&directory, REFUSED)?;
    let mut expected = FILES
        .into_iter()
        .map(str::to_owned)
        .collect::<std::collections::BTreeSet<_>>();
    if observed.contains(REVIEWED_CA) {
        expected.insert(REVIEWED_CA.into());
    }
    require(observed == expected)?;
    expected
        .into_iter()
        .map(|name| {
            let raw = fs::read_entry(&directory, &name, 0o444, false, REFUSED)?;
            Ok((name, raw))
        })
        .collect()
}

pub(crate) fn bind(inputs: &mut ComposeInputs, bundle: &Path) -> Result<()> {
    let values = read_inputs(&inputs.installation)?;
    let layer = crate::installer_application::bundle_bound(bundle, LAYER)?;
    if !inputs.files.iter().any(|file| file.path == layer.path) {
        inputs.files.push(layer);
    }
    if values.contains_key(REVIEWED_CA) {
        let trust = crate::installer_application::bundle_bound(bundle, TRUST_LAYER)?;
        if !inputs.files.iter().any(|file| file.path == trust.path) {
            inputs.files.push(trust);
        }
    }
    inputs
        .readonly_bind_roots
        .insert(inputs.installation.join(DIRECTORY));
    for (name, raw) in values {
        let file = BoundFile {
            path: inputs.installation.join(DIRECTORY).join(name),
            sha256: installer_release::sha256(&raw),
        };
        if let Some(previous) = inputs
            .bound_inputs
            .iter()
            .find(|previous| previous.path == file.path)
        {
            require(previous.sha256 == file.sha256)?;
        } else {
            inputs.bound_inputs.push(file);
        }
    }
    let script_text =
        crate::installer_tls_outputs::bundle_executable_text(bundle, START, 2 * 1024 * 1024)?;
    let script = BoundFile {
        path: bundle.join(START),
        sha256: installer_release::sha256(script_text.as_bytes()),
    };
    if !inputs
        .bound_inputs
        .iter()
        .any(|file| file.path == script.path && file.sha256 == script.sha256)
    {
        inputs.bound_inputs.push(script);
    }
    Ok(())
}

/// Binding admission does not infer authority from file existence alone.
pub(crate) fn selected(inputs: &ComposeInputs) -> Result<bool> {
    let layers = inputs
        .files
        .iter()
        .filter(|file| file.path.ends_with(LAYER))
        .collect::<Vec<_>>();
    if layers.is_empty() {
        require(
            !inputs
                .files
                .iter()
                .any(|file| file.path.ends_with(TRUST_LAYER)),
        )?;
        return Ok(false);
    }
    let base = inputs
        .files
        .iter()
        .filter(|file| {
            file.path
                .file_name()
                .is_some_and(|name| name == "docker-compose.yml")
        })
        .collect::<Vec<_>>();
    require(
        layers.len() == 1
            && base.len() == 1
            && layers[0].path == base[0].path.parent().ok_or(REFUSED)?.join(LAYER),
    )?;
    let journal = InstallerState::inspect(&inputs.installation)?;
    require(
        matches!(
            journal.execution_scope(),
            ExecutionScope::Unclassified | ExecutionScope::ManagedAuthOwnerReview(_)
        ) && journal.external_oidc_selection_sha256().is_some()
            && journal.feature_profile_sha256().is_none()
            && journal.external_postgres_selection_sha256().is_none(),
    )?;
    let values = read_inputs(&inputs.installation)?;
    let trust_layers: Vec<_> = inputs
        .files
        .iter()
        .filter(|file| file.path.ends_with(TRUST_LAYER))
        .collect();
    if values.contains_key(REVIEWED_CA) {
        require(matches!(
            journal.execution_scope(),
            ExecutionScope::ManagedAuthOwnerReview(_)
        ))?;
        let [trust] = trust_layers.as_slice() else {
            return Err(REFUSED.into());
        };
        require(trust.path == base[0].path.parent().ok_or(REFUSED)?.join(TRUST_LAYER))?;
    } else {
        require(trust_layers.is_empty())?;
    }
    for (name, raw) in values {
        let path = inputs.installation.join(DIRECTORY).join(name);
        require(
            inputs
                .bound_inputs
                .iter()
                .filter(|file| file.path == path && file.sha256 == installer_release::sha256(&raw))
                .count()
                == 1,
        )?;
    }
    Ok(true)
}

fn mounted(service: &Value, source: &Path, target: &str) -> Result<()> {
    let mounts = service["volumes"].as_array().ok_or(REFUSED)?;
    let selected = mounts
        .iter()
        .filter(|mount| mount["target"] == target)
        .collect::<Vec<_>>();
    require(
        selected.len() == 1
            && selected[0]["type"] == "bind"
            && selected[0]["read_only"] == true
            && selected[0]["bind"]["create_host_path"] == false
            && crate::installer_compose::config_path(&selected[0]["source"])? == source,
    )
}

pub(crate) fn validate_model(
    inputs: &ComposeInputs,
    model: &Value,
    oidc: &ExternalOidc,
) -> Result<()> {
    require(selected(inputs)?)?;
    let services = model["services"].as_object().ok_or(REFUSED)?;
    let Some(auth) = services.get("auth") else {
        return Ok(());
    };
    let env = auth["environment"].as_object().ok_or(REFUSED)?;
    let organization = env
        .get("AUTH_ORGANIZATION_ID")
        .and_then(Value::as_str)
        .ok_or(REFUSED)?;
    let origin = env
        .get("AUTH_PUBLIC_API_ORIGIN")
        .and_then(Value::as_str)
        .ok_or(REFUSED)?;
    let mut actual = read_inputs(&inputs.installation)?;
    let has_reviewed_ca = actual.remove(REVIEWED_CA).is_some();
    require(
        actual == projection(oidc, organization, origin)?
            && env.get("OIDC_PROVIDER_MODE") == Some(&json!("registry"))
            && env.get("OIDC_PROVIDER_REGISTRY_FILE") == Some(&json!(TARGET))
            && env.get("OIDC_PROVIDER_CREDENTIALS_FILE")
                == Some(&json!(format!("{PRIVATE}/credentials.json")))
            && env.get("AUTH_APPLICATION_ID") == Some(&json!("oidc-login"))
            && env.get("KEYCLOAK_TOKEN_EXCHANGE_ENABLED") == Some(&json!("false"))
            && env.get("KEYCLOAK_PASSKEYS_ENABLED") == Some(&json!("false"))
            && auth["command"] == json!(["/bin/sh", "/app/installer-auth-registry-start.sh"]),
    )?;
    for field in [
        "OIDC_ISSUER_URL",
        "OIDC_EXTERNAL_ISSUER_URL",
        "OIDC_CLIENT_ID",
        "OIDC_CLIENT_SECRET",
        "OIDC_CLIENT_SECRET_FILE",
        "OIDC_REDIRECT_URI",
        "OIDC_ALLOWED_ALGORITHMS",
        "OIDC_TRUSTED_ENDPOINT_ORIGINS",
        "OIDC_SCOPES",
        "OIDC_TOKEN_ENDPOINT_AUTH_METHOD",
        "OIDC_USERINFO_MODE",
        "OIDC_PROMPT",
        "OIDC_MAX_AGE_SECONDS",
        "OIDC_NATIVE_PROOF_MODE",
        "SUPABASE_AUTH_UI_ORIGIN",
        "SUPABASE_PUBLISHABLE_KEY",
    ] {
        require(!env.contains_key(field))?;
    }
    let directory = inputs.installation.join(DIRECTORY);
    mounted(auth, &directory.join(REGISTRY), TARGET)?;
    mounted(auth, &directory.join(CREDENTIALS), CREDENTIAL_SOURCE)?;
    mounted(auth, &directory.join(NATIVE_KEY), KEY_SOURCE)?;
    if has_reviewed_ca {
        require(env.get("SSL_CERT_FILE") == Some(&json!(REVIEWED_CA_SOURCE)))?;
        mounted(auth, &directory.join(REVIEWED_CA), REVIEWED_CA_SOURCE)?;
    } else {
        require(env.get("SSL_CERT_FILE").is_none())?;
    }
    if let Some(flow) = services.get("flow") {
        require(
            flow["environment"]["OIDC_PROVIDER_REGISTRY_FILE"] == TARGET
                && flow["environment"]
                    .get("OIDC_PROVIDER_CREDENTIALS_FILE")
                    .is_none()
                && flow["environment"]
                    .get("KEYCLOAK_FLOW_SERVICE_TOKEN_FILE")
                    .is_none(),
        )?;
        mounted(flow, &directory.join(REGISTRY), TARGET)?;
    }
    for (role, service) in services {
        if role == "auth" {
            continue;
        }
        require(
            service["environment"]
                .get("OIDC_PROVIDER_CREDENTIALS_FILE")
                .is_none()
                && !service["secrets"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|secret| secret["source"] == "external_oidc_client_secret"),
        )?;
        for volume in service["volumes"].as_array().into_iter().flatten() {
            if volume["type"] == "bind" {
                let source = crate::installer_compose::config_path(&volume["source"])?;
                require(
                    source != directory.join(CREDENTIALS)
                        && source != directory.join(NATIVE_KEY)
                        && source != directory.join(REVIEWED_CA)
                        && source != directory,
                )?;
            }
        }
    }
    Ok(())
}
