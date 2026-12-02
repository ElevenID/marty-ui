//! Trusted platform selection for signing-grant authority.
//!
//! This is deployment configuration for fixed authorization origins,
//! not a tenant key registry. Tenant requests cannot alter these bindings.

use std::path::{Path, PathBuf};

use marty_signing_grant_config as grant_config;
use serde::Deserialize;

use crate::{
    aws::AwsGrantClient, minter::GrantMinter, provider::GrantProviderError,
    replay::RedisGrantReplayStore, verifier::GrantVerifier, SigningOrigin,
};

#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct AwsGrantConfiguration(grant_config::AwsGrantConfiguration);

impl AwsGrantConfiguration {
    pub fn decode(bytes: &[u8]) -> Result<Self, GrantProviderError> {
        grant_config::AwsGrantConfiguration::decode(bytes)
            .map(Self)
            .map_err(|_| GrantProviderError::InvalidConfig)
    }

    fn read(path: &Path) -> Result<Self, GrantProviderError> {
        grant_config::AwsGrantConfiguration::read(path)
            .map(Self)
            .map_err(|_| GrantProviderError::InvalidConfig)
    }

    pub(crate) fn is_configured(&self, origin: SigningOrigin) -> bool {
        self.0.key_arn(origin).is_some()
    }

    pub(crate) fn client(
        &self,
        origin: SigningOrigin,
    ) -> Result<AwsGrantClient, GrantProviderError> {
        let key = self
            .0
            .key_arn(origin)
            .ok_or(GrantProviderError::InvalidConfig)?;
        AwsGrantClient::new(origin, self.0.region().to_owned(), key.into())
    }
}

#[derive(Clone)]
pub enum GrantAuthority {
    OpenBao,
    Aws(Box<AwsGrantConfiguration>),
}

impl GrantAuthority {
    pub fn from_environment() -> Result<Self, GrantProviderError> {
        let provider = match std::env::var("MARTY_SIGNING_GRANT_PROVIDER") {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(_) => return Err(GrantProviderError::InvalidConfig),
        };
        let config = std::env::var_os("MARTY_SIGNING_GRANT_AWS_CONFIG_FILE").map(PathBuf::from);
        Self::from_selection(provider.as_deref(), config.as_deref())
    }

    pub fn from_selection(
        provider: Option<&str>,
        aws_config_file: Option<&Path>,
    ) -> Result<Self, GrantProviderError> {
        match provider {
            None | Some("openbao-transit") if aws_config_file.is_none() => Ok(Self::OpenBao),
            Some("aws-kms") => Ok(Self::Aws(Box::new(AwsGrantConfiguration::read(
                aws_config_file.ok_or(GrantProviderError::InvalidConfig)?,
            )?))),
            _ => Err(GrantProviderError::InvalidConfig),
        }
    }

    pub fn is_openbao(&self) -> bool {
        matches!(self, Self::OpenBao)
    }

    pub fn minter(
        &self,
        origin: SigningOrigin,
        openbao_endpoint: Option<&str>,
        openbao_token_file: Option<PathBuf>,
    ) -> Result<GrantMinter, GrantProviderError> {
        match self {
            Self::OpenBao => GrantMinter::for_managed_openbao(
                openbao_endpoint.ok_or(GrantProviderError::InvalidConfig)?,
                origin,
                openbao_token_file.ok_or(GrantProviderError::InvalidConfig)?,
            ),
            Self::Aws(config) => Ok(GrantMinter::for_aws(config.client(origin)?)),
        }
    }

    pub fn verifier(
        &self,
        openbao_endpoint: Option<&str>,
        openbao_token_file: Option<PathBuf>,
        replay: RedisGrantReplayStore,
    ) -> Result<GrantVerifier, GrantProviderError> {
        self.verifier_with_delegated_decisions(openbao_endpoint, openbao_token_file, replay, false)
    }

    /// Receipt verification is selected independently; it never borrows an existing origin.
    pub fn verifier_with_delegated_decisions(
        &self,
        openbao_endpoint: Option<&str>,
        openbao_token_file: Option<PathBuf>,
        replay: RedisGrantReplayStore,
        enabled: bool,
    ) -> Result<GrantVerifier, GrantProviderError> {
        match self {
            Self::OpenBao => GrantVerifier::for_managed_openbao_with_delegated_decisions(
                openbao_endpoint.ok_or(GrantProviderError::InvalidConfig)?,
                openbao_token_file.ok_or(GrantProviderError::InvalidConfig)?,
                replay,
                enabled,
            ),
            Self::Aws(config) => GrantVerifier::for_aws(config, replay, enabled),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use serde_json::{json, Value};

    use super::*;

    fn config() -> Value {
        let keys: serde_json::Map<String, Value> = SigningOrigin::ALL
            .into_iter()
            .enumerate()
            .map(|(index, origin)| {
                let name = serde_json::to_value(origin)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned();
                (
                    name,
                    json!(format!(
                        "arn:aws:kms:us-east-2:111122223333:key/key-{index}"
                    )),
                )
            })
            .collect();
        json!({"schema": "marty.aws-signing-grant-authorities/v1", "region":"us-east-2", "keys":keys})
    }

    fn decode(value: &Value) -> Result<AwsGrantConfiguration, GrantProviderError> {
        AwsGrantConfiguration::decode(&serde_json::to_vec(value).unwrap())
    }

    #[test]
    fn configured_origins_need_distinct_immutable_regional_keys() {
        let value = config();
        assert!(decode(&value).is_ok());
        let mut changed = value.clone();
        changed["keys"]["flow_wallet_request"] = changed["keys"]["gateway_service"].clone();
        assert!(decode(&changed).is_err());
        let mut changed = value.clone();
        changed["keys"]
            .as_object_mut()
            .unwrap()
            .remove("issuance_passport");
        assert!(decode(&changed).is_err());
        for invalid in [
            "arn:aws:kms:us-east-2:111122223333:alias/movable",
            "arn:aws:kms:us-west-2:111122223333:key/wrong-region",
            "not-an-arn",
        ] {
            let mut changed = value.clone();
            changed["keys"]["gateway_service"] = json!(invalid);
            assert!(decode(&changed).is_err());
        }
        let mut changed = value;
        changed["auth_reference"] = json!("never-accepted");
        assert!(decode(&changed).is_err());
    }

    #[test]
    fn demo_holder_is_optional_and_cannot_reuse_an_existing_authority() {
        let mut legacy = config();
        legacy["keys"]
            .as_object_mut()
            .unwrap()
            .remove("flow_demo_holder");
        let decoded = decode(&legacy).unwrap();
        assert!(!decoded.is_configured(SigningOrigin::FlowDemoHolder));
        assert!(decoded.client(SigningOrigin::FlowDemoHolder).is_err());
        assert!(decoded.is_configured(SigningOrigin::FlowWalletRequest));
        let mut duplicated = config();
        duplicated["keys"]["flow_demo_holder"] = duplicated["keys"]["flow_wallet_request"].clone();
        assert!(decode(&duplicated).is_err());
        for invalid in [
            "",
            "arn:aws:kms:us-west-2:111122223333:key/wrong-region",
            "not-an-arn",
        ] {
            let mut value = config();
            value["keys"]["flow_demo_holder"] = json!(invalid);
            assert!(decode(&value).is_err());
        }
    }

    #[test]
    fn receipt_origin_is_optional_distinct_and_never_borrows_an_existing_key() {
        let mut legacy = config();
        legacy["keys"]
            .as_object_mut()
            .unwrap()
            .remove("delegated_decision");
        let decoded = decode(&legacy).unwrap();
        assert!(!decoded.is_configured(SigningOrigin::DelegatedDecision));
        assert!(decoded.client(SigningOrigin::DelegatedDecision).is_err());
        assert!(decoded.client(SigningOrigin::GatewayService).is_ok());
        let mut duplicate = config();
        duplicate["keys"]["delegated_decision"] = duplicate["keys"]["gateway_service"].clone();
        assert!(decode(&duplicate).is_err());
        let selected = decode(&config()).unwrap();
        assert!(selected.client(SigningOrigin::DelegatedDecision).is_ok());
    }

    #[test]
    fn unknown_and_duplicate_origin_fields_are_rejected() {
        let value = config();
        let mut changed = value.clone();
        changed["keys"]["other_origin"] = json!("unused");
        assert!(decode(&changed).is_err());
        let bytes = serde_json::to_string(&value).unwrap();
        let duplicate = bytes.replacen(
            "\"gateway_service\":",
            "\"gateway_service\":\"arn:aws:kms:us-east-2:111122223333:key/other\",\"gateway_service\":",
            1,
        );
        assert!(AwsGrantConfiguration::decode(duplicate.as_bytes()).is_err());
    }

    #[test]
    fn selection_is_explicit_and_cannot_fall_back_after_configuration_error() {
        assert!(GrantAuthority::from_selection(None, None)
            .unwrap()
            .is_openbao());
        assert!(GrantAuthority::from_selection(Some("aws-kms"), None).is_err());
        assert!(GrantAuthority::from_selection(Some("unknown"), None).is_err());
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&serde_json::to_vec(&config()).unwrap())
            .unwrap();
        assert!(GrantAuthority::from_selection(None, Some(file.path())).is_err());
        let aws = GrantAuthority::from_selection(Some("aws-kms"), Some(file.path())).unwrap();
        assert!(!aws.is_openbao());
        assert!(aws
            .minter(SigningOrigin::GatewayService, None, None)
            .is_ok());
    }
}
