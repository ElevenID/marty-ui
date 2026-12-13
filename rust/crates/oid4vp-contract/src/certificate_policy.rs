//! Correspondence for owner-resolved certificate policy and trust material.
//! A digest or deserialized binding is never authorization by itself.
use crate::Oid4vpContractError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificatePolicyProfileReference {
    pub id: String,
    /// Opaque content-addressed revision: the bare lowercase SHA-256 digest.
    pub version: String,
    pub content_digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificatePolicyBindingV1 {
    pub profile: CertificatePolicyProfileReference,
    pub organization_id: String,
    pub purpose: String,
    pub policy_digest: String,
    pub material_digest: String,
}

impl CertificatePolicyBindingV1 {
    pub fn validate(&self) -> Result<(), Oid4vpContractError> {
        let bounded = |s: &str| !s.is_empty() && s.len() <= 128;
        let digest = |s: &str| {
            s.strip_prefix("sha256:").is_some_and(|h| {
                h.len() == 64
                    && h.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        };
        if !bounded(&self.profile.id)
            || !bounded(&self.organization_id)
            || !bounded(&self.purpose)
            || !digest(&self.profile.content_digest)
            || !digest(&self.policy_digest)
            || !digest(&self.material_digest)
            || self.profile.content_digest.strip_prefix("sha256:")
                != Some(self.profile.version.as_str())
        {
            return Err(Oid4vpContractError::InvalidField(
                "certificate_policy_binding",
            ));
        }
        Ok(())
    }
}

pub fn validate_certificate_policy_bindings(
    bindings: &[CertificatePolicyBindingV1],
) -> Result<(), Oid4vpContractError> {
    if bindings.len() > 128 {
        return Err(Oid4vpContractError::SizeLimit(
            "certificate_policy_bindings",
        ));
    }
    let mut seen = BTreeSet::new();
    for binding in bindings {
        binding.validate()?;
        if !seen.insert((&binding.profile.id, &binding.purpose)) {
            return Err(Oid4vpContractError::InvalidField(
                "duplicate_certificate_policy_binding",
            ));
        }
    }
    Ok(())
}

pub fn parse_certificate_policy_bindings_json(
    raw: &str,
) -> Result<Vec<CertificatePolicyBindingV1>, Oid4vpContractError> {
    if raw.len() > 262_144 {
        return Err(Oid4vpContractError::SizeLimit(
            "certificate_policy_bindings",
        ));
    }
    let bindings = if raw.is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(raw).map_err(|_| Oid4vpContractError::Deserialization)?
    };
    validate_certificate_policy_bindings(&bindings)?;
    Ok(bindings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> CertificatePolicyBindingV1 {
        CertificatePolicyBindingV1 {
            profile: CertificatePolicyProfileReference {
                id: "profile-1".into(),
                version: "a".repeat(64),
                content_digest: format!("sha256:{}", "a".repeat(64)),
            },
            organization_id: "org-1".into(),
            purpose: "CREDENTIAL_ISSUER".into(),
            policy_digest: format!("sha256:{}", "b".repeat(64)),
            material_digest: format!("sha256:{}", "c".repeat(64)),
        }
    }

    #[test]
    fn workload_bindings_preserve_opaque_revision_and_reject_ambiguous_authority() {
        let valid = binding();
        let wire = serde_json::to_string(&vec![valid.clone()]).unwrap();
        assert_eq!(
            parse_certificate_policy_bindings_json(&wire).unwrap(),
            vec![valid.clone()]
        );
        for field in ["profile_revision", "material_digest", "organization_id"] {
            let mut malformed = valid.clone();
            match field {
                "profile_revision" => malformed.profile.version = "wrong-revision".into(),
                "material_digest" => malformed.material_digest = "sha256:incomplete".into(),
                _ => malformed.organization_id.clear(),
            }
            assert!(malformed.validate().is_err(), "{field}");
        }
        let duplicate = serde_json::to_string(&vec![valid.clone(), valid]).unwrap();
        assert!(parse_certificate_policy_bindings_json(&duplicate).is_err());
        let mut unknown = serde_json::to_value(binding()).unwrap();
        unknown["verified"] = serde_json::json!(true);
        assert!(
            parse_certificate_policy_bindings_json(&serde_json::json!([unknown]).to_string())
                .is_err()
        );
    }
}
