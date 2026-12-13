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
        let bounded = |s: &str| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control);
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
            || uuid::Uuid::parse_str(&self.profile.id).is_err()
            || uuid::Uuid::parse_str(&self.organization_id).is_err()
            || !matches!(
                self.purpose.as_str(),
                "CREDENTIAL_ISSUER"
                    | "MACHINE_IDENTITY_CA"
                    | "MANUFACTURER_ENDORSER"
                    | "ATTESTATION_VERIFIER"
                    | "DEPLOYMENT_AUTHORITY"
                    | "EVIDENCE_SIGNER"
            )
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

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> CertificatePolicyBindingV1 {
        CertificatePolicyBindingV1 {
            profile: CertificatePolicyProfileReference {
                id: "00000000-0000-4000-8000-000000000001".into(),
                version: "a".repeat(64),
                content_digest: format!("sha256:{}", "a".repeat(64)),
            },
            organization_id: "00000000-0000-4000-8000-000000000002".into(),
            purpose: "CREDENTIAL_ISSUER".into(),
            policy_digest: format!("sha256:{}", "b".repeat(64)),
            material_digest: format!("sha256:{}", "c".repeat(64)),
        }
    }

    #[test]
    fn certificate_bindings_preserve_exact_profile_and_reject_ambiguous_revisions() {
        let binding = binding();
        let wire = serde_json::to_string(&vec![binding.clone()]).unwrap();
        assert_eq!(
            parse_certificate_policy_bindings_json(&wire).unwrap(),
            vec![binding.clone()]
        );
        assert!(validate_certificate_policy_bindings(&[binding.clone(), binding.clone()]).is_err());
        let mut mismatched = binding.clone();
        mismatched.profile.version = "d".repeat(64);
        assert!(mismatched.validate().is_err());
        let mut invalid = binding;
        invalid.purpose = "UNRECOGNIZED".into();
        assert!(invalid.validate().is_err());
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
