//! Compile certificate rules only from an organization-owned TrustProfile.
use crate::{PresentationVerificationError, ResolvedTrustProfile};
use marty_oid4vp_contract::CertificatePolicyBindingV1;
use marty_verification::{
    certificate_policy::{
        resolve_certificate_policy_json, CertificatePolicyContext, ResolvedCertificatePolicy,
    },
    governance::{canonical_digest_json, ProfileReference},
};
use serde_json::Value;

pub(crate) fn has_certificate_sources(profile: &ResolvedTrustProfile) -> bool {
    profile
        .document
        .get("trust_sources")
        .and_then(Value::as_array)
        .is_some_and(|sources| {
            sources.iter().any(|source| {
                source.get("enabled") != Some(&Value::Bool(false))
                    && matches!(
                        source.get("source_type").and_then(Value::as_str),
                        Some("ROOT_CA" | "PINNED_ISSUER")
                    )
                    && (source.get("certificate_pem").is_some_and(Value::is_string)
                        || source
                            .get("pinned_certificates")
                            .and_then(Value::as_array)
                            .is_some_and(|certificates| !certificates.is_empty()))
            })
        })
}

pub(crate) fn resolve(
    profile: &ResolvedTrustProfile,
) -> Result<ResolvedCertificatePolicy, PresentationVerificationError> {
    let document = serde_json::to_string(&profile.document)
        .map_err(|_| PresentationVerificationError::Unavailable)?;
    let digest =
        canonical_digest_json(&document).map_err(|_| PresentationVerificationError::Unavailable)?;
    let version = digest
        .strip_prefix("sha256:")
        .ok_or(PresentationVerificationError::Unavailable)?
        .to_owned();
    let resolved = resolve_certificate_policy_json(&document, CertificatePolicyContext {
        organization_id: profile.organization_id.to_string(),
        purpose: "CREDENTIAL_ISSUER".into(),
        profile: ProfileReference { id: profile.id.to_string(), version, content_digest: digest },
    }).map_err(|reason| PresentationVerificationError::Failed(format!("PRESENTATION_POLICY.UNSUPPORTED_CERTIFICATE_POLICY: {reason}; review and save the TrustProfile certificate rules")))?;
    if resolved.certificate_revocation_hard_fail() {
        return Err(PresentationVerificationError::Failed("PRESENTATION_POLICY.UNSUPPORTED_CERTIFICATE_POLICY: this mdoc consumer has no provisioned certificate CRL/OCSP evidence; select a compatible TrustProfile or provision evidence support".into()));
    }
    Ok(resolved)
}

pub(crate) fn binding(
    resolved: &ResolvedCertificatePolicy,
) -> Result<CertificatePolicyBindingV1, PresentationVerificationError> {
    let value = serde_json::to_value(resolved.provenance())
        .map_err(|_| PresentationVerificationError::Unavailable)?;
    let binding: CertificatePolicyBindingV1 =
        serde_json::from_value(value).map_err(|_| PresentationVerificationError::Unavailable)?;
    binding
        .validate()
        .map_err(|_| PresentationVerificationError::Unavailable)?;
    Ok(binding)
}

pub(crate) fn optional_binding(
    profile: &ResolvedTrustProfile,
) -> Result<Option<CertificatePolicyBindingV1>, PresentationVerificationError> {
    if has_certificate_sources(profile) {
        binding(&resolve(profile)?).map(Some)
    } else {
        Ok(None)
    }
}
