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
    let revocation = &profile.document["revocation_policy"];
    if revocation["check_mode"] == "HARD_FAIL" && requests_certificate_revocation(profile) {
        return Err(PresentationVerificationError::Failed("PRESENTATION_POLICY.UNSUPPORTED_CERTIFICATE_POLICY: this mdoc consumer has no provisioned certificate CRL/OCSP evidence; select a compatible TrustProfile or provision evidence support".into()));
    }
    let document = serde_json::to_string(&profile.document)
        .map_err(|_| PresentationVerificationError::Unavailable)?;
    let digest =
        canonical_digest_json(&document).map_err(|_| PresentationVerificationError::Unavailable)?;
    let version = digest
        .strip_prefix("sha256:")
        .ok_or(PresentationVerificationError::Unavailable)?
        .to_owned();
    resolve_certificate_policy_json(&document, CertificatePolicyContext {
        organization_id: profile.organization_id.to_string(),
        purpose: "CREDENTIAL_ISSUER".into(),
        profile: ProfileReference { id: profile.id.to_string(), version, content_digest: digest },
    }).map_err(|reason| PresentationVerificationError::Failed(format!("PRESENTATION_POLICY.UNSUPPORTED_CERTIFICATE_POLICY: {reason}; review and save the TrustProfile certificate rules")))
}

fn requests_certificate_revocation(profile: &ResolvedTrustProfile) -> bool {
    let revocation = &profile.document["revocation_policy"];
    revocation["check_crl"] == true
        || revocation["check_ocsp"] == true
        || profile.document["revocation_services"]["enabled_methods"]
            .as_array()
            .is_some_and(|methods| {
                methods
                    .iter()
                    .any(|method| method == "CRL" || method == "OCSP")
            })
}

pub(crate) fn warn_unavailable_certificate_revocation(
    profile: &ResolvedTrustProfile,
    evidence: &mut crate::CredentialVerificationEvidence,
) {
    if evidence.verified
        && profile.document["revocation_policy"]["check_mode"] == "SOFT_FAIL"
        && requests_certificate_revocation(profile)
    {
        evidence.warnings.push("TrustProfile certificate revocation is unverified: this mdoc consumer has no provisioned CRL/OCSP evidence (SOFT_FAIL)".into());
    }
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

/// This consumer obtains live status observations. It never uses the profile's
/// offline-grace permission to extend an expired authenticated status response.
pub(crate) fn expire_cached_clear_status(
    policy: &ResolvedCertificatePolicy,
    status: &mut crate::CredentialStatusEvidence,
    evaluation_started: u64,
    evaluated_at: u64,
) {
    if status.not_revoked != Some(true) {
        return;
    }
    let ttl = policy.credential_status_cache_ttl_seconds();
    let current = status.checked_at_epoch_seconds.is_some_and(|checked| {
        checked <= evaluated_at
            && if ttl == 0 {
                checked >= evaluation_started
            } else {
                evaluated_at.saturating_sub(checked) <= ttl
            }
    });
    if !current {
        status.not_revoked = None;
        status.credential_status = Some("UNKNOWN".into());
        status
            .warnings
            .push("Credential status is outside the TrustProfile cache freshness bound".into());
    }
}

pub(crate) fn enforce_credential_status(
    policy: &ResolvedCertificatePolicy,
    evidence: &mut crate::CredentialVerificationEvidence,
) {
    let failure = if evidence.status.not_revoked == Some(false) {
        Some("The authenticated credential status is revoked")
    } else if policy.requires_credential_status() && evidence.status.not_revoked != Some(true) {
        evidence
            .status
            .warnings
            .push("TrustProfile-required credential status is unavailable".into());
        policy
            .credential_status_hard_fail()
            .then_some("TrustProfile requires authenticated current credential status")
    } else {
        None
    };
    if let Some(failure) = failure {
        evidence.verified = false;
        evidence.failure_reason = Some(failure.into());
        evidence.claims.clear();
    }
}

#[cfg(test)]
pub(crate) fn fixture_certificate_policy(certificate: &str) -> ResolvedCertificatePolicy {
    let profile = public_fixture_profile(
        serde_json::json!({"trust_sources":[{"source_type":"PINNED_ISSUER","certificate_pem":certificate}]}),
        uuid::Uuid::from_u128(1),
        uuid::Uuid::from_u128(2),
    );
    resolve(&profile).unwrap()
}

#[cfg(test)]
pub(crate) fn public_fixture_profile(
    mut document: Value,
    id: uuid::Uuid,
    organization_id: uuid::Uuid,
) -> ResolvedTrustProfile {
    let defaults = serde_json::json!({
        "id":id,"organization_id":organization_id,"status":"ACTIVE", "trust_purposes":["CREDENTIAL_ISSUER"], "supported_formats":["MDOC"],
        "allowed_algorithms":["ES256"],"min_key_size_rsa":2048,"min_key_size_ec":256,"require_key_usage":true,"max_chain_depth":5,"allow_self_signed":true,
        "certificate_policy":{"trust_anchor_validity":"SUPPLIED_ONLY","trust_anchor_constraints":"SUPPLIED_ONLY","direct_pin_self_signature":"NOT_REQUIRED"},
        "time_policy":{"max_clock_skew_seconds":0,"credential_freshness_hours":null,"require_not_before":true,"require_expiration":true},
        "revocation_policy":{"check_mode":"SKIP","check_crl":false,"check_ocsp":false,"check_status_list":false,"cache_duration_hours":1,"offline_grace_period_hours":0}
    });
    let object = document.as_object_mut().expect("fixture profile object");
    for (key, value) in defaults.as_object().unwrap() {
        object.entry(key.clone()).or_insert(value.clone());
    }
    ResolvedTrustProfile {
        id,
        organization_id,
        document,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy(mode: &str) -> ResolvedCertificatePolicy {
        let fixture: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/mdoc_presentation_signed_public.json"
        ))
        .unwrap();
        let profile = public_fixture_profile(
            json!({
                "trust_sources":[{"source_type":"PINNED_ISSUER","certificate_pem":fixture["certificate_pem"]}],
                "revocation_policy":{"check_mode":mode,"check_status_list":true,"check_crl":false,"check_ocsp":false,"cache_ttl_seconds":30,"offline_grace_period_hours":24}
            }),
            uuid::Uuid::from_u128(1),
            uuid::Uuid::from_u128(2),
        );
        resolve(&profile).unwrap()
    }

    #[test]
    fn profile_required_status_uses_current_observations_and_never_overrides_denial() {
        let hard = policy("HARD_FAIL");
        for (observation, checked, expected) in [
            (None, None, false),
            (Some(true), Some(100), true),
            (Some(true), Some(60), false),
            (Some(true), Some(102), false),
            (Some(false), Some(100), false),
        ] {
            let mut evidence = crate::CredentialVerificationEvidence {
                verified: true,
                status: crate::CredentialStatusEvidence {
                    not_revoked: observation,
                    checked_at_epoch_seconds: checked,
                    ..Default::default()
                },
                ..Default::default()
            };
            expire_cached_clear_status(&hard, &mut evidence.status, 100, 101);
            enforce_credential_status(&hard, &mut evidence);
            assert_eq!(
                evidence.verified, expected,
                "{observation:?} at {checked:?}"
            );
        }
        let soft = policy("SOFT_FAIL");
        let mut evidence = crate::CredentialVerificationEvidence {
            verified: true,
            ..Default::default()
        };
        enforce_credential_status(&soft, &mut evidence);
        assert!(evidence.verified && !evidence.status.warnings.is_empty());
        evidence.status.not_revoked = Some(false);
        enforce_credential_status(&policy("SKIP"), &mut evidence);
        assert!(
            !evidence.verified,
            "known authenticated denial survives a skip setting"
        );
    }

    #[test]
    fn canonical_owner_methods_enforce_the_mdoc_consumer_capability_boundary() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/mdoc_presentation_signed_public.json"
        ))
        .unwrap();
        let mut profile = public_fixture_profile(
            json!({
                "trust_sources":[{"source_type":"PINNED_ISSUER","certificate_pem":fixture["certificate_pem"],"enabled":true}],
                "revocation_policy":{"check_mode":"HARD_FAIL","cache_ttl_seconds":300},
                "revocation_services":{"enabled_methods":["CRL"],"auto_discover":false,"merge_discovered":false}
            }),
            uuid::Uuid::from_u128(1),
            uuid::Uuid::from_u128(2),
        );
        assert!(resolve(&profile)
            .unwrap_err()
            .to_string()
            .contains("no provisioned certificate CRL/OCSP evidence"));
        profile.document["revocation_policy"]["check_mode"] = json!("SOFT_FAIL");
        assert!(resolve(&profile).is_ok());
        let mut evidence = crate::CredentialVerificationEvidence {
            verified: true,
            ..Default::default()
        };
        warn_unavailable_certificate_revocation(&profile, &mut evidence);
        assert_eq!(evidence.warnings.len(), 1);
        profile.document["revocation_policy"]["check_mode"] = json!("HARD_FAIL");
        profile.document["revocation_services"]["enabled_methods"] = json!(["STATUS_LIST"]);
        let resolved = resolve(&profile).unwrap();
        assert!(resolved.requires_credential_status());
        assert_eq!(resolved.credential_status_cache_ttl_seconds(), 300);

        profile.document["require_key_usage"] = json!(false);
        let error = resolve(&profile).unwrap_err().to_string();
        assert!(error.contains("PRESENTATION_POLICY.UNSUPPORTED_CERTIFICATE_POLICY"));
        assert!(error.contains("require_key_usage"));
    }
}
