//! Operator-provisioned public evidence. No wallet or TrustProfile field
//! supplies a file name, network destination or revocation decision.
use std::{collections::BTreeMap, ffi::OsString, fs::File, io::Read, sync::OnceLock};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use der::Decode;
use marty_verification::certificate_policy::ResolvedCertificatePolicy;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use x509_cert::crl::CertificateList;

use crate::{PresentationVerificationError, ResolvedTrustProfile};

pub(crate) const FILE_ENV: &str = "PRESENTATION_POLICY_CERTIFICATE_REVOCATION_FILE";
const SHA256_ENV: &str = "PRESENTATION_POLICY_CERTIFICATE_REVOCATION_SHA256";
const MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    organization_id: Uuid,
    trust_profile_id: Uuid,
    #[serde(default)]
    crls: Vec<String>,
    #[serde(default)]
    ocsp_responses: Vec<String>,
}

#[derive(Default)]
struct Material {
    crls: Vec<Vec<u8>>,
    ocsp: Vec<Vec<u8>>,
}

#[derive(Default)]
pub(crate) struct Snapshot(BTreeMap<(Uuid, Uuid), Material>);

// One immutable snapshot across Flow binding, verification and owner refresh.
// A restart rotates evidence. Core's material digest invalidates old bindings.
pub(crate) fn snapshot() -> Result<&'static Snapshot, ()> {
    static SNAPSHOT: OnceLock<Result<Snapshot, ()>> = OnceLock::new();
    SNAPSHOT.get_or_init(load).as_ref().map_err(|_| ())
}

fn load() -> Result<Snapshot, ()> {
    load_from(std::env::var_os(FILE_ENV), std::env::var_os(SHA256_ENV))
}

fn load_from(path: Option<OsString>, digest: Option<OsString>) -> Result<Snapshot, ()> {
    let Some(path) = path else {
        return match digest {
            None => Ok(Snapshot::default()),
            Some(_) => Err(()),
        };
    };
    let file = File::open(path).map_err(|_| ())?;
    if !file.metadata().map_err(|_| ())?.is_file() {
        return Err(());
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    // Hash exactly the bytes we parse. A replacement between two opens must
    // never allow a different snapshot into a replica during rotation.
    if let Some(expected) = digest {
        if expected.to_str().ok_or(())? != hex::encode(Sha256::digest(&bytes)) {
            return Err(());
        }
    }
    parse(&bytes)
}

fn decode(values: Vec<String>) -> Result<Vec<Vec<u8>>, ()> {
    if values.len() > 32 {
        return Err(());
    }
    values
        .into_iter()
        .map(|value| {
            let der = STANDARD.decode(value).map_err(|_| ())?;
            if der.is_empty() || der.len() > 2 * 1024 * 1024 {
                return Err(());
            }
            Ok(der)
        })
        .collect()
}

fn parse(bytes: &[u8]) -> Result<Snapshot, ()> {
    if bytes.len() > MAX_BYTES {
        return Err(());
    }
    let entries: Vec<Entry> = serde_json::from_slice(bytes).map_err(|_| ())?;
    if entries.is_empty() || entries.len() > 1024 {
        return Err(());
    }
    let mut result = Snapshot::default();
    for entry in entries {
        let key = (entry.organization_id, entry.trust_profile_id);
        if key.0.is_nil() || key.1.is_nil() || result.0.contains_key(&key) {
            return Err(());
        }
        let crls = decode(entry.crls)?;
        let ocsp = decode(entry.ocsp_responses)?;
        if crls.is_empty() && ocsp.is_empty() {
            return Err(());
        }
        // Reject malformed files during startup. Only Core can authenticate
        // an observation against the actual chain and verification time.
        for crl in &crls {
            CertificateList::from_der(crl).map_err(|_| ())?;
        }
        for response in &ocsp {
            marty_crypto::ocsp::parse_ocsp_response(response).map_err(|_| ())?;
        }
        result.0.insert(key, Material { crls, ocsp });
    }
    Ok(result)
}

impl Snapshot {
    pub(crate) fn attach(
        &self,
        profile: &ResolvedTrustProfile,
        policy: ResolvedCertificatePolicy,
    ) -> Result<ResolvedCertificatePolicy, PresentationVerificationError> {
        if !policy.requires_certificate_revocation_evidence() {
            return Ok(policy);
        }
        // Core has already rejected contradictory canonical and legacy flags.
        let enabled = |flag: &str, method: &str| {
            profile.document["revocation_policy"][flag] == true
                || profile.document["revocation_services"]["enabled_methods"]
                    .as_array()
                    .is_some_and(|methods| methods.iter().any(|value| value == method))
        };
        let material = self.0.get(&(profile.organization_id, profile.id));
        let crl = enabled("check_crl", "CRL");
        let ocsp = enabled("check_ocsp", "OCSP");
        let crls = material.filter(|_| crl).map(|m| &m.crls);
        let responses = material.filter(|_| ocsp).map(|m| &m.ocsp);
        if policy.certificate_revocation_hard_fail()
            && ((crl && crls.is_none_or(Vec::is_empty))
                || (ocsp && responses.is_none_or(Vec::is_empty)))
        {
            return Err(PresentationVerificationError::Failed(
                "PRESENTATION_POLICY.UNSUPPORTED_CERTIFICATE_POLICY: no provisioned certificate CRL/OCSP evidence for a required method".into(),
            ));
        }
        policy
            .with_revocation_evidence(
                crls.cloned().unwrap_or_default(),
                responses.cloned().unwrap_or_default(),
            )
            .map_err(|_| PresentationVerificationError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificate_policy::{binding, public_fixture_profile, resolve_with_snapshot};
    use serde_json::{json, Value};
    use time::OffsetDateTime;

    // Public vectors from marty-core 2fa01b35, marty-crypto/tests/fixtures/
    // {crl,ocsp}_authenticated_public.json, re-encoded as PEM and base64 DER.
    fn fixture(kind: &str) -> (Value, ResolvedTrustProfile, Value) {
        let vectors: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/certificate_revocation_public.json"
        ))
        .unwrap();
        let vector = &vectors[kind];
        let profile = public_fixture_profile(
            json!({
                "trust_sources":[{"source_type":"ROOT_CA","certificate_pem":vector["issuer"]}],
                "revocation_policy":{"check_mode":"HARD_FAIL"},
                "revocation_services":{"enabled_methods":[kind.to_uppercase()]}
            }),
            Uuid::from_u128(1),
            Uuid::from_u128(2),
        );
        let entry = json!({
            "organization_id":profile.organization_id,
            "trust_profile_id":profile.id,
            "crls":[vectors["crl"]["crl"]],
            "ocsp_responses":[vectors["ocsp"]["good_response"]]
        });
        (vector.clone(), profile, entry)
    }

    fn resolve(
        profile: &ResolvedTrustProfile,
        entry: &Value,
    ) -> Result<ResolvedCertificatePolicy, PresentationVerificationError> {
        let snapshot = parse(&serde_json::to_vec(&[entry]).unwrap()).unwrap();
        resolve_with_snapshot(profile, &snapshot)
    }

    #[test]
    fn authenticated_revocation_and_rotation_follow_the_governed_profile() {
        let (vector, mut profile, mut entry) = fixture("ocsp");
        let leaf = STANDARD.decode(vector["leaf"].as_str().unwrap()).unwrap();
        let now = OffsetDateTime::from_unix_timestamp(vector["time"].as_i64().unwrap()).unwrap();
        let chain = [leaf];
        let good = resolve(&profile, &entry).unwrap();
        let result = good.validate_chain_der_at(&chain, now).unwrap();
        assert!(result.valid && result.warnings.is_empty(), "{result:?}");
        let later = now + time::Duration::days(30);
        assert!(!good.validate_chain_der_at(&chain, later).unwrap().valid);
        entry["crls"] = json!([]);
        let same = resolve(&profile, &entry).unwrap();
        assert_eq!(binding(&same).unwrap(), binding(&good).unwrap());
        entry["ocsp_responses"] = json!([vector["revoked_response"]]);
        let revoked = resolve(&profile, &entry).unwrap();
        assert_ne!(binding(&revoked).unwrap(), binding(&good).unwrap());
        assert!(!revoked.validate_chain_der_at(&chain, now).unwrap().valid);
        profile.document["revocation_policy"]["check_mode"] = json!("SOFT_FAIL");
        let soft = resolve(&profile, &entry).unwrap();
        assert!(!soft.validate_chain_der_at(&chain, now).unwrap().valid);

        let (vector, mut profile, entry) = fixture("crl");
        let leaf = STANDARD.decode(vector["leaf"].as_str().unwrap()).unwrap();
        let now = OffsetDateTime::from_unix_timestamp(vector["time"].as_i64().unwrap()).unwrap();
        profile.document["revocation_policy"] = json!({"check_mode":"SOFT_FAIL","check_crl":true});
        profile
            .document
            .as_object_mut()
            .unwrap()
            .remove("revocation_services");
        let policy = resolve(&profile, &entry).unwrap();
        let result = policy.validate_chain_der_at(&[leaf], now).unwrap();
        assert!(result.errors.iter().any(|error| error.contains("revoked")));
    }

    #[test]
    fn hard_fail_requires_every_method_in_the_exact_scope() {
        let (_, mut profile, mut entry) = fixture("ocsp");
        for field in ["organization_id", "trust_profile_id"] {
            let mut foreign = entry.clone();
            foreign[field] = json!(Uuid::from_u128(3));
            assert!(resolve(&profile, &foreign).is_err());
        }
        profile.document["revocation_services"]["enabled_methods"] = json!(["CRL", "OCSP"]);
        assert!(resolve(&profile, &entry).is_ok());
        entry["crls"] = json!([]);
        assert!(resolve(&profile, &entry).is_err());
        profile.document["revocation_policy"]["check_mode"] = json!("SKIP");
        let skipped = resolve(&profile, &entry).unwrap();
        let empty = resolve_with_snapshot(&profile, &Snapshot::default()).unwrap();
        assert_eq!(binding(&skipped).unwrap(), binding(&empty).unwrap());
    }

    #[test]
    fn pinned_file_load_checks_the_same_bytes_used_for_policy() {
        use std::io::Write;
        let (_, profile, entry) = fixture("ocsp");
        let bytes = serde_json::to_vec(&[entry]).unwrap();
        let digest = OsString::from(hex::encode(Sha256::digest(&bytes)));
        let path = std::env::temp_dir().join(format!("evidence-{}.json", Uuid::new_v4()));
        let mut file = File::create_new(&path).unwrap();
        file.write_all(&bytes).unwrap();
        let read = |hash| load_from(Some(path.clone().into_os_string()), hash);
        let snapshot = read(Some(digest.clone())).unwrap();
        assert!(resolve_with_snapshot(&profile, &snapshot).is_ok());
        assert!(read(None).is_ok());
        assert!(read(Some(OsString::new())).is_err());
        assert!(load_from(None, Some(digest.clone())).is_err());
        file.write_all(b" ").unwrap();
        drop(file);
        // Still valid JSON, but no longer the selected deployment artifact.
        assert!(read(Some(digest.clone())).is_err());
        assert!(read(None).is_ok());
        std::fs::remove_file(&path).unwrap();
        assert!(read(Some(digest)).is_err());
        assert!(load_from(None, None).is_ok());
    }

    #[test]
    fn reject_invalid_duplicate_or_unbounded_provisioning() {
        let (_, _, entry) = fixture("ocsp");
        assert!(parse(&serde_json::to_vec(&[&entry, &entry]).unwrap()).is_err());
        assert!(parse(&vec![0; MAX_BYTES + 1]).is_err());
        for (field, value) in [
            ("crls", json!(["not base64"])),
            ("crls", json!(["MAA="])),
            ("ocsp_responses", json!(["MAA="])),
            ("crls", json!(vec![entry["crls"][0].clone(); 33])),
            ("not_revoked", json!(true)),
        ] {
            let mut bad = entry.clone();
            bad[field] = value;
            assert!(parse(&serde_json::to_vec(&[bad]).unwrap()).is_err());
        }
    }
}
