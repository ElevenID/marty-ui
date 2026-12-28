//! Shared structural validation of operator-supplied certificate evidence.
//! Core authenticates observations against the chain at verification time.
use std::collections::BTreeMap;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use der::Decode;
use serde::Deserialize;
use uuid::Uuid;
use x509_cert::crl::CertificateList;

pub const MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug)]
pub struct InvalidEvidence;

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
pub struct Material {
    pub crls: Vec<Vec<u8>>,
    pub ocsp: Vec<Vec<u8>>,
}

#[derive(Default)]
pub struct Evidence(BTreeMap<(Uuid, Uuid), Material>);

impl Evidence {
    pub fn get(&self, organization: Uuid, profile: Uuid) -> Option<&Material> {
        self.0.get(&(organization, profile))
    }
}

fn decode(values: Vec<String>) -> Result<Vec<Vec<u8>>, InvalidEvidence> {
    if values.len() > 32 {
        return Err(InvalidEvidence);
    }
    values
        .into_iter()
        .map(|value| {
            let der = STANDARD.decode(value).map_err(|_| InvalidEvidence)?;
            if der.is_empty() || der.len() > 2 * 1024 * 1024 {
                return Err(InvalidEvidence);
            }
            Ok(der)
        })
        .collect()
}

pub fn parse(bytes: &[u8]) -> Result<Evidence, InvalidEvidence> {
    if bytes.len() > MAX_BYTES {
        return Err(InvalidEvidence);
    }
    let entries: Vec<Entry> = serde_json::from_slice(bytes).map_err(|_| InvalidEvidence)?;
    if entries.is_empty() || entries.len() > 1024 {
        return Err(InvalidEvidence);
    }
    let mut result = Evidence::default();
    for entry in entries {
        let key = (entry.organization_id, entry.trust_profile_id);
        if key.0.is_nil() || key.1.is_nil() || result.0.contains_key(&key) {
            return Err(InvalidEvidence);
        }
        let crls = decode(entry.crls)?;
        let ocsp = decode(entry.ocsp_responses)?;
        if crls.is_empty() && ocsp.is_empty() {
            return Err(InvalidEvidence);
        }
        // Reject malformed files during startup. Only Core can authenticate
        // an observation against the actual chain and verification time.
        for crl in &crls {
            CertificateList::from_der(crl).map_err(|_| InvalidEvidence)?;
        }
        for response in &ocsp {
            marty_crypto::ocsp::parse_ocsp_response(response).map_err(|_| InvalidEvidence)?;
        }
        result.0.insert(key, Material { crls, ocsp });
    }
    Ok(result)
}
