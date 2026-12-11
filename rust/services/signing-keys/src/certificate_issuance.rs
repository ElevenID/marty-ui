//! Pure X.509 DSC assembly for an already authorized managed issuer ceremony.
//!
//! The caller owns tenant authorization, active-profile resolution, serial
//! reservation, KMS signing, and the fenced lifecycle/attachment commit. This
//! module only handles public material and verifies both signatures.

use std::time::{Duration, SystemTime};

use const_oid::{db::rfc4519::COUNTRY_NAME, ObjectIdentifier};
use der::{
    asn1::{BitString, PrintableStringRef, Utf8StringRef},
    Decode, DecodePem, Encode, EncodePem, Tag, Tagged,
};
use marty_crypto::{certificate::verify_certificate_signature, jwk::public_key_der_to_jwk};
use serde_json::Value;
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use thiserror::Error;
use x509_cert::{
    certificate::{Certificate, TbsCertificate, Version},
    ext::{
        pkix::{
            AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier,
        },
        AsExtension,
    },
    name::Name,
    request::CertReq,
    serial_number::SerialNumber,
    time::{Time, Validity},
};

pub(crate) const ECDSA_SHA256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DscCertificateError {
    #[error("DSC CSR is invalid or does not match the current managed key")]
    InvalidCsr,
    #[error("CSCA certificate is invalid or does not match the current managed key")]
    InvalidIssuer,
    #[error("DSC serial number is invalid")]
    InvalidSerial,
    #[error("DSC validity is outside the active CSCA or issuance policy")]
    InvalidValidity,
    #[error("DSC certificate encoding failed")]
    Encoding,
    #[error("KMS signature does not verify against the active CSCA")]
    InvalidSignature,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CscaCertificateError {
    #[error("CSCA serial number is invalid")]
    InvalidSerial,
    #[error("CSCA validity is outside beta policy")]
    InvalidValidity,
    #[error("CSCA certificate encoding failed")]
    Encoding,
    #[error("KMS signature does not verify against the current CSCA key")]
    InvalidSignature,
}

/// A DSC CSR whose ES256 proof of possession and current KMS key match passed.
pub struct VerifiedDscSubject {
    subject: Name,
    public_key: SubjectPublicKeyInfoOwned,
}

impl VerifiedDscSubject {
    pub fn from_csr_pem(
        csr_pem: &str,
        current_public_jwk: &Value,
    ) -> Result<Self, DscCertificateError> {
        if !is_es256_jwk(current_public_jwk) {
            return Err(DscCertificateError::InvalidCsr);
        }
        let csr = CertReq::from_pem(csr_pem).map_err(|_| DscCertificateError::InvalidCsr)?;
        if csr.algorithm.oid != ECDSA_SHA256 || csr.algorithm.parameters.is_some() {
            return Err(DscCertificateError::InvalidCsr);
        }
        let spki_der = csr
            .info
            .public_key
            .to_der()
            .map_err(|_| DscCertificateError::InvalidCsr)?;
        if !matches_current_jwk(&spki_der, current_public_jwk) {
            return Err(DscCertificateError::InvalidCsr);
        }
        let info_der = csr
            .info
            .to_der()
            .map_err(|_| DscCertificateError::InvalidCsr)?;
        let signature = csr
            .signature
            .as_bytes()
            .ok_or(DscCertificateError::InvalidCsr)?;
        if !der_ecdsa_signature(signature) {
            return Err(DscCertificateError::InvalidCsr);
        }
        if !marty_crypto::ecdsa::verify_p256_sha256(&spki_der, &info_der, signature)
            .map_err(|_| DscCertificateError::InvalidCsr)?
        {
            return Err(DscCertificateError::InvalidCsr);
        }
        Ok(Self {
            subject: csr.info.subject,
            public_key: csr.info.public_key,
        })
    }

    pub fn country(&self) -> Option<String> {
        country_from_name(&self.subject)
    }
}

/// Read an X.509 subject country without parsing its display representation.
pub fn certificate_country(certificate_pem: &str) -> Option<String> {
    let certificate = Certificate::from_pem(certificate_pem).ok()?;
    country_from_name(&certificate.tbs_certificate.subject)
}

pub(crate) fn country_from_name(name: &Name) -> Option<String> {
    let mut country = None;
    for rdn in &name.0 {
        for attribute in rdn.0.iter() {
            if attribute.oid != COUNTRY_NAME {
                continue;
            }
            let value = attribute
                .value
                .decode_as::<PrintableStringRef>()
                .ok()
                .map(|value| value.as_str().to_owned())
                .or_else(|| {
                    attribute
                        .value
                        .decode_as::<Utf8StringRef>()
                        .ok()
                        .map(|value| value.as_str().to_owned())
                })?;
            if value.len() != 2
                || !value.bytes().all(|byte| byte.is_ascii_uppercase())
                || country.replace(value).is_some()
            {
                return None;
            }
        }
    }
    country
}

fn matches_current_jwk(spki_der: &[u8], expected: &Value) -> bool {
    public_key_der_to_jwk(spki_der)
        .ok()
        .and_then(|jwk| serde_json::to_value(jwk).ok())
        .is_some_and(|actual| crate::documents::same_public_jwk(&actual, expected))
}

fn is_es256_jwk(jwk: &Value) -> bool {
    jwk.get("kty").and_then(Value::as_str) == Some("EC")
        && jwk.get("crv").and_then(Value::as_str) == Some("P-256")
}

fn der_ecdsa_signature(signature: &[u8]) -> bool {
    der::asn1::Any::from_der(signature).is_ok_and(|value| value.tag() == Tag::Sequence)
}

fn subject_key_identifier(
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<SubjectKeyIdentifier, der::Error> {
    let spki_der = spki.to_der()?;
    SubjectKeyIdentifier::try_from(SubjectPublicKeyInfoRef::from_der(&spki_der)?)
}

/// Prepared DER TBS certificate. No signing credential or key locator is held.
pub struct PreparedDscCertificate {
    tbs: TbsCertificate,
    tbs_der: Vec<u8>,
    issuer_der: Vec<u8>,
}

/// A self-issued CA certificate whose only signing input is public DER TBS.
pub struct PreparedCscaCertificate {
    tbs: TbsCertificate,
    tbs_der: Vec<u8>,
}

impl PreparedCscaCertificate {
    pub fn signing_bytes(&self) -> &[u8] {
        &self.tbs_der
    }

    pub fn metadata(&self) -> Result<DscCertificateMetadata, CscaCertificateError> {
        certificate_metadata(&self.tbs).map_err(|_| CscaCertificateError::Encoding)
    }

    pub fn finish(self, signature_der: &[u8]) -> Result<String, CscaCertificateError> {
        if !der_ecdsa_signature(signature_der) {
            return Err(CscaCertificateError::InvalidSignature);
        }
        let certificate = Certificate {
            tbs_certificate: self.tbs,
            signature_algorithm: AlgorithmIdentifierOwned {
                oid: ECDSA_SHA256,
                parameters: None,
            },
            signature: BitString::from_bytes(signature_der)
                .map_err(|_| CscaCertificateError::Encoding)?,
        };
        let der = certificate
            .to_der()
            .map_err(|_| CscaCertificateError::Encoding)?;
        if !verify_certificate_signature(&der, &der)
            .map_err(|_| CscaCertificateError::InvalidSignature)?
        {
            return Err(CscaCertificateError::InvalidSignature);
        }
        certificate
            .to_pem(der::pem::LineEnding::LF)
            .map_err(|_| CscaCertificateError::Encoding)
    }
}

pub fn prepare_csca(
    subject: &VerifiedDscSubject,
    serial_bytes: &[u8],
    validity_days: u16,
    now: SystemTime,
) -> Result<PreparedCscaCertificate, CscaCertificateError> {
    if !(1..=3650).contains(&validity_days) {
        return Err(CscaCertificateError::InvalidValidity);
    }
    let serial =
        SerialNumber::new(serial_bytes).map_err(|_| CscaCertificateError::InvalidSerial)?;
    if serial_bytes.is_empty() || !serial_bytes.iter().any(|byte| *byte != 0) {
        return Err(CscaCertificateError::InvalidSerial);
    }
    let end = now
        .checked_add(Duration::from_secs(u64::from(validity_days) * 24 * 60 * 60))
        .ok_or(CscaCertificateError::InvalidValidity)?;
    let validity = Validity {
        not_before: Time::try_from(now).map_err(|_| CscaCertificateError::InvalidValidity)?,
        not_after: Time::try_from(end).map_err(|_| CscaCertificateError::InvalidValidity)?,
    };
    let subject_identifier =
        subject_key_identifier(&subject.public_key).map_err(|_| CscaCertificateError::Encoding)?;
    let key_identifier = subject_identifier
        .clone()
        .to_extension(&subject.subject, &[])
        .map_err(|_| CscaCertificateError::Encoding)?;
    let authority_identifier = AuthorityKeyIdentifier {
        key_identifier: Some(subject_identifier.0),
        ..Default::default()
    }
    .to_extension(&subject.subject, std::slice::from_ref(&key_identifier))
    .map_err(|_| CscaCertificateError::Encoding)?;
    let constraints = BasicConstraints {
        ca: true,
        path_len_constraint: Some(0),
    }
    .to_extension(
        &subject.subject,
        &[key_identifier.clone(), authority_identifier.clone()],
    )
    .map_err(|_| CscaCertificateError::Encoding)?;
    let usage = KeyUsage(KeyUsages::KeyCertSign.into())
        .to_extension(
            &subject.subject,
            &[
                key_identifier.clone(),
                authority_identifier.clone(),
                constraints.clone(),
            ],
        )
        .map_err(|_| CscaCertificateError::Encoding)?;
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: serial,
        signature: AlgorithmIdentifierOwned {
            oid: ECDSA_SHA256,
            parameters: None,
        },
        issuer: subject.subject.clone(),
        validity,
        subject: subject.subject.clone(),
        subject_public_key_info: subject.public_key.clone(),
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(vec![
            key_identifier,
            authority_identifier,
            constraints,
            usage,
        ]),
    };
    let tbs_der = tbs.to_der().map_err(|_| CscaCertificateError::Encoding)?;
    Ok(PreparedCscaCertificate { tbs, tbs_der })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DscCertificateMetadata {
    pub serial_hex: String,
    pub not_before: String,
    pub not_after: String,
}

impl PreparedDscCertificate {
    pub fn signing_bytes(&self) -> &[u8] {
        &self.tbs_der
    }

    pub fn metadata(&self) -> Result<DscCertificateMetadata, DscCertificateError> {
        certificate_metadata(&self.tbs)
    }
}

fn certificate_metadata(
    tbs: &TbsCertificate,
) -> Result<DscCertificateMetadata, DscCertificateError> {
    let timestamp = |time: Time| {
        i64::try_from(time.to_unix_duration().as_secs())
            .ok()
            .and_then(|seconds| marty_service_contracts::utc_timestamp::from_unix_parts(seconds, 0))
            .map(|time| marty_service_contracts::utc_timestamp::format_seconds(time, true))
            .ok_or(DscCertificateError::Encoding)
    };
    Ok(DscCertificateMetadata {
        serial_hex: tbs
            .serial_number
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        not_before: timestamp(tbs.validity.not_before)?,
        not_after: timestamp(tbs.validity.not_after)?,
    })
}

impl PreparedDscCertificate {
    /// Accept only a DER ECDSA signature over exactly `signing_bytes()`.
    pub fn finish(self, signature_der: &[u8]) -> Result<String, DscCertificateError> {
        if !der_ecdsa_signature(signature_der) {
            return Err(DscCertificateError::InvalidSignature);
        }
        let algorithm = AlgorithmIdentifierOwned {
            oid: ECDSA_SHA256,
            parameters: None,
        };
        let certificate = Certificate {
            tbs_certificate: self.tbs,
            signature_algorithm: algorithm,
            signature: BitString::from_bytes(signature_der)
                .map_err(|_| DscCertificateError::Encoding)?,
        };
        let certificate_der = certificate
            .to_der()
            .map_err(|_| DscCertificateError::Encoding)?;
        if !verify_certificate_signature(&certificate_der, &self.issuer_der)
            .map_err(|_| DscCertificateError::InvalidSignature)?
        {
            return Err(DscCertificateError::InvalidSignature);
        }
        certificate
            .to_pem(der::pem::LineEnding::LF)
            .map_err(|_| DscCertificateError::Encoding)
    }
}

/// Validate public DSC/CSCA material and prepare an ES256 leaf certificate.
/// `now` is explicit so the caller can use one clock across policy and commit.
#[allow(clippy::too_many_arguments)]
pub fn prepare_dsc(
    subject: &VerifiedDscSubject,
    issuer_certificate_pem: &str,
    issuer_chain_pem: &str,
    current_issuer_public_jwk: &Value,
    serial_bytes: &[u8],
    validity_days: u8,
    now: SystemTime,
) -> Result<PreparedDscCertificate, DscCertificateError> {
    if !(1..=90).contains(&validity_days) {
        return Err(DscCertificateError::InvalidValidity);
    }
    let not_before = now;
    let not_after = now
        .checked_add(Duration::from_secs(u64::from(validity_days) * 24 * 60 * 60))
        .ok_or(DscCertificateError::InvalidValidity)?;
    let issuer = Certificate::from_pem(issuer_certificate_pem)
        .map_err(|_| DscCertificateError::InvalidIssuer)?;
    let issuer_der = issuer
        .to_der()
        .map_err(|_| DscCertificateError::InvalidIssuer)?;
    let issuer_tbs = &issuer.tbs_certificate;
    if !is_es256_jwk(current_issuer_public_jwk)
        || issuer_tbs.signature.oid != ECDSA_SHA256
        || issuer_tbs.signature.parameters.is_some()
        || issuer.signature_algorithm.oid != ECDSA_SHA256
        || issuer.signature_algorithm.parameters.is_some()
        || !matches_current_jwk(
            &issuer_tbs
                .subject_public_key_info
                .to_der()
                .map_err(|_| DscCertificateError::InvalidIssuer)?,
            current_issuer_public_jwk,
        )
    {
        return Err(DscCertificateError::InvalidIssuer);
    }
    if subject.public_key == issuer_tbs.subject_public_key_info {
        return Err(DscCertificateError::InvalidIssuer);
    }
    let issuer_key_identifier = issuer_tbs
        .get::<SubjectKeyIdentifier>()
        .map_err(|_| DscCertificateError::InvalidIssuer)?
        .map(|(_, identifier)| identifier.0)
        .ok_or(DscCertificateError::InvalidIssuer)?;
    verify_issuer_chain(
        &issuer,
        &issuer_der,
        issuer_chain_pem,
        not_before,
        not_after,
    )?;
    let constraints = issuer_tbs
        .get::<BasicConstraints>()
        .map_err(|_| DscCertificateError::InvalidIssuer)?;
    if !matches!(constraints, Some((true, BasicConstraints { ca: true, .. })))
        || !ca_key_usage_allows_signing(issuer_tbs)?
    {
        return Err(DscCertificateError::InvalidIssuer);
    }
    let serial = SerialNumber::new(serial_bytes).map_err(|_| DscCertificateError::InvalidSerial)?;
    if !serial_bytes.iter().any(|byte| *byte != 0) {
        return Err(DscCertificateError::InvalidSerial);
    }
    let issuer_validity = issuer_tbs.validity;
    let not_before_unix = not_before
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| DscCertificateError::InvalidValidity)?;
    let not_after_unix = not_after
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| DscCertificateError::InvalidValidity)?;
    let now_unix = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| DscCertificateError::InvalidValidity)?;
    if now_unix < issuer_validity.not_before.to_unix_duration()
        || now_unix >= issuer_validity.not_after.to_unix_duration()
        || not_before_unix < issuer_validity.not_before.to_unix_duration()
        || not_after_unix > issuer_validity.not_after.to_unix_duration()
        || not_after_unix <= now_unix
    {
        return Err(DscCertificateError::InvalidValidity);
    }
    let validity = Validity {
        not_before: Time::try_from(not_before).map_err(|_| DscCertificateError::InvalidValidity)?,
        not_after: Time::try_from(not_after).map_err(|_| DscCertificateError::InvalidValidity)?,
    };
    let subject_key_identifier = subject_key_identifier(&subject.public_key)
        .map_err(|_| DscCertificateError::Encoding)?
        .to_extension(&subject.subject, &[])
        .map_err(|_| DscCertificateError::Encoding)?;
    let authority_key_identifier = AuthorityKeyIdentifier {
        key_identifier: Some(issuer_key_identifier),
        ..Default::default()
    }
    .to_extension(
        &subject.subject,
        std::slice::from_ref(&subject_key_identifier),
    )
    .map_err(|_| DscCertificateError::Encoding)?;
    let constraints = BasicConstraints {
        ca: false,
        path_len_constraint: None,
    }
    .to_extension(
        &subject.subject,
        &[
            subject_key_identifier.clone(),
            authority_key_identifier.clone(),
        ],
    )
    .map_err(|_| DscCertificateError::Encoding)?;
    let usage = KeyUsage(KeyUsages::DigitalSignature.into())
        .to_extension(
            &subject.subject,
            &[
                subject_key_identifier.clone(),
                authority_key_identifier.clone(),
                constraints.clone(),
            ],
        )
        .map_err(|_| DscCertificateError::Encoding)?;
    let extensions = vec![
        subject_key_identifier,
        authority_key_identifier,
        constraints,
        usage,
    ];
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: serial,
        signature: AlgorithmIdentifierOwned {
            oid: ECDSA_SHA256,
            parameters: None,
        },
        issuer: issuer_tbs.subject.clone(),
        validity,
        subject: subject.subject.clone(),
        subject_public_key_info: subject.public_key.clone(),
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let tbs_der = tbs.to_der().map_err(|_| DscCertificateError::Encoding)?;
    Ok(PreparedDscCertificate {
        tbs,
        tbs_der,
        issuer_der,
    })
}

/// Governed MDOC authority assembly reuses the existing bounded managed-key CA
/// constructor. Its profile and public publication metadata are server-owned.
pub fn prepare_mdoc_iaca(
    subject: &VerifiedDscSubject,
    serial_bytes: &[u8],
    validity_days: u16,
    now: SystemTime,
    metadata: &marty_signing_grant::certificate_profile::MdocCertificateMetadata,
) -> Result<PreparedCscaCertificate, CscaCertificateError> {
    let mut prepared = prepare_csca(subject, serial_bytes, validity_days, now)?;
    crate::mdoc_certificate::apply_profile(
        &mut prepared.tbs,
        marty_signing_grant::certificate_profile::ManagedCertificateProfile::MdocIaca,
        metadata,
    )
    .map_err(|_| CscaCertificateError::Encoding)?;
    prepared.tbs_der = prepared
        .tbs
        .to_der()
        .map_err(|_| CscaCertificateError::Encoding)?;
    Ok(prepared)
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_mdoc_dsc(
    subject: &VerifiedDscSubject,
    issuer_certificate_pem: &str,
    issuer_chain_pem: &str,
    current_issuer_public_jwk: &Value,
    serial_bytes: &[u8],
    validity_days: u8,
    now: SystemTime,
    metadata: &marty_signing_grant::certificate_profile::MdocCertificateMetadata,
) -> Result<PreparedDscCertificate, DscCertificateError> {
    let issuer = Certificate::from_pem(issuer_certificate_pem)
        .map_err(|_| DscCertificateError::InvalidIssuer)?;
    crate::mdoc_certificate::validate_profile(
        &issuer.tbs_certificate,
        marty_signing_grant::certificate_profile::ManagedCertificateProfile::MdocIaca,
        Some(metadata),
    )
    .map_err(|_| DscCertificateError::InvalidIssuer)?;
    let mut prepared = prepare_dsc(
        subject,
        issuer_certificate_pem,
        issuer_chain_pem,
        current_issuer_public_jwk,
        serial_bytes,
        validity_days,
        now,
    )?;
    crate::mdoc_certificate::apply_profile(
        &mut prepared.tbs,
        marty_signing_grant::certificate_profile::ManagedCertificateProfile::MdocDocumentSigner,
        metadata,
    )
    .map_err(|_| DscCertificateError::Encoding)?;
    prepared.tbs_der = prepared
        .tbs
        .to_der()
        .map_err(|_| DscCertificateError::Encoding)?;
    Ok(prepared)
}

fn verify_issuer_chain(
    leaf: &Certificate,
    leaf_der: &[u8],
    chain_pem: &str,
    not_before: SystemTime,
    not_after: SystemTime,
) -> Result<(), DscCertificateError> {
    if chain_pem.contains("PRIVATE KEY-----") {
        return Err(DscCertificateError::InvalidIssuer);
    }
    let pattern = regex::Regex::new(r"(?s)-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----")
        .expect("static PEM pattern");
    let links = pattern.find_iter(chain_pem).collect::<Vec<_>>();
    if !pattern.replace_all(chain_pem, "").trim().is_empty() {
        return Err(DscCertificateError::InvalidIssuer);
    }
    let mut child = leaf.clone();
    let mut child_der = leaf_der.to_vec();
    let mut subordinate_cas =
        usize::from(leaf.tbs_certificate.subject != leaf.tbs_certificate.issuer);
    for link in links {
        let parent =
            Certificate::from_pem(link.as_str()).map_err(|_| DscCertificateError::InvalidIssuer)?;
        let parent_der = parent
            .to_der()
            .map_err(|_| DscCertificateError::InvalidIssuer)?;
        if child.tbs_certificate.issuer != parent.tbs_certificate.subject
            || !valid_chain_parent(&parent, not_before, not_after, subordinate_cas)?
            || !verify_certificate_signature(&child_der, &parent_der)
                .map_err(|_| DscCertificateError::InvalidIssuer)?
        {
            return Err(DscCertificateError::InvalidIssuer);
        }
        child = parent;
        child_der = parent_der;
        if child.tbs_certificate.subject != child.tbs_certificate.issuer {
            subordinate_cas += 1;
        }
    }
    if child.tbs_certificate.subject == child.tbs_certificate.issuer {
        if !verify_certificate_signature(&child_der, &child_der)
            .map_err(|_| DscCertificateError::InvalidIssuer)?
        {
            return Err(DscCertificateError::InvalidIssuer);
        }
    } else if chain_pem.trim().is_empty() {
        return Err(DscCertificateError::InvalidIssuer);
    }
    Ok(())
}

fn valid_chain_parent(
    issuer: &Certificate,
    not_before: SystemTime,
    not_after: SystemTime,
    subordinate_cas: usize,
) -> Result<bool, DscCertificateError> {
    let tbs = &issuer.tbs_certificate;
    let constraints = tbs
        .get::<BasicConstraints>()
        .map_err(|_| DscCertificateError::InvalidIssuer)?;
    let start = not_before
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| DscCertificateError::InvalidIssuer)?;
    let end = not_after
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| DscCertificateError::InvalidIssuer)?;
    Ok(matches!(
        constraints,
        Some((true, BasicConstraints { ca: true, path_len_constraint, .. }))
            if path_len_constraint.is_none_or(|limit| subordinate_cas <= usize::from(limit))
    ) && ca_key_usage_allows_signing(tbs)?
        && start >= tbs.validity.not_before.to_unix_duration()
        && end <= tbs.validity.not_after.to_unix_duration())
}

fn ca_key_usage_allows_signing(tbs: &TbsCertificate) -> Result<bool, DscCertificateError> {
    let usage = tbs
        .get::<KeyUsage>()
        .map_err(|_| DscCertificateError::InvalidIssuer)?;
    Ok(usage.is_some_and(|(_, usage)| usage.key_cert_sign()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use const_oid::AssociatedOid;
    use der::EncodePem;
    use std::str::FromStr;

    // These public vectors were issued by a disposable OpenBao PKI instance.
    // Its private keys never entered the test process or this repository.
    const DSC_CSR: &str = include_str!("../tests/fixtures/public_certificates/dsc.csr.pem");
    const ROOT_CA: &str = include_str!("../tests/fixtures/public_certificates/root-ca.pem");
    const INTERMEDIATE_CA: &str =
        include_str!("../tests/fixtures/public_certificates/intermediate-ca.pem");
    const SHORT_CA: &str = include_str!("../tests/fixtures/public_certificates/short-ca.pem");

    fn jwk_for_spki(spki: &SubjectPublicKeyInfoOwned) -> Value {
        serde_json::to_value(public_key_der_to_jwk(&spki.to_der().unwrap()).unwrap()).unwrap()
    }

    #[test]
    fn mdoc_profiles_encode_explicit_purposes_without_changing_passport_der() {
        use marty_signing_grant::certificate_profile::{
            ManagedCertificateProfile as P, MdocCertificateMetadata,
        };
        use x509_cert::ext::pkix::ExtendedKeyUsage;
        let metadata = MdocCertificateMetadata {
            issuer_contact_uri: "https://authority.example/contact".into(),
            crl_distribution_uri: "https://authority.example/mdoc.crl".into(),
        };
        let (subject, issuer_jwk, issuer_pem) = fixture();
        let now = SystemTime::now();
        let legacy = prepare_csca(&subject, &[1], 365, now).unwrap();
        let authority = prepare_mdoc_iaca(&subject, &[1], 365, now, &metadata).unwrap();
        assert!(legacy.tbs.get::<ExtendedKeyUsage>().unwrap().is_none());
        assert!(!legacy.tbs.get::<KeyUsage>().unwrap().unwrap().1.crl_sign());
        assert!(authority
            .tbs
            .get::<KeyUsage>()
            .unwrap()
            .unwrap()
            .1
            .crl_sign());
        crate::mdoc_certificate::validate_profile(&authority.tbs, P::MdocIaca, Some(&metadata))
            .unwrap();
        assert!(crate::mdoc_certificate::validate_profile(
            &authority.tbs,
            P::MdocDocumentSigner,
            Some(&metadata)
        )
        .is_err());
        // Reuse existing public PKI vectors for TBS/profile checks. This does not
        // pretend that their ICAO signature authenticates a changed mdoc TBS.
        let mut signer = prepare_dsc(&subject, &issuer_pem, "", &issuer_jwk, &[2], 1, now).unwrap();
        crate::mdoc_certificate::apply_profile(&mut signer.tbs, P::MdocDocumentSigner, &metadata)
            .unwrap();
        let (critical, eku) = signer.tbs.get::<ExtendedKeyUsage>().unwrap().unwrap();
        assert!(critical);
        assert_eq!(eku.0, vec![crate::mdoc_certificate::MDL_DOCUMENT_SIGNER]);
        for oid in [KeyUsage::OID, ExtendedKeyUsage::OID] {
            let mut wrong = signer.tbs.clone();
            wrong
                .extensions
                .as_mut()
                .unwrap()
                .iter_mut()
                .find(|e| e.extn_id == oid)
                .unwrap()
                .critical = false;
            assert!(crate::mdoc_certificate::validate_profile(
                &wrong,
                P::MdocDocumentSigner,
                Some(&metadata)
            )
            .is_err());
        }
        let mut duplicate = signer.tbs.clone();
        duplicate.extensions.as_mut().unwrap().push(
            signer
                .tbs
                .extensions
                .as_ref()
                .unwrap()
                .iter()
                .find(|e| e.extn_id == ExtendedKeyUsage::OID)
                .unwrap()
                .clone(),
        );
        assert!(crate::mdoc_certificate::validate_profile(
            &duplicate,
            P::MdocDocumentSigner,
            Some(&metadata)
        )
        .is_err());
        let mut changed = metadata.clone();
        changed.crl_distribution_uri = "https://other.example/mdoc.crl".into();
        assert!(crate::mdoc_certificate::validate_profile(
            &signer.tbs,
            P::MdocDocumentSigner,
            Some(&changed)
        )
        .is_err());
        assert!(prepare_mdoc_dsc(
            &subject,
            &issuer_pem,
            "",
            &issuer_jwk,
            &[2],
            1,
            now,
            &metadata
        )
        .is_err());
        let mut changed_certificate = Certificate::from_pem(&issuer_pem).unwrap();
        changed_certificate.tbs_certificate = authority.tbs.clone();
        let changed_certificate = changed_certificate
            .to_pem(der::pem::LineEnding::LF)
            .unwrap();
        assert!(crate::mdoc_certificate::validate_attachment(
            &changed_certificate,
            "",
            P::MdocIaca
        )
        .is_err());
        assert!(crate::mdoc_certificate::validate_attachment(
            &issuer_pem,
            "",
            P::MdocDocumentSigner
        )
        .is_err());
        assert!(crate::mdoc_certificate::validate_attachment(
            &issuer_pem,
            "PRIVATE KEY",
            P::MdocIaca
        )
        .is_err());
        assert!(authority.finish(&[0; 64]).is_err());
    }

    #[test]
    fn country_reader_uses_x509_attributes_and_rejects_ambiguous_country() {
        let name = Name::from_str("C=US,O=Disposable,CN=DSC").unwrap();
        assert_eq!(country_from_name(&name).as_deref(), Some("US"));
        let duplicate = Name::from_str("C=US,C=GB,O=Disposable,CN=DSC").unwrap();
        assert_eq!(country_from_name(&duplicate), None);
        let missing = Name::from_str("O=Disposable,CN=DSC").unwrap();
        assert_eq!(country_from_name(&missing), None);
    }

    #[test]
    fn csr_proof_and_current_subject_key_are_required() {
        let mut csr = CertReq::from_pem(DSC_CSR).unwrap();
        let public = jwk_for_spki(&csr.info.public_key);
        let pem = csr.to_pem(der::pem::LineEnding::LF).unwrap();
        let mut wrong = public.clone();
        wrong["x"] = Value::String("wrong".into());
        assert!(matches!(
            VerifiedDscSubject::from_csr_pem(&pem, &wrong),
            Err(DscCertificateError::InvalidCsr)
        ));
        csr.signature = BitString::from_bytes(&[0u8; 64]).unwrap();
        let forged = csr.to_pem(der::pem::LineEnding::LF).unwrap();
        assert!(matches!(
            VerifiedDscSubject::from_csr_pem(&forged, &public),
            Err(DscCertificateError::InvalidCsr)
        ));
    }

    fn fixture() -> (VerifiedDscSubject, Value, String) {
        let csr = CertReq::from_pem(DSC_CSR).unwrap();
        let subject_jwk = jwk_for_spki(&csr.info.public_key);
        let subject = VerifiedDscSubject::from_csr_pem(DSC_CSR, &subject_jwk).unwrap();
        let csca = Certificate::from_pem(ROOT_CA).unwrap();
        let csca_jwk = jwk_for_spki(&csca.tbs_certificate.subject_public_key_info);
        (subject, csca_jwk, ROOT_CA.to_string())
    }

    #[test]
    fn prepares_bounded_dsc_with_public_material_and_rejects_bad_signature() {
        let (subject, csca_jwk, csca_pem) = fixture();
        assert_eq!(certificate_country(&csca_pem).as_deref(), Some("US"));
        let now = SystemTime::now();
        let prepared = prepare_dsc(&subject, &csca_pem, "", &csca_jwk, &[1], 29, now).unwrap();
        let issuer = Certificate::from_pem(&csca_pem).unwrap();
        let (_, issuer_identifier) = issuer
            .tbs_certificate
            .get::<SubjectKeyIdentifier>()
            .unwrap()
            .unwrap();
        let (_, authority_identifier) = prepared
            .tbs
            .get::<AuthorityKeyIdentifier>()
            .unwrap()
            .unwrap();
        assert_eq!(
            authority_identifier.key_identifier,
            Some(issuer_identifier.0)
        );
        let (_, leaf_identifier) = prepared.tbs.get::<SubjectKeyIdentifier>().unwrap().unwrap();
        assert_eq!(
            leaf_identifier,
            subject_key_identifier(&subject.public_key).unwrap()
        );
        assert!(!prepared.signing_bytes().is_empty());
        let metadata = prepared.metadata().unwrap();
        assert_eq!(metadata.serial_hex, "01");
        let start = marty_service_contracts::utc_timestamp::parse(&metadata.not_before).unwrap();
        let end = marty_service_contracts::utc_timestamp::parse(&metadata.not_after).unwrap();
        assert_eq!(end - start, time::Duration::days(29));
        assert!(matches!(
            prepared.finish(&[0u8; 64]),
            Err(DscCertificateError::InvalidSignature)
        ));
        assert!(matches!(
            prepare_dsc(&subject, &csca_pem, "", &csca_jwk, &[0], 29, now),
            Err(DscCertificateError::InvalidSerial)
        ));
        assert!(matches!(
            prepare_dsc(&subject, &csca_pem, "", &csca_jwk, &[1], 0, now),
            Err(DscCertificateError::InvalidValidity)
        ));
        assert!(matches!(
            prepare_dsc(&subject, &csca_pem, "", &csca_jwk, &[1], 91, now),
            Err(DscCertificateError::InvalidValidity)
        ));
        assert!(prepare_dsc(&subject, &csca_pem, "", &csca_jwk, &[1], 90, now).is_ok());
        assert!(matches!(
            prepare_dsc(&subject, &csca_pem, "", &csca_jwk, &[0xff; 20], 29, now),
            Err(DscCertificateError::InvalidSerial)
        ));
        let short = Certificate::from_pem(SHORT_CA).unwrap();
        let short_pem = SHORT_CA.to_string();
        let short_jwk = jwk_for_spki(&short.tbs_certificate.subject_public_key_info);
        let short_now = SystemTime::UNIX_EPOCH
            + short.tbs_certificate.validity.not_before.to_unix_duration()
            + Duration::from_secs(60);
        assert!(matches!(
            prepare_dsc(&subject, &short_pem, "", &short_jwk, &[1], 2, short_now),
            Err(DscCertificateError::InvalidValidity)
        ));
    }

    #[test]
    fn prepares_self_signed_csca_with_critical_ca_and_signing_usage() {
        let (subject, _, _) = fixture();
        let now = SystemTime::now();
        let prepared = prepare_csca(&subject, &[1; 16], 365, now).unwrap();
        let (_, subject_identifier) = prepared.tbs.get::<SubjectKeyIdentifier>().unwrap().unwrap();
        let (_, authority_identifier) = prepared
            .tbs
            .get::<AuthorityKeyIdentifier>()
            .unwrap()
            .unwrap();
        assert_eq!(
            subject_identifier,
            subject_key_identifier(&subject.public_key).unwrap()
        );
        assert_eq!(
            authority_identifier.key_identifier,
            Some(subject_identifier.0)
        );
        assert!(!prepared.signing_bytes().is_empty());
        assert_eq!(prepared.tbs.version, Version::V3);
        assert_eq!(prepared.tbs.subject, prepared.tbs.issuer);
        let (critical, constraints) = prepared.tbs.get::<BasicConstraints>().unwrap().unwrap();
        assert!(critical);
        assert!(constraints.ca);
        assert_eq!(constraints.path_len_constraint, Some(0));
        let (_, usage) = prepared.tbs.get::<KeyUsage>().unwrap().unwrap();
        assert!(usage.key_cert_sign());
        assert_eq!(prepared.metadata().unwrap().serial_hex.len(), 32);
        assert!(matches!(
            prepared.finish(&[0u8; 64]),
            Err(CscaCertificateError::InvalidSignature)
        ));
        assert!(matches!(
            prepare_csca(&subject, &[0], 365, now),
            Err(CscaCertificateError::InvalidSerial)
        ));
        assert!(matches!(
            prepare_csca(&subject, &[0xff; 20], 365, now),
            Err(CscaCertificateError::InvalidSerial)
        ));
        for days in [0, 3651] {
            assert!(matches!(
                prepare_csca(&subject, &[1], days, now),
                Err(CscaCertificateError::InvalidValidity)
            ));
        }
    }

    #[test]
    fn rejects_wrong_csca_key_and_untrusted_or_malformed_chain() {
        let (subject, csca_jwk, csca_pem) = fixture();
        let now = SystemTime::now();
        let mut wrong = csca_jwk.clone();
        wrong["x"] = Value::String("wrong".into());
        assert!(matches!(
            prepare_dsc(&subject, &csca_pem, "", &wrong, &[1], 29, now),
            Err(DscCertificateError::InvalidIssuer)
        ));
        assert!(matches!(
            prepare_dsc(
                &subject,
                &csca_pem,
                "-----BEGIN PRIVATE KEY-----",
                &csca_jwk,
                &[1],
                29,
                now
            ),
            Err(DscCertificateError::InvalidIssuer)
        ));
        assert!(matches!(
            prepare_dsc(&subject, &csca_pem, "invalid", &csca_jwk, &[1], 29, now),
            Err(DscCertificateError::InvalidIssuer)
        ));
    }

    #[test]
    fn accepts_enrolled_non_self_issued_csca_chain() {
        let (subject, _, _) = fixture();
        let child = Certificate::from_pem(INTERMEDIATE_CA).unwrap();
        let child_jwk = jwk_for_spki(&child.tbs_certificate.subject_public_key_info);
        let now = SystemTime::now();
        let prepared = prepare_dsc(
            &subject,
            INTERMEDIATE_CA,
            ROOT_CA,
            &child_jwk,
            &[2],
            29,
            now,
        );
        assert!(prepared.is_ok(), "{:?}", prepared.err());
        assert!(matches!(
            prepare_dsc(&subject, INTERMEDIATE_CA, "", &child_jwk, &[2], 29, now),
            Err(DscCertificateError::InvalidIssuer)
        ));
    }

    #[test]
    fn rejects_expired_chain_parent() {
        let short = Certificate::from_pem(SHORT_CA).unwrap();
        let now = SystemTime::UNIX_EPOCH
            + short.tbs_certificate.validity.not_before.to_unix_duration()
            + Duration::from_secs(60);
        assert!(valid_chain_parent(&short, now, now + Duration::from_secs(60), 0).unwrap());
        let after_expiry = now + Duration::from_secs(2 * 24 * 60 * 60);
        assert!(!valid_chain_parent(&short, after_expiry, after_expiry, 0).unwrap());
    }

    #[test]
    fn rejects_intermediate_without_key_cert_sign_usage() {
        let mut intermediate = Certificate::from_pem(INTERMEDIATE_CA).unwrap();
        let now = SystemTime::now();
        let end = now + Duration::from_secs(24 * 60 * 60);
        assert!(valid_chain_parent(&intermediate, now, end, 0).unwrap());
        let constraints = BasicConstraints {
            ca: true,
            path_len_constraint: Some(0),
        }
        .to_extension(&intermediate.tbs_certificate.subject, &[])
        .unwrap();
        let wrong_usage = KeyUsage(KeyUsages::DigitalSignature.into())
            .to_extension(
                &intermediate.tbs_certificate.subject,
                std::slice::from_ref(&constraints),
            )
            .unwrap();
        intermediate.tbs_certificate.extensions = Some(vec![constraints, wrong_usage]);
        assert!(!valid_chain_parent(&intermediate, now, end, 0).unwrap());
    }

    #[test]
    fn accepts_noncritical_key_cert_sign_usage_for_enrolled_csca_and_parent() {
        let mut root = Certificate::from_pem(ROOT_CA).unwrap();
        let constraints = BasicConstraints {
            ca: true,
            path_len_constraint: None,
        }
        .to_extension(&root.tbs_certificate.subject, &[])
        .unwrap();
        let mut usage = KeyUsage(KeyUsages::KeyCertSign.into())
            .to_extension(
                &root.tbs_certificate.subject,
                std::slice::from_ref(&constraints),
            )
            .unwrap();
        usage.critical = false;
        root.tbs_certificate.extensions = Some(vec![constraints, usage]);
        let now = SystemTime::now();
        let end = now + Duration::from_secs(24 * 60 * 60);
        assert!(ca_key_usage_allows_signing(&root.tbs_certificate).unwrap());
        assert!(valid_chain_parent(&root, now, end, 1).unwrap());
    }

    #[test]
    fn rejects_path_length_zero_ca_with_subordinate_ca() {
        let intermediate = Certificate::from_pem(INTERMEDIATE_CA).unwrap();
        let now = SystemTime::now();
        let end = now + Duration::from_secs(24 * 60 * 60);
        assert!(valid_chain_parent(&intermediate, now, end, 0).unwrap());
        assert!(!valid_chain_parent(&intermediate, now, end, 1).unwrap());

        // The same restriction applies when the enrolled CSCA is directly
        // below a root with a zero path-length constraint.
        let mut root = Certificate::from_pem(ROOT_CA).unwrap();
        let constraints = BasicConstraints {
            ca: true,
            path_len_constraint: Some(0),
        }
        .to_extension(&root.tbs_certificate.subject, &[])
        .unwrap();
        let usage = KeyUsage(KeyUsages::KeyCertSign.into())
            .to_extension(
                &root.tbs_certificate.subject,
                std::slice::from_ref(&constraints),
            )
            .unwrap();
        root.tbs_certificate.extensions = Some(vec![constraints, usage]);
        assert!(valid_chain_parent(&root, now, end, 0).unwrap());
        assert!(!valid_chain_parent(&root, now, end, 1).unwrap());
    }
}
