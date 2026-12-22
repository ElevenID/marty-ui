//! Private, process-local OID4VCgo issuer bridge. No network listener or
//! signing credentials are supplied to the worker.
use std::{collections::HashMap, process::Stdio, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};

use super::*;

const WORKER_PATH: &str = "/usr/local/bin/marty-oid4vcgo-issuer";
const MAX_FRAME: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerReply {
    kind: String,
    #[serde(default)]
    payload: String,
    #[serde(default)]
    signature: String,
    #[serde(default)]
    credential: String,
}

fn worker_error() -> CredentialIssuanceError {
    signing_error("OID4VCgo credential worker rejected operation")
}

async fn write_frame(
    writer: &mut (impl AsyncWriteExt + Unpin),
    value: Value,
) -> Result<(), CredentialIssuanceError> {
    let bytes = serde_json::to_vec(&value).map_err(|_| worker_error())?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(worker_error());
    }
    writer
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await
        .map_err(|_| worker_error())?;
    writer.write_all(&bytes).await.map_err(|_| worker_error())?;
    writer.flush().await.map_err(|_| worker_error())
}

async fn read_frame(
    reader: &mut (impl AsyncReadExt + Unpin),
) -> Result<WorkerReply, CredentialIssuanceError> {
    let size = reader.read_u32().await.map_err(|_| worker_error())? as usize;
    if size == 0 || size > MAX_FRAME {
        return Err(worker_error());
    }
    let mut bytes = vec![0; size];
    reader
        .read_exact(&mut bytes)
        .await
        .map_err(|_| worker_error())?;
    serde_json::from_slice(&bytes).map_err(|_| worker_error())
}

impl HttpCredentialBuilder {
    pub(super) async fn build_oid4vcgo_credential(
        &self,
        request: &CredentialBuildRequest,
        claims: HashMap<String, Value>,
        namespace: Option<&str>,
    ) -> Result<BuiltCredential, CredentialIssuanceError> {
        let algorithm = request.issuer.algorithm.as_str();
        let (kind, curve, width) = match (algorithm, namespace.is_some()) {
            ("ES256", _) => ("EC", "P-256", 32),
            ("EdDSA", false) => ("OKP", "Ed25519", 32),
            ("ES384", true) => ("EC", "P-384", 48),
            _ => return Err(worker_error()),
        };
        let managed = request.issuer.signing_service_id == "managed-openbao-transit";
        if managed != request.issuer_key_binding.is_some() {
            return Err(CredentialIssuanceError::InvalidTransactionState);
        }
        let method = verification_method(request)?;
        let issuer_key = public_issuer_jwk(request.issuer.public_jwk.clone(), method)?;
        let issuer_key = crate::credential::issuer_key_material(&issuer_key);
        if issuer_key["kty"] != kind
            || issuer_key["crv"] != curve
            || issuer_key.get("y").is_some() != (kind == "EC")
        {
            return Err(worker_error());
        }
        if request.issuer_key_binding.as_ref().is_some_and(|binding| {
            request.issuer.managed_key_version() != Some(binding.version)
                || request.issuer.signing_key_reference() != Some(binding.key_reference.as_str())
                || method != binding.verification_method_id.as_str()
                || !["kty", "crv", "x", "y"]
                    .iter()
                    .all(|field| issuer_key.get(*field) == binding.public_jwk.get(*field))
        }) {
            return Err(worker_error());
        }
        let issued_at = OffsetDateTime::now_utc().unix_timestamp();
        let expires_at = issued_at
            .checked_add(request.validity_seconds)
            .filter(|value| *value > issued_at)
            .ok_or_else(worker_error)?;
        let element_count = claims.len();
        let operation = json!({
            "format": request.response_format,
            "namespace": namespace.unwrap_or(""),
            "issuer_id": request.issuer.issuer_did,
            "verification_method_id": method,
            "credential_id": request.credential_id,
            "vct": request.credential_type,
            "subject": request.subject_did,
            "issuer_jwk": issuer_key,
            "holder_jwk": request.holder_jwk,
            "claims": claims,
            "selective_disclosure": request.selective_disclosure_claims,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "certificate_chain": request.issuer.certificate_chain,
        });
        // The same authorization and payload-bound grant are used as in the
        // native builder. A child cannot choose a key, purpose, version,
        // issuer or operation ID.
        tokio::time::timeout(Duration::from_secs(30), async {
            let mut child = Command::new(WORKER_PATH)
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .map_err(|_| worker_error())?;
            let mut input = child.stdin.take().ok_or_else(worker_error)?;
            let mut output = child.stdout.take().ok_or_else(worker_error)?;
            write_frame(&mut input, operation).await?;
            let message = read_frame(&mut output).await?;
            if message.kind != "sign"
                || !message.signature.is_empty()
                || !message.credential.is_empty()
            {
                return Err(worker_error());
            }
            let payload = URL_SAFE_NO_PAD
                .decode(&message.payload)
                .map_err(|_| worker_error())?;
            if payload.is_empty() || payload.len() > MAX_FRAME {
                return Err(worker_error());
            }
            if let Some(namespace) = namespace {
                let holder = request.holder_jwk.as_ref().ok_or_else(worker_error)?;
                let x = URL_SAFE_NO_PAD
                    .decode(holder["x"].as_str().ok_or_else(worker_error)?)
                    .map_err(|_| worker_error())?;
                let y = URL_SAFE_NO_PAD
                    .decode(holder["y"].as_str().ok_or_else(worker_error)?)
                    .map_err(|_| worker_error())?;
                let validity = marty_mdoc_status_binding::worker_mdoc_validity(
                    &payload,
                    &request.credential_type,
                    namespace,
                    method,
                    algorithm,
                    (&x, &y),
                    element_count,
                )
                .map_err(|_| worker_error())?;
                for (value, expected) in validity.iter().zip([issued_at, issued_at, expires_at]) {
                    let parsed = OffsetDateTime::parse(
                        value,
                        &time::format_description::well_known::Rfc3339,
                    )
                    .map_err(|_| worker_error())?;
                    if parsed.unix_timestamp() != expected || parsed.nanosecond() != 0 {
                        return Err(worker_error());
                    }
                }
            } else {
                let signing_input = std::str::from_utf8(&payload).map_err(|_| worker_error())?;
                let (header, claims) = signing_input.split_once('.').ok_or_else(worker_error)?;
                let decode_json = |segment| -> Result<Value, CredentialIssuanceError> {
                    let bytes = URL_SAFE_NO_PAD
                        .decode(segment)
                        .map_err(|_| worker_error())?;
                    serde_json::from_slice(&bytes).map_err(|_| worker_error())
                };
                let header = decode_json(header)?;
                let claims = decode_json(claims)?;
                let expected_confirmation = match (&request.subject_did, &request.holder_jwk) {
                    (Some(_), Some(holder)) => Some(json!({"jwk": holder})),
                    (Some(subject), None) => Some(json!({"kid": subject})),
                    (None, None) => None,
                    (None, Some(_)) => return Err(worker_error()),
                };
                if header["alg"] != algorithm
                    || header["typ"] != request.response_format
                    || header["kid"] != method
                    || claims["iss"] != request.issuer.issuer_did
                    || claims["vct"] != request.credential_type
                    || [
                        ("jti", json!(request.credential_id)),
                        ("sub", json!(request.subject_did)),
                        ("iat", json!(issued_at)),
                    ]
                    .iter()
                    .any(|(name, expected)| {
                        let selective = request
                            .selective_disclosure_claims
                            .iter()
                            .any(|claim| claim.as_str() == *name);
                        if selective || expected.is_null() {
                            claims.get(*name).is_some()
                        } else {
                            claims.get(*name) != Some(expected)
                        }
                    })
                    || claims["nbf"] != issued_at
                    || claims["exp"] != expires_at
                    || claims.get("cnf") != expected_confirmation.as_ref()
                {
                    return Err(worker_error());
                }
            }
            let signature = self.sign(request, &payload, algorithm).await?;
            let raw = if algorithm == "EdDSA" {
                signature
            } else {
                normalize_ecdsa_signature(&signature, algorithm).map_err(native_error)?
            };
            if raw.len() != 2 * width {
                return Err(worker_error());
            }
            let encoded = URL_SAFE_NO_PAD.encode(&raw);
            write_frame(
                &mut input,
                json!({"kind": "signature", "signature": encoded}),
            )
            .await?;
            input.shutdown().await.map_err(|_| worker_error())?;
            let reply = read_frame(&mut output).await?;
            if reply.kind != "credential"
                || !reply.signature.is_empty()
                || !reply.payload.is_empty()
            {
                return Err(worker_error());
            }
            if namespace.is_some() {
                let chain = request
                    .issuer
                    .certificate_chain
                    .iter()
                    .map(|certificate| {
                        base64::engine::general_purpose::STANDARD
                            .decode(certificate)
                            .or_else(|_| URL_SAFE_NO_PAD.decode(certificate))
                            .map_err(|_| worker_error())
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                marty_mdoc_status_binding::validate_worker_mdoc_credential(
                    &reply.credential,
                    &payload,
                    &raw,
                    &chain,
                )
                .map_err(|_| worker_error())?;
            } else {
                let signing_input = std::str::from_utf8(&payload).map_err(|_| worker_error())?;
                let expected_jwt = format!("{signing_input}.{encoded}");
                if !reply.credential.ends_with('~')
                    || reply.credential.split('~').next() != Some(expected_jwt.as_str())
                {
                    return Err(worker_error());
                }
            }
            // No extra protocol frames and a clean process exit are required.
            let mut extra = [0u8; 1];
            if output.read(&mut extra).await.map_err(|_| worker_error())? != 0
                || !child.wait().await.map_err(|_| worker_error())?.success()
            {
                return Err(worker_error());
            }
            Ok(BuiltCredential {
                credential_id: request.credential_id.clone(),
                credential: reply.credential,
            })
        })
        .await
        .map_err(|_| worker_error())?
    }
}
