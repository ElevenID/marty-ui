//! Private proof verification using the packaged, credential-free OID4VCgo worker.
use std::{process::Stdio, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};

use crate::{PresentationVerificationError, ResolvedIssuerKey};

const WORKER_PATH: &str = "/usr/local/bin/marty-oid4vcgo-issuer";
const MAX_FRAME: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Reply {
    Verified { claims: Map<String, Value> },
    FrozenVerified { claims: Map<String, Value> },
    Accepted,
    FrozenMdocAccepted,
    FrozenCredentialSetAccepted,
    Rejected,
}

fn unavailable() -> PresentationVerificationError {
    // Keep infrastructure failures retryable; an invalid credential is a
    // distinct successful worker exchange returning Reply::Rejected.
    PresentationVerificationError::Unavailable
}

pub(crate) async fn verify_sd_jwt(
    token: &str,
    key: &ResolvedIssuerKey,
    issuer_algorithm: &str,
    holder_algorithms: &[String],
    audience: &str,
    nonce: &str,
    frozen_haip: Option<&Value>,
) -> Result<Option<Map<String, Value>>, PresentationVerificationError> {
    match request_worker(
        "--verify-sd-jwt-dcql",
        json!({
            "token": token,
            "issuer_id": key.issuer_id,
            "issuer_jwk": key.public_jwk,
            "issuer_algorithm": issuer_algorithm,
            "holder_algorithms": holder_algorithms,
            "audience": audience,
            "nonce": nonce,
            "frozen_haip": frozen_haip,
        }),
    )
    .await?
    {
        Reply::Verified { claims } if frozen_haip.is_none() => Ok(Some(claims)),
        Reply::FrozenVerified { claims } if frozen_haip.is_some() => Ok(Some(claims)),
        Reply::Rejected => Ok(None),
        _ => Err(unavailable()),
    }
}

/// Verify the same mdoc bytes, exact leaf and verifier-owned transcript that
/// passed the governed certificate checks. This does not confer status or
/// trust authority, which remain the responsibility of Policy.
pub(crate) async fn verify_mdoc(
    response: &[u8],
    transcript: &[u8],
    issuer_leaf: &[u8],
    now: time::OffsetDateTime,
    max_clock_skew_seconds: u32,
) -> Result<bool, PresentationVerificationError> {
    match request_worker(
        "--verify-mdoc-proof",
        json!({
            "device_response": URL_SAFE_NO_PAD.encode(response),
            "session_transcript": URL_SAFE_NO_PAD.encode(transcript),
            "issuer_certificate": URL_SAFE_NO_PAD.encode(issuer_leaf),
            "verification_seconds": now.unix_timestamp(),
            "verification_nanos": now.nanosecond(),
            "max_clock_skew_seconds": max_clock_skew_seconds,
        }),
    )
    .await?
    {
        Reply::Accepted => Ok(true),
        Reply::Rejected => Ok(false),
        Reply::Verified { .. }
        | Reply::FrozenVerified { .. }
        | Reply::FrozenMdocAccepted
        | Reply::FrozenCredentialSetAccepted => Err(unavailable()),
    }
}

/// Require the distinct full-verifier result; the primitive proof cannot
/// satisfy this operation.
pub(crate) async fn verify_frozen_mdoc(
    request: Value,
) -> Result<bool, PresentationVerificationError> {
    match request_worker("--verify-frozen-mdoc", request).await? {
        Reply::FrozenMdocAccepted => Ok(true),
        Reply::Rejected => Ok(false),
        _ => Err(unavailable()),
    }
}

/// The aggregate reply is distinct from a single credential proof.
pub(crate) async fn verify_frozen_credential_set(
    request: Value,
) -> Result<bool, PresentationVerificationError> {
    match request_worker("--verify-frozen-credential-set", request).await? {
        Reply::FrozenCredentialSetAccepted => Ok(true),
        Reply::Rejected => Ok(false),
        _ => Err(unavailable()),
    }
}

async fn request_worker(
    operation: &str,
    request: Value,
) -> Result<Reply, PresentationVerificationError> {
    let request = serde_json::to_vec(&request).map_err(|_| unavailable())?;
    if request.is_empty() || request.len() > MAX_FRAME {
        return Ok(Reply::Rejected);
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut child = Command::new(WORKER_PATH)
            .arg(operation)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| unavailable())?;
        let mut input = child.stdin.take().ok_or_else(unavailable)?;
        let mut output = child.stdout.take().ok_or_else(unavailable)?;
        input
            .write_all(&(request.len() as u32).to_be_bytes())
            .await
            .map_err(|_| unavailable())?;
        input.write_all(&request).await.map_err(|_| unavailable())?;
        input.shutdown().await.map_err(|_| unavailable())?;
        drop(input);
        let size = output.read_u32().await.map_err(|_| unavailable())? as usize;
        if size == 0 || size > MAX_FRAME {
            return Err(unavailable());
        }
        let mut bytes = vec![0; size];
        output
            .read_exact(&mut bytes)
            .await
            .map_err(|_| unavailable())?;
        let result: Reply = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
        if !child.wait().await.map_err(|_| unavailable())?.success() {
            return Err(unavailable());
        }
        Ok(result)
    })
    .await
    .map_err(|_| unavailable())?
}
