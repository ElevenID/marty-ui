//! Private proof verification using the packaged, credential-free OID4VCgo worker.
use std::{process::Stdio, time::Duration};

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
) -> Result<Option<Map<String, Value>>, PresentationVerificationError> {
    let request = serde_json::to_vec(&json!({
        "token": token,
        "issuer_id": key.issuer_id,
        "issuer_jwk": key.public_jwk,
        "issuer_algorithm": issuer_algorithm,
        "holder_algorithms": holder_algorithms,
        "audience": audience,
        "nonce": nonce,
    }))
    .map_err(|_| unavailable())?;
    if request.is_empty() || request.len() > MAX_FRAME {
        return Ok(None);
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut child = Command::new(WORKER_PATH)
            .arg("--verify-sd-jwt-dcql")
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
        match result {
            Reply::Verified { claims } => Ok(Some(claims)),
            Reply::Rejected => Ok(None),
        }
    })
    .await
    .map_err(|_| unavailable())?
}
