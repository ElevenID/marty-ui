//! Private OID4VCgo response transport. The worker cannot choose the tenant,
//! key version, ciphertext or remote service. Policy/proof evaluation remains
//! in the presentation-policy owner.
use std::{process::Stdio, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};

use crate::{FlowKeyEnvelopeProvider, FlowProviderError, FlowVerificationSubmissionError};

const WORKER_PATH: &str = "/usr/local/bin/marty-oid4vcgo-issuer";
const MAX_FRAME: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    kind: String,
}

fn invalid() -> FlowVerificationSubmissionError {
    FlowVerificationSubmissionError::InvalidEncryptedResponse
}

fn unavailable() -> FlowVerificationSubmissionError {
    FlowProviderError::Unavailable {
        provider: "oid4vcgo_response",
    }
    .into()
}

async fn write_frame(
    writer: &mut (impl AsyncWriteExt + Unpin),
    value: Value,
) -> Result<(), FlowVerificationSubmissionError> {
    let bytes = serde_json::to_vec(&value).map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(invalid());
    }
    writer
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await
        .map_err(|_| invalid())?;
    writer.write_all(&bytes).await.map_err(|_| invalid())?;
    writer.flush().await.map_err(|_| invalid())
}

async fn read_reply(
    reader: &mut (impl AsyncReadExt + Unpin),
    expected: &str,
) -> Result<(), FlowVerificationSubmissionError> {
    let size = reader.read_u32().await.map_err(|_| invalid())? as usize;
    if size == 0 || size > 64 {
        return Err(invalid());
    }
    let mut bytes = vec![0; size];
    reader.read_exact(&mut bytes).await.map_err(|_| invalid())?;
    let reply: Reply = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if reply.kind != expected {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) async fn open(
    provider: &(impl FlowKeyEnvelopeProvider + ?Sized),
    organization_id: &str,
    flow_instance_id: &str,
    version: &str,
    compact: &str,
) -> Result<Value, FlowVerificationSubmissionError> {
    if compact.is_empty() || compact.len() > 2 * 1024 * 1024 {
        return Err(invalid());
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut child = Command::new(WORKER_PATH)
            .arg("--open-haip-response")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| unavailable())?;
        let mut input = child.stdin.take().ok_or_else(unavailable)?;
        let mut output = child.stdout.take().ok_or_else(unavailable)?;
        write_frame(
            &mut input,
            json!({"compact": compact, "key_id": format!("oid4vp-haip-{version}")}),
        )
        .await?;
        // Only a fully checked envelope is allowed to request the scoped
        // provider operation. The worker sends no key or ciphertext selector.
        read_reply(&mut output, "open").await?;
        let plaintext = provider
            .decrypt_haip_response(organization_id, flow_instance_id, version, compact)
            .await?;
        if plaintext.is_empty() || plaintext.len() > 1024 * 1024 {
            return Err(invalid());
        }
        write_frame(
            &mut input,
            json!({"kind": "plaintext", "payload": URL_SAFE_NO_PAD.encode(&plaintext)}),
        )
        .await?;
        drop(input);
        read_reply(&mut output, "accepted").await?;
        // The child validates the exact authenticated bytes but cannot supply
        // replacement claims. Only the custodian's original bytes reach Flow.
        if !child.wait().await.map_err(|_| unavailable())?.success() {
            return Err(invalid());
        }
        let value: Value = serde_json::from_slice(&plaintext).map_err(|_| invalid())?;
        if !value.is_object() {
            return Err(invalid());
        }
        Ok(value)
    })
    .await
    .map_err(|_| unavailable())?
}
