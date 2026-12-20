//! Optional one-way observation. The service never reads a decision from the child.
use serde_json::Value;
use std::{
    io::{self, Write},
    process::{Command, Stdio},
    sync::{
        mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender},
        OnceLock,
    },
    time::Duration,
};

const MAX_FRAME: usize = 32 * 1024;
static SENDER: OnceLock<Option<SyncSender<Vec<u8>>>> = OnceLock::new();

/// A tenant's default discovery document, after profile resolution.
pub fn issuer_metadata(document: &Value) {
    observe("issuer", document);
}

/// Only the DCQL member of a successfully prepared standard request.
pub fn dcql_query(query: &Value) {
    observe("dcql", query);
}

fn observe(kind: &str, document: &Value) {
    let Some(sender) = SENDER.get_or_init(start) else {
        return;
    };
    if let Some(bytes) = frame(kind, document) {
        // Missing, busy or stopped observers cannot hold up a wallet.
        let _ = sender.try_send(bytes);
    }
}

fn frame(kind: &str, document: &Value) -> Option<Vec<u8>> {
    // Claim filters can carry literal personal information. Skip the entire
    // query, since stripping values would change the comparison.
    if kind == "dcql"
        && document["credentials"]
            .as_array()?
            .iter()
            .any(|credential| {
                credential["claims"]
                    .as_array()
                    .is_some_and(|claims| claims.iter().any(|claim| claim.get("values").is_some()))
            })
    {
        return None;
    }
    // A fixed-size destination bounds serialization as well as queue storage.
    let mut bytes = vec![0; MAX_FRAME + 1];
    let mut out = io::Cursor::new(&mut bytes[..MAX_FRAME]);
    serde_json::to_writer(&mut out, &(kind, document)).ok()?;
    let end = out.position() as usize;
    bytes[end] = b'\n';
    bytes.truncate(end + 1);
    Some(bytes)
}

fn start() -> Option<SyncSender<Vec<u8>>> {
    if std::env::var("MARTY_OID4VCGO_SHADOW").as_deref() != Ok("1") {
        return None;
    }
    let (sender, receiver) = sync_channel(16);
    std::thread::Builder::new()
        .name("oid4vcgo-shadow".into())
        .spawn(move || {
            if run(receiver).is_err() {
                eprintln!("oid4vcgo_shadow unavailable");
            }
        })
        .ok()?;
    Some(sender)
}

fn run(receiver: Receiver<Vec<u8>>) -> io::Result<()> {
    let binary = std::env::current_exe()?.with_file_name("marty-oid4vcgo-shadow");
    let mut child = Command::new(binary)
        .env_clear()
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut pipe = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing pipe"))?;
    loop {
        match receiver.recv_timeout(Duration::from_secs(1)) {
            Ok(bytes) => {
                if let Err(error) = pipe.write_all(&bytes) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error);
                }
            }
            Err(RecvTimeoutError::Timeout) if child.try_wait()?.is_none() => continue,
            Err(RecvTimeoutError::Timeout) => return Err(io::Error::other("observer exited")),
            Err(RecvTimeoutError::Disconnected) => {
                drop(pipe);
                return if child.wait()?.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("observer failed"))
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    #[ignore = "requires the sibling observer built by integrations/oid4vcgo-shadow/check.sh"]
    fn observer_pipe() {
        let (sender, receiver) = sync_channel(2);
        let issuer = json!({
            "credential_issuer": "https://tenant.example",
            "credential_endpoint": "https://tenant.example/credential",
            "credential_configurations_supported": {
                "member": {"format":"dc+sd-jwt","vct":"urn:member"}
            }
        });
        let query = json!({"credentials":[{"id":"mdl","format":"mso_mdoc",
            "meta":{"doctype_value":"org.iso.18013.5.1.mDL"}}]});
        sender.try_send(frame("issuer", &issuer).unwrap()).unwrap();
        sender.try_send(frame("dcql", &query).unwrap()).unwrap();
        assert!(matches!(
            sender.try_send(vec![]),
            Err(std::sync::mpsc::TrySendError::Full(_))
        ));
        drop(sender);
        run(receiver).unwrap();
    }

    #[test]
    fn private_filters_and_oversize_documents_are_skipped() {
        let query = json!({"credentials":[{"claims":[{"path":["name"],"values":["private"]}]}]});
        assert!(frame("dcql", &query).is_none());
        assert!(frame("issuer", &json!({"display":"a".repeat(MAX_FRAME)})).is_none());
    }

    #[test]
    fn one_frame_per_document_including_escaped_newlines() {
        let query = json!({"credentials":[{"id":"a\nb"}]});
        let data = frame("dcql", &query).unwrap();
        assert_eq!(data.iter().filter(|&&b| b == b'\n').count(), 1);
        assert_eq!(
            serde_json::from_slice::<Value>(&data).unwrap(),
            json!(["dcql", query])
        );
    }
}
