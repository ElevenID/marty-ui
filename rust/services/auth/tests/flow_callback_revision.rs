//! Flow's shared production callback builder and Auth's independent callback
//! authentication, without introducing a dependency between service crates.
#[path = "support/credential_flow.rs"]
pub mod credential_flow;

use credential_flow::{now, revision as policy_revision, SECRET};
use marty_auth::{
    verify_credential_callback, CredentialCallbackHeaders, CredentialVerifiedPayload,
};
use mmf_push::{canonical_event_bytes, payload_digest, sign_event};
use serde_json::{json, Value};

fn flow_callback() -> Value {
    serde_json::to_value(
        credential_flow::signed_payload(
            json!({"sub":"existing-member", "email":"member@example.com"}),
            "allow",
            "requirements satisfied",
        )
        .0,
    )
    .unwrap()
}

fn sign(value: &Value) -> CredentialCallbackHeaders {
    let timestamp = marty_service_contracts::utc_timestamp::format_with_offset(now());
    CredentialCallbackHeaders {
        event: "flow.verification_completed".into(),
        audience: "marty-auth-service".into(),
        event_id: "flow-1".into(),
        signature: sign_event(
            SECRET,
            "marty-auth-service",
            "flow.verification_completed",
            "flow-1",
            &timestamp,
            value,
        )
        .unwrap(),
        timestamp,
    }
}

fn refresh_decision_digest(value: &mut Value) {
    value.as_object_mut().unwrap().remove("decision_digest");
    value["decision_digest"] = json!(payload_digest(value).unwrap());
}

#[test]
fn serialized_flow_callback_is_accepted_and_revision_tampering_is_rejected() {
    let produced = flow_callback();
    let payload: CredentialVerifiedPayload =
        serde_json::from_slice(&serde_json::to_vec(&produced).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(&payload).unwrap(), produced);
    assert_eq!(payload.policy_revision, policy_revision());
    let headers = sign(&produced);
    verify_credential_callback(&payload, &headers, SECRET, now(), 300).unwrap();
    for mutation in 0..3 {
        let mut changed = produced.clone();
        match mutation {
            0 => changed["policy_revision"]["version"] = json!(2),
            1 => {
                changed["policy_revision"]["content_digest"] =
                    json!(format!("sha256:{}", "b".repeat(64)))
            }
            _ => changed["decision_digest"] = json!("0".repeat(64)),
        }
        let changed_payload = serde_json::from_value(changed.clone()).unwrap();
        assert!(
            verify_credential_callback(&changed_payload, &headers, SECRET, now(), 300).is_err()
        );
        // Recomputing the ordinary digest still cannot replace the signed
        // policy identity without authenticating the changed callback.
        refresh_decision_digest(&mut changed);
        if mutation != 2 {
            let changed_payload = serde_json::from_value(changed).unwrap();
            assert!(
                verify_credential_callback(&changed_payload, &headers, SECRET, now(), 300).is_err()
            );
        }
    }
    for mutation in 0..3 {
        let mut invalid = produced.clone();
        match mutation {
            0 => invalid["policy_revision"]["id"] = json!("other-policy"),
            1 => invalid["policy_revision"]["version"] = json!(0),
            _ => invalid["policy_revision"]["content_digest"] = json!("malformed"),
        }
        refresh_decision_digest(&mut invalid);
        let signed_invalid = sign(&invalid);
        let payload = serde_json::from_value(invalid).unwrap();
        assert!(verify_credential_callback(&payload, &signed_invalid, SECRET, now(), 300).is_err());
    }
}

#[test]
fn valid_legacy_callback_signatures_cannot_bypass_mandatory_revision_and_receipt() {
    // Retain the captured signing vector to prove rejection is the stricter
    // Auth contract, not an accidental change in shared event authentication.
    let expected = concat!(
        r#"{"audience":"marty-auth-service","event":"flow.verification_completed","event_id":"flow-1","payload":{"completed_at":"2026-08-20T12:00:00+00:00","decision":"allow","decision_digest":"#,
        r#""a3d56771192221d2882130a019b9d237bb3823f762a89431fa29b30d94008450","decision_reason":"requirements satisfied","evidence_digest":"#,
        r#""351f0ffdabeedb31aee1547edf5af54de8bd68d6042ecc2d4da7da4364a04a09","flow_instance_id":"flow-1","presentation_policy_id":"policy-1","result":"passed","verified_claims":{"email":"member@example.com"}},"timestamp":"2026-08-20T12:00:00+00:00"}"#,
    );
    let event: Value = serde_json::from_str(expected).unwrap();
    let legacy = event["payload"].clone();
    let headers = sign(&legacy);
    assert_eq!(
        canonical_event_bytes(
            &headers.audience,
            &headers.event,
            &headers.event_id,
            &headers.timestamp,
            &legacy
        )
        .unwrap(),
        expected.as_bytes(),
    );
    assert_eq!(
        headers.signature,
        "sha256=fcf88650504ceed3473ba0239095d61b33bdb95d4aa20d952e594e965a0035a2"
    );
    assert!(serde_json::from_value::<CredentialVerifiedPayload>(legacy).is_err());

    let canonical = flow_callback();
    for field in ["policy_revision", "verification_receipt"] {
        for absent in [true, false] {
            let mut changed = canonical.clone();
            if absent {
                changed.as_object_mut().unwrap().remove(field);
            } else {
                changed[field] = Value::Null;
            }
            refresh_decision_digest(&mut changed);
            let signed = sign(&changed);
            assert!(mmf_push::verify_event_signature(
                &signed.signature,
                SECRET,
                &signed.audience,
                &signed.event,
                &signed.event_id,
                &signed.timestamp,
                &changed,
            ));
            assert!(
                serde_json::from_value::<CredentialVerifiedPayload>(changed).is_err(),
                "{field}, absent={absent}"
            );
        }
    }
}
