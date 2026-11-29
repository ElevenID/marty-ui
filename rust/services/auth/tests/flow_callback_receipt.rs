//! Independent Auth verification of Flow's optional durable receipt projection.
//! The shared serializer owns wire production; Auth still owns callback HMAC,
//! policy/session correspondence and the tenant-scoped login claim.
use std::sync::Arc;

use chrono::{Duration, TimeZone, Utc};
use marty_auth::{
    verify_credential_callback, CallbackClaim, CredentialCallbackHeaders, CredentialCallbackPolicy,
    CredentialLoginStateStore, CredentialStateError, CredentialVerifiedPayload,
    PendingCredentialLogin,
};
use marty_oid4vp_contract::{
    build_verification_callback_payload, digest_domain_json, flow_callback_payload_digest,
    flow_result_digest, FlowVerificationReceiptContractVersion, FlowVerificationReceiptV1,
    FrozenPolicyIdentity, PolicyEvaluationValidityContractVersion, PolicyEvaluationValidityV1,
    FLOW_REQUEST_BINDING_DIGEST_DOMAIN, POLICY_EVALUATION_VALIDITY, VERIFICATION_RECEIPT,
};
use mmf_data::MemoryCache;
use mmf_push::{payload_digest, sign_event};
use serde_json::{json, Value};

const SECRET: &str = "test-flow-webhook-secret-at-least-32-bytes";

fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 8, 20, 12, 0, 10).unwrap()
}

fn policy_revision() -> FrozenPolicyIdentity {
    FrozenPolicyIdentity {
        id: "policy-1".into(),
        version: 3,
        content_digest: format!("sha256:{}", "a".repeat(64)),
    }
}

fn produced_callback() -> Value {
    produced_callback_with_deadline(None)
}

fn produced_callback_with_deadline(deadline: Option<chrono::DateTime<Utc>>) -> Value {
    produced_callback_for_claims(deadline, json!({"email": "member@example.com"}))
}

fn produced_callback_for_claims(deadline: Option<chrono::DateTime<Utc>>, claims: Value) -> Value {
    let mut result = json!({
        "policy_revision": policy_revision(),
        "evaluation_result": "passed",
        "decision": "allow",
        "decision_reason": "requirements satisfied",
        "verified_claims": claims,
        "credential_results": [{"signature_valid": true, "satisfied": true}],
        "evaluation_timestamp": (now() - Duration::seconds(10)).to_rfc3339(),
        "submission_digest": "b".repeat(64),
        "warnings": [],
        "error_codes": [],
    });
    if let Some(deadline) = deadline {
        // Synthetic correspondence digests qualify the callback boundary only;
        // this fixture does not authenticate Policy or establish live authority.
        let validity = PolicyEvaluationValidityV1 {
            contract: PolicyEvaluationValidityContractVersion::V1,
            organization_id: "org-1".into(),
            policy: policy_revision(),
            request_binding_digest: format!("sha256:{}", "d".repeat(64)),
            result_binding_digest: format!("sha256:{}", "e".repeat(64)),
            evaluated_at_epoch_micros: (now() - Duration::seconds(10)).timestamp_micros(),
            valid_until_epoch_micros: deadline.timestamp_micros(),
        };
        validity.validate().unwrap();
        result[POLICY_EVALUATION_VALIDITY] = serde_json::to_value(validity).unwrap();
    }
    let completed_at = Some((now() - Duration::seconds(8)).to_rfc3339());
    let basis = build_verification_callback_payload(
        "flow-1",
        "policy-1",
        completed_at.clone(),
        result.as_object().unwrap(),
        payload_digest,
    )
    .unwrap();
    let mut receipt = FlowVerificationReceiptV1 {
        contract: FlowVerificationReceiptContractVersion::V1,
        organization_id: "org-1".into(),
        flow_instance_id: "flow-1".into(),
        policy: policy_revision(),
        request_binding_digest: digest_domain_json(
            FLOW_REQUEST_BINDING_DIGEST_DOMAIN,
            &json!({"flow_instance_id": "flow-1", "original_context": {"nonce": "private-nonce"}}),
        )
        .unwrap(),
        submission_digest: "b".repeat(64),
        nonce_digest: "c".repeat(64),
        result_digest: flow_result_digest(&result).unwrap(),
        callback_payload_digest: flow_callback_payload_digest(&basis).unwrap(),
        policy_valid_until_epoch_micros: deadline.map(|value| value.timestamp_micros()),
        policy_evaluated_at_epoch_micros: (now() - Duration::seconds(10)).timestamp_micros(),
        nonce_consumed_at_epoch_micros: (now() - Duration::seconds(7)).timestamp_micros() + 123,
        nonce_retention_expires_at_epoch_micros: (now() + Duration::minutes(15)).timestamp_micros(),
        receipt_digest: String::new(),
    };
    receipt.receipt_digest = receipt.recompute_digest().unwrap();
    receipt.validate_result(&result).unwrap();
    result[VERIFICATION_RECEIPT] = serde_json::to_value(receipt).unwrap();
    build_verification_callback_payload(
        "flow-1",
        "policy-1",
        completed_at,
        result.as_object().unwrap(),
        payload_digest,
    )
    .unwrap()
}

fn headers(value: &Value) -> CredentialCallbackHeaders {
    let timestamp = now().to_rfc3339();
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

fn refresh_receipt_digest(value: &mut Value) {
    let mut receipt: FlowVerificationReceiptV1 =
        serde_json::from_value(value[VERIFICATION_RECEIPT].clone()).unwrap();
    receipt.receipt_digest = receipt.recompute_digest().unwrap();
    value[VERIFICATION_RECEIPT] = serde_json::to_value(receipt).unwrap();
}

#[test]
fn receipt_bearing_flow_callback_roundtrips_through_independent_auth_dto() {
    let wire = produced_callback();
    let payload: CredentialVerifiedPayload = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(&payload).unwrap(), wire);
    let receipt = payload.verification_receipt.as_ref().unwrap();
    assert_eq!(receipt.organization_id, "org-1");
    assert_ne!(
        receipt.policy_evaluated_at_epoch_micros,
        receipt.nonce_consumed_at_epoch_micros,
    );
    verify_credential_callback(&payload, &headers(&wire), SECRET, now(), 300).unwrap();
}

#[test]
fn bounded_receipt_callback_remains_valid_after_policy_deadline() {
    let deadline = now() - Duration::seconds(6);
    let wire = produced_callback_with_deadline(Some(deadline));
    let payload: CredentialVerifiedPayload = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(&payload).unwrap(), wire);
    assert!(wire.get(POLICY_EVALUATION_VALIDITY).is_none());
    let receipt = payload.verification_receipt.as_ref().unwrap();
    assert!(receipt.policy_evaluated_at_epoch_micros < receipt.nonce_consumed_at_epoch_micros);
    assert!(receipt.nonce_consumed_at_epoch_micros < deadline.timestamp_micros());
    assert_eq!(
        receipt.policy_valid_until_epoch_micros,
        Some(deadline.timestamp_micros())
    );
    assert!(deadline < now());
    // Delivery authenticates a historical finalization fact after its Policy
    // observation expired; it does not reuse the deadline as a live grant.
    verify_credential_callback(&payload, &headers(&wire), SECRET, now(), 300).unwrap();
}

#[test]
fn policy_deadline_removal_or_extension_cannot_reuse_callback_hmac() {
    let original = produced_callback_with_deadline(Some(now() - Duration::seconds(6)));
    let signed = headers(&original);
    for remove_deadline in [true, false] {
        let mut changed = original.clone();
        if remove_deadline {
            changed[VERIFICATION_RECEIPT]
                .as_object_mut()
                .unwrap()
                .remove("policy_valid_until_epoch_micros");
        } else {
            changed[VERIFICATION_RECEIPT]["policy_valid_until_epoch_micros"] =
                json!((now() + Duration::seconds(30)).timestamp_micros());
        }
        refresh_receipt_digest(&mut changed);
        refresh_decision_digest(&mut changed);
        let payload: CredentialVerifiedPayload = serde_json::from_value(changed.clone()).unwrap();
        // Re-signing with the fixture secret proves the public correspondence
        // checks still pass; only the original authentication is unavailable.
        verify_credential_callback(&payload, &headers(&changed), SECRET, now(), 300).unwrap();
        assert!(
            verify_credential_callback(&payload, &signed, SECRET, now(), 300).is_err(),
            "remove_deadline={remove_deadline}"
        );
    }
}

#[test]
fn receipt_omission_or_digest_consistent_tampering_cannot_reuse_callback_hmac() {
    let original = produced_callback();
    let signed = headers(&original);
    for mutation in 0..7 {
        let mut changed = original.clone();
        match mutation {
            0 => {
                changed
                    .as_object_mut()
                    .unwrap()
                    .remove(VERIFICATION_RECEIPT);
            }
            1 => changed[VERIFICATION_RECEIPT]["organization_id"] = json!("org-2"),
            2 => {
                changed[VERIFICATION_RECEIPT]["request_binding_digest"] =
                    json!(format!("sha256:{}", "d".repeat(64)))
            }
            3 => {
                changed[VERIFICATION_RECEIPT]["result_digest"] =
                    json!(format!("sha256:{}", "d".repeat(64)))
            }
            4 => changed[VERIFICATION_RECEIPT]["submission_digest"] = json!("d".repeat(64)),
            5 => changed[VERIFICATION_RECEIPT]["nonce_digest"] = json!("d".repeat(64)),
            _ => {
                let consumed = changed[VERIFICATION_RECEIPT]["nonce_consumed_at_epoch_micros"]
                    .as_i64()
                    .unwrap();
                changed[VERIFICATION_RECEIPT]["nonce_consumed_at_epoch_micros"] =
                    json!(consumed + 1);
            }
        }
        if mutation != 0 {
            refresh_receipt_digest(&mut changed);
        }
        refresh_decision_digest(&mut changed);
        let payload = serde_json::from_value(changed).unwrap();
        assert!(
            verify_credential_callback(&payload, &signed, SECRET, now(), 300).is_err(),
            "mutation {mutation}"
        );
    }
}

#[test]
fn even_a_signed_callback_must_match_the_receipts_instance_policy_and_decision() {
    let original = produced_callback();
    for mutation in 0..6 {
        let mut changed = original.clone();
        match mutation {
            0 => changed[VERIFICATION_RECEIPT]["flow_instance_id"] = json!("flow-2"),
            1 => changed[VERIFICATION_RECEIPT]["policy"]["id"] = json!("policy-2"),
            2 => changed[VERIFICATION_RECEIPT]["policy"]["version"] = json!(4),
            3 => changed["verified_claims"]["email"] = json!("other@example.com"),
            4 => changed["decision"] = json!("deny"),
            _ => changed["evidence_digest"] = json!("e".repeat(64)),
        }
        refresh_receipt_digest(&mut changed);
        refresh_decision_digest(&mut changed);
        let signed_changed = headers(&changed);
        let payload = serde_json::from_value(changed).unwrap();
        assert!(
            verify_credential_callback(&payload, &signed_changed, SECRET, now(), 300).is_err(),
            "mutation {mutation}"
        );
    }
}

fn callback_policy() -> CredentialCallbackPolicy {
    CredentialCallbackPolicy {
        managed_application_id: None,
        secret: SECRET.into(),
        expected_policy_id: "policy-1".into(),
        expected_organization_id: "org-1".into(),
        maximum_timestamp_skew_seconds: 300,
        pending_ttl_seconds: 900,
        completion_ttl_seconds: 300,
        claim_lease_seconds: 30,
    }
}

#[tokio::test]
async fn receipt_tenant_mismatch_fails_before_new_or_completed_callback_claims() {
    let store = CredentialLoginStateStore::new(Arc::new(MemoryCache::default()), callback_policy())
        .unwrap();
    let nonce = "login-nonce-1";
    let now_ms = u64::try_from(now().timestamp_millis()).unwrap();
    store
        .save_pending(
            &PendingCredentialLogin {
                managed_binding: None,
                nonce: nonce.into(),
                flow_instance_id: "flow-1".into(),
                presentation_policy_id: "policy-1".into(),
                organization_id: "org-1".into(),
                status: "pending".into(),
                revocation_checked: false,
            },
            now_ms,
        )
        .await
        .unwrap();
    let correct_wire = produced_callback();
    let correct: CredentialVerifiedPayload = serde_json::from_value(correct_wire.clone()).unwrap();
    let mut wrong_wire = correct_wire.clone();
    wrong_wire[VERIFICATION_RECEIPT]["organization_id"] = json!("org-2");
    refresh_receipt_digest(&mut wrong_wire);
    refresh_decision_digest(&mut wrong_wire);
    let wrong_headers = headers(&wrong_wire);
    let wrong: CredentialVerifiedPayload = serde_json::from_value(wrong_wire).unwrap();
    // A valid callback signature cannot supply the consumer's tenant scope.
    verify_credential_callback(&wrong, &wrong_headers, SECRET, now(), 300).unwrap();
    assert_eq!(
        store.verify_callback(&wrong, &wrong_headers, now()),
        Err(CredentialStateError::Mismatch)
    );
    assert_eq!(
        store.claim_callback(nonce, &wrong, now_ms).await,
        Err(CredentialStateError::Mismatch)
    );

    store
        .verify_callback(&correct, &headers(&correct_wire), now())
        .unwrap();
    assert!(matches!(
        store.claim_callback(nonce, &correct, now_ms).await.unwrap(),
        CallbackClaim::Claimed(_)
    ));
    store
        .complete(nonce, "flow-1", "session-1", true, "valid", now_ms)
        .await
        .unwrap();
    assert_eq!(
        store.claim_callback(nonce, &wrong, now_ms).await,
        Err(CredentialStateError::Mismatch)
    );
    assert_eq!(
        store.claim_callback(nonce, &correct, now_ms).await.unwrap(),
        CallbackClaim::AlreadyProcessed
    );
}

mod managed_login {
    use super::*;
    use async_trait::async_trait;
    use marty_auth::{
        AuthenticatedUser, CredentialAccount, CredentialAccountResolver,
        CredentialCallbackApplication, CredentialCallbackConfig, CredentialCallbackContext,
        CredentialCallbackResult, CredentialIdentityProvisioner, ManagedCredentialFlowBinding,
        ManagedCredentialPrincipalResolver, OidcUserInfo, PortError, ResolveCredentialAccount,
        Session, SessionRepository,
    };
    use std::sync::Mutex;

    fn binding() -> ManagedCredentialFlowBinding {
        ManagedCredentialFlowBinding {
            organization_id: "org-1".into(),
            application_id: "credential-login".into(),
            flow_definition_id: "definition-1".into(),
            flow_definition_version: 3,
            presentation_policy_id: "policy-1".into(),
            policy_configuration_digest: policy_revision().content_digest,
            binding_revision: 7,
            require_active_membership: true,
        }
    }

    async fn state(
        selection: Option<ManagedCredentialFlowBinding>,
    ) -> Arc<CredentialLoginStateStore> {
        let mut policy = callback_policy();
        policy.expected_policy_id.clear();
        policy.managed_application_id = Some("credential-login".into());
        let state = Arc::new(
            CredentialLoginStateStore::new(Arc::new(MemoryCache::default()), policy).unwrap(),
        );
        state
            .save_pending(
                &PendingCredentialLogin {
                    nonce: "managed-login-nonce".into(),
                    flow_instance_id: "flow-1".into(),
                    presentation_policy_id: "policy-1".into(),
                    organization_id: "org-1".into(),
                    managed_binding: selection,
                    status: "pending".into(),
                    revocation_checked: false,
                },
                now().timestamp_millis() as u64,
            )
            .await
            .unwrap();
        state
    }

    #[tokio::test]
    async fn managed_claim_requires_frozen_selection_and_matching_durable_receipt() {
        let wire = produced_callback();
        let payload: CredentialVerifiedPayload = serde_json::from_value(wire.clone()).unwrap();
        let store = state(Some(binding())).await;
        store
            .verify_callback(&payload, &headers(&wire), now())
            .unwrap();
        assert!(matches!(
            store
                .claim_callback(
                    "managed-login-nonce",
                    &payload,
                    now().timestamp_millis() as u64
                )
                .await
                .unwrap(),
            CallbackClaim::Claimed(_)
        ));
        for mutation in 0..5 {
            let mut selection = binding();
            match mutation {
                0 => selection.policy_configuration_digest = format!("sha256:{}", "b".repeat(64)),
                1 => selection.application_id = "other-app".into(),
                2 => selection.organization_id = "other-org".into(),
                3 => selection.require_active_membership = false,
                _ => selection.flow_definition_version = 0,
            }
            let store = state(Some(selection)).await;
            assert_eq!(
                store
                    .claim_callback(
                        "managed-login-nonce",
                        &payload,
                        now().timestamp_millis() as u64
                    )
                    .await,
                Err(CredentialStateError::Mismatch)
            );
        }
        let store = state(None).await;
        assert_eq!(
            store
                .claim_callback(
                    "managed-login-nonce",
                    &payload,
                    now().timestamp_millis() as u64
                )
                .await,
            Err(CredentialStateError::Mismatch)
        );
        let store = state(Some(binding())).await;
        let mut no_receipt = payload;
        no_receipt.verification_receipt = None;
        assert_eq!(
            store
                .claim_callback(
                    "managed-login-nonce",
                    &no_receipt,
                    now().timestamp_millis() as u64
                )
                .await,
            Err(CredentialStateError::Mismatch)
        );
    }

    #[derive(Default)]
    struct Sessions(Mutex<Vec<Session>>);

    #[async_trait]
    impl SessionRepository for Sessions {
        async fn save(&self, session: &Session) -> Result<(), PortError> {
            self.0.lock().unwrap().push(session.clone());
            Ok(())
        }
        async fn get(&self, _: &str) -> Result<Option<Session>, PortError> {
            Ok(None)
        }
        async fn delete(&self, _: &str) -> Result<(), PortError> {
            Ok(())
        }
        async fn get_by_user(&self, _: &str) -> Result<Vec<Session>, PortError> {
            Ok(vec![])
        }
        async fn delete_all_for_user(&self, _: &str) -> Result<usize, PortError> {
            Ok(0)
        }
    }

    struct NeverLinkOrProvision;

    #[async_trait]
    impl CredentialAccountResolver for NeverLinkOrProvision {
        async fn resolve(
            &self,
            _: &ResolveCredentialAccount,
        ) -> Result<Option<CredentialAccount>, PortError> {
            panic!("managed login must never link an account by email")
        }
    }

    #[async_trait]
    impl CredentialIdentityProvisioner for NeverLinkOrProvision {
        async fn provision_credential_identity(
            &self,
            _: &OidcUserInfo,
        ) -> Result<AuthenticatedUser, PortError> {
            panic!("managed login must never create a principal or membership")
        }
    }

    struct Principals {
        active: bool,
    }

    #[async_trait]
    impl ManagedCredentialPrincipalResolver for Principals {
        async fn resolve_existing_principal(
            &self,
            organization_id: &str,
            subject: &str,
        ) -> Result<Option<OidcUserInfo>, PortError> {
            assert_eq!(organization_id, "org-1");
            if !self.active || subject != "existing-principal" {
                return Ok(None);
            }
            Ok(Some(OidcUserInfo {
                sub: "existing-principal".into(),
                email: "stored@example.com".into(),
                email_verified: false,
                name: None,
                given_name: None,
                family_name: None,
                preferred_username: None,
                picture: None,
                locale: None,
                organization_id: Some("org-1".into()),
                organization_name: None,
                organization: None,
                roles: vec!["reviewer".into()],
            }))
        }
    }

    async fn application(active: bool) -> (CredentialCallbackApplication, Arc<Sessions>) {
        let sessions = Arc::new(Sessions::default());
        let app = CredentialCallbackApplication::new(
            state(Some(binding())).await,
            sessions.clone(),
            Some(Arc::new(NeverLinkOrProvision)),
            Some(Arc::new(NeverLinkOrProvision)),
            CredentialCallbackConfig {
                default_organization_id: "legacy-default-must-not-win".into(),
                session_ttl_seconds: 900,
                require_existing_keycloak_user: false,
                create_keycloak_users: false,
            },
        )
        .with_managed_principal_resolver(Arc::new(Principals { active }));
        (app, sessions)
    }

    fn context() -> CredentialCallbackContext {
        CredentialCallbackContext {
            nonce: "managed-login-nonce".into(),
            ip_address: None,
            user_agent: None,
        }
    }

    #[tokio::test]
    async fn managed_session_uses_existing_principal_and_membership_not_credential_account_fields()
    {
        let (app, sessions) = application(true).await;
        let wire = produced_callback_for_claims(
            None,
            json!({
                "sub": "existing-principal", "email": "attacker@example.com", "email_verified": true,
                "role": "super-admin", "roles": ["owner"], "member_id": "other-applicant",
                "organization_id": "other-org", "organization": {"other-org": {"owner": true}},
                "auth_time": now().timestamp(), "amr": ["otp"], "acr": "2"
            }),
        );
        let payload = serde_json::from_value(wire.clone()).unwrap();
        assert!(matches!(
            app.handle(&payload, &headers(&wire), &context(), now())
                .await
                .unwrap(),
            CredentialCallbackResult::Completed { .. }
        ));
        assert_eq!(
            app.handle(&payload, &headers(&wire), &context(), now())
                .await
                .unwrap(),
            CredentialCallbackResult::AlreadyProcessed
        );
        let saved = sessions.0.lock().unwrap();
        assert_eq!(saved.len(), 1);
        let session = &saved[0];
        assert_eq!(session.user.user_id, "existing-principal");
        assert_eq!(session.user.email, "stored@example.com");
        assert_eq!(session.user.organization_id.as_deref(), Some("org-1"));
        assert!(session.user.roles.contains(&"reviewer".into()));
        assert!(!session.user.roles.contains(&"super-admin".into()));
        assert!(!session.user.roles.contains(&"owner".into()));
        assert!(session.user.applicant_id.is_none());
        assert!(session.keycloak_subject.is_none());
        assert!(session.id_token.is_none());
        assert!(session.oidc_claims.is_none());
    }

    #[tokio::test]
    async fn managed_login_denies_unknown_subject_even_with_known_email_and_rechecks_membership() {
        for (claims, active) in [
            (json!({"email": "stored@example.com"}), true),
            (
                json!({"sub": "different-subject", "email": "stored@example.com"}),
                true,
            ),
            (
                json!({"sub": " existing-principal", "email": "stored@example.com"}),
                true,
            ),
            (
                json!({"sub": "existing-principal", "email": "stored@example.com"}),
                false,
            ),
        ] {
            let (app, sessions) = application(active).await;
            let wire = produced_callback_for_claims(None, claims);
            let payload = serde_json::from_value(wire.clone()).unwrap();
            assert!(matches!(
                app.handle(&payload, &headers(&wire), &context(), now())
                    .await
                    .unwrap(),
                CredentialCallbackResult::Denied { .. }
            ));
            assert!(sessions.0.lock().unwrap().is_empty());
        }
    }
}
