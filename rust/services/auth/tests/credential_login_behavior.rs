use marty_auth::{credential_user_from_member, OidcUserInfo, UserType};
use serde_json::json;

#[test]
fn credential_session_identity_preserves_only_the_supplied_existing_member() {
    let member = OidcUserInfo::from_claims(
        &json!({
            "sub":"local-principal", "email":"stored@example.com", "email_verified":false,
            "preferred_username":"stored", "given_name":"Stored", "family_name":"Member",
            "organization_id":"org-1", "roles":["reviewer"]
        }),
        None,
    );
    let user = credential_user_from_member(&member);
    assert_eq!(user.user_id, "local-principal");
    assert_eq!(user.email, "stored@example.com");
    assert_eq!(user.username.as_deref(), Some("stored"));
    assert_eq!(user.given_name.as_deref(), Some("Stored"));
    assert_eq!(user.organization_id.as_deref(), Some("org-1"));
    assert_eq!(user.roles, ["reviewer"]);
    assert_eq!(user.user_type, UserType::Applicant);
    assert!(user.applicant_id.is_none());
    assert!(user.did_subject.is_none());
    assert!(user.impersonation.is_none());
}

#[test]
fn existing_member_roles_are_preserved_without_inventing_additional_roles() {
    for (roles, expected) in [
        (vec!["admin"], UserType::Administrator),
        (vec!["vendor"], UserType::Vendor),
        (vec!["reviewer"], UserType::Applicant),
        (vec![], UserType::Applicant),
    ] {
        let member = OidcUserInfo::from_claims(
            &json!({"sub":"existing-principal", "email":"stored@example.com", "roles":roles}),
            None,
        );
        let user = credential_user_from_member(&member);
        assert_eq!(user.user_type, expected);
        assert_eq!(user.roles, roles);
        assert!(
            user.organization_id.is_none(),
            "identity conversion cannot supply a default organization"
        );
    }
}

#[test]
fn equal_member_emails_never_merge_or_derive_their_principal_ids() {
    for subject in [
        "existing-one",
        "existing-two",
        "did:example:local-principal",
    ] {
        let member =
            OidcUserInfo::from_claims(&json!({"sub":subject, "email":"same@example.com"}), None);
        let user = credential_user_from_member(&member);
        assert_eq!(user.user_id, subject);
        assert!(user.did_subject.is_none());
    }
}
