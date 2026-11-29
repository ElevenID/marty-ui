use crate::{AuthenticatedUser, OidcUserInfo, UserType};

/// Build the credential-login session identity exclusively from the exact,
/// existing organization member returned by the principal resolver. Credential
/// claims are deliberately absent from this API.
#[must_use]
pub fn credential_user_from_member(member: &OidcUserInfo) -> AuthenticatedUser {
    let user_type = if member
        .roles
        .iter()
        .any(|role| matches!(role.as_str(), "admin" | "administrator"))
    {
        UserType::Administrator
    } else if member.roles.iter().any(|role| role == "vendor") {
        UserType::Vendor
    } else {
        UserType::Applicant
    };
    AuthenticatedUser {
        user_id: member.sub.clone(),
        email: member.email.clone(),
        username: member.preferred_username.clone(),
        given_name: member.given_name.clone(),
        family_name: member.family_name.clone(),
        user_type,
        applicant_id: None,
        roles: member.roles.clone(),
        organization_id: member.organization_id.clone(),
        organization_name: member.organization_name.clone(),
        organization: member.organization.clone(),
        default_organization_id: None,
        default_organization_name: None,
        organizations: Vec::new(),
        organization_context_unavailable: false,
        organization_context_error: None,
        onboarding_completed: None,
        picture: member.picture.clone(),
        impersonation: None,
        did_subject: None,
    }
}
