//! Keycloak issuer authority over a completed base OIDC authentication.
//!
//! The initial token exchange precedes Auth's separate receipt consumption and
//! relying-party composition. An issuer grant does not attest those later
//! stages or consume their evidence. Refresh rechecks current selection and
//! membership against the immutable original grant, not its old challenge TTL.
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{application_binding::valid_application_id, ApplicationFlowBindingError};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthorizeOidcIssuer {
    pub instance_id: String,
    pub organization_id: String,
    pub application_id: String,
    pub client_id: String,
    pub authentication_session_id: String,
    pub subject: String,
    pub authenticated_client_session_id: String,
    pub user_session_id: String,
}

impl AuthorizeOidcIssuer {
    pub(crate) fn validate(&self) -> Result<(), ApplicationFlowBindingError> {
        canonical_uuid(&self.instance_id)?;
        canonical_uuid(&self.organization_id)?;
        if !valid_application_id(&self.application_id)
            || !bounded(&self.client_id, 1, 128)
            || !bounded(&self.authentication_session_id, 16, 256)
            || !bounded(&self.subject, 1, 255)
            || self.subject.starts_with("api_key:")
            || !bounded(&self.authenticated_client_session_id, 1, 255)
            || !bounded(&self.user_session_id, 1, 255)
        {
            return Err(ApplicationFlowBindingError::Invalid);
        }
        Ok(())
    }

    pub(crate) fn authentication_session_digest(
        &self,
    ) -> Result<String, ApplicationFlowBindingError> {
        crate::oidc_authentication::digest(
            "marty.flow/oidc-session/v1",
            &json!(self.authentication_session_id),
        )
    }

    pub(crate) fn client_session_digest(&self) -> Result<String, ApplicationFlowBindingError> {
        crate::oidc_authentication::digest(
            "marty.flow/keycloak-client-session/v1",
            &json!({
                "organization_id":self.organization_id,"application_id":self.application_id,
                "client_id":self.client_id,"authenticated_client_session_id":self.authenticated_client_session_id,
            }),
        )
    }

    pub(crate) fn user_session_digest(&self) -> Result<String, ApplicationFlowBindingError> {
        crate::oidc_authentication::digest(
            "marty.flow/keycloak-user-session/v1",
            &json!({
                "organization_id":self.organization_id,"application_id":self.application_id,
                "client_id":self.client_id,"user_session_id":self.user_session_id,
            }),
        )
    }
}

// Keep both flat wire objects strict; serde flatten with deny_unknown_fields
// would obscure which operation is permitted to carry a grant identifier.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RefreshOidcIssuer {
    pub grant_id: String,
    pub instance_id: String,
    pub organization_id: String,
    pub application_id: String,
    pub client_id: String,
    pub authentication_session_id: String,
    pub subject: String,
    pub authenticated_client_session_id: String,
    pub user_session_id: String,
}

impl RefreshOidcIssuer {
    pub(crate) fn into_authorization(
        self,
    ) -> Result<(Uuid, AuthorizeOidcIssuer), ApplicationFlowBindingError> {
        let grant_id = canonical_uuid(&self.grant_id)?;
        let scope = AuthorizeOidcIssuer {
            instance_id: self.instance_id,
            organization_id: self.organization_id,
            application_id: self.application_id,
            client_id: self.client_id,
            authentication_session_id: self.authentication_session_id,
            subject: self.subject,
            authenticated_client_session_id: self.authenticated_client_session_id,
            user_session_id: self.user_session_id,
        };
        scope.validate()?;
        Ok((grant_id, scope))
    }
}

#[derive(Serialize)]
pub(crate) struct OidcIssuerGrantResponse {
    pub grant_id: String,
    pub instance_id: String,
}

fn bounded(value: &str, minimum: usize, maximum: usize) -> bool {
    (minimum..=maximum).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_graphic())
}

fn canonical_uuid(value: &str) -> Result<Uuid, ApplicationFlowBindingError> {
    let id = Uuid::parse_str(value).map_err(|_| ApplicationFlowBindingError::Invalid)?;
    if id.is_nil() || id.to_string() != value {
        return Err(ApplicationFlowBindingError::Invalid);
    }
    Ok(id)
}
