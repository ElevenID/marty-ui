//! Read-only lifecycle observations for migration qualification.
//!
//! These facts are not Marty permissions, identity links, or a revocation
//! signal. Production membership remains under the existing transaction fence.

use std::time::Duration;

use reqwest::{redirect::Policy, Client, StatusCode};
use serde::Deserialize;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

const MAX_RESPONSE_BYTES: usize = 256 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MidpointError {
    #[error("Invalid midPoint REST configuration")]
    Configuration,
    #[error("midPoint request unavailable")]
    Unavailable,
    #[error("midPoint rejected the observation credential")]
    Forbidden,
    #[error("midPoint object was not found or not visible")]
    NotFound,
    #[error("Invalid midPoint object response")]
    InvalidResponse,
}

/// A shadow observation for a single explicitly mapped person/org pair.
/// NotReported includes omitted or filtered references, and cannot be used to
/// infer a deletion. No global memberships or provider credentials are exposed.
#[derive(Debug, PartialEq, Eq)]
pub enum EffectiveOrgLink {
    Present,
    NotReported,
}

pub struct MidpointClient {
    instance_id: Uuid,
    client: Client,
    base: Url,
    username: String,
    password: String,
}

// Prism JSON collapses a single multi-valued item to an object.
pub(crate) fn one_or_many<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany<T> {
        Many(Vec<T>),
        One(T),
    }
    Ok(match OneOrMany::deserialize(deserializer)? {
        OneOrMany::Many(values) => values,
        OneOrMany::One(value) => vec![value],
    })
}

#[derive(Deserialize)]
struct UserResponse {
    user: User,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct User {
    oid: Uuid,
    #[serde(default, deserialize_with = "one_or_many")]
    parent_org_ref: Vec<OrgReference>,
}

#[derive(Deserialize)]
struct OrgReference {
    oid: Uuid,
}

#[derive(Deserialize)]
struct OrgResponse {
    org: OrgReference,
}

impl MidpointClient {
    /// Credentials belong to a dedicated technical account, never an end user.
    /// Plain HTTP is limited to numeric loopback for the disposable local lab.
    pub fn new(
        instance_id: Uuid,
        base: Url,
        username: String,
        password: String,
    ) -> Result<Self, MidpointError> {
        if instance_id.is_nil()
            || !(base.scheme() == "https"
                || (base.scheme() == "http"
                    && matches!(base.host_str(), Some("127.0.0.1" | "[::1]"))))
            || base.host().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || base.path() != "/midpoint/ws/rest/"
            || username.trim().is_empty()
            || username.contains(':')
            || password.is_empty()
        {
            return Err(MidpointError::Configuration);
        }
        let client = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| MidpointError::Configuration)?;
        Ok(Self {
            instance_id,
            client,
            base,
            username,
            password,
        })
    }

    #[must_use]
    pub const fn instance_id(&self) -> Uuid {
        self.instance_id
    }

    async fn get<T: serde::de::DeserializeOwned>(
        &self,
        collection: &str,
        oid: Uuid,
    ) -> Result<T, MidpointError> {
        self.get_versioned(collection, oid)
            .await
            .map(|(value, _)| value)
    }

    pub(crate) async fn get_versioned<T: serde::de::DeserializeOwned>(
        &self,
        collection: &str,
        oid: Uuid,
    ) -> Result<(T, Option<String>), MidpointError> {
        let url = self
            .base
            .join(&format!("{collection}/{oid}"))
            .map_err(|_| MidpointError::Configuration)?;
        let mut response = self
            .client
            .get(url)
            .basic_auth(&self.username, Some(&self.password))
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| MidpointError::Unavailable)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(MidpointError::Forbidden);
            }
            StatusCode::NOT_FOUND => return Err(MidpointError::NotFound),
            _ => return Err(MidpointError::Unavailable),
        }
        let candidate_etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|value| value.to_str().ok())
            .filter(|value| strong_etag(value))
            .map(str::to_owned);
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| MidpointError::Unavailable)?
        {
            if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
                return Err(MidpointError::InvalidResponse);
            }
            body.extend_from_slice(&chunk);
        }
        let parsed = serde_json::from_slice(&body).map_err(|_| MidpointError::InvalidResponse)?;
        Ok((parsed, candidate_etag))
    }

    /// Verifies the explicit organization OID exists and observes the person's
    /// effective parentOrgRef. Nested/manager relationships are not translated
    /// into Marty roles; they require separate governance qualification.
    pub(crate) async fn observe_org_link(
        &self,
        person: Uuid,
        organization: Uuid,
    ) -> Result<EffectiveOrgLink, MidpointError> {
        let org: OrgResponse = self.get("orgs", organization).await?;
        let user: UserResponse = self.get("users", person).await?;
        observe(org, user, person, organization)
    }
}

fn strong_etag(value: &str) -> bool {
    let bytes = value.as_bytes();
    (2..=256).contains(&bytes.len())
        && bytes.first() == Some(&b'"')
        && bytes.last() == Some(&b'"')
        && bytes[1..bytes.len() - 1]
            .iter()
            .all(|byte| matches!(*byte, 0x21 | 0x23..=0x7e))
}

fn observe(
    org: OrgResponse,
    user: UserResponse,
    person: Uuid,
    organization: Uuid,
) -> Result<EffectiveOrgLink, MidpointError> {
    if org.org.oid != organization || user.user.oid != person {
        return Err(MidpointError::InvalidResponse);
    }
    let link = if user
        .user
        .parent_org_ref
        .iter()
        .any(|reference| reference.oid == organization)
    {
        EffectiveOrgLink::Present
    } else {
        EffectiveOrgLink::NotReported
    };
    Ok(link)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn observes_only_requested_pair_and_never_infers_deletion() {
        let person = Uuid::from_u128(1);
        let academy = Uuid::from_u128(2);
        let workforce = Uuid::from_u128(3);
        let other = Uuid::from_u128(4);
        let user = |refs: Vec<Uuid>| {
            serde_json::from_value(json!({
                "user": {
                    "oid": person,
                    "parentOrgRef": refs.into_iter().map(|oid| json!({"oid": oid})).collect::<Vec<_>>(),
                    "name": "not-an-identity-link"
                }
            }))
            .unwrap()
        };
        let org = |oid| serde_json::from_value(json!({"org": {"oid": oid}})).unwrap();

        for target in [academy, workforce] {
            assert_eq!(
                observe(org(target), user(vec![academy, workforce]), person, target),
                Ok(EffectiveOrgLink::Present)
            );
        }
        assert_eq!(
            observe(org(other), user(vec![academy, workforce]), person, other),
            Ok(EffectiveOrgLink::NotReported)
        );
        assert_eq!(
            observe(org(academy), user(vec![workforce]), person, academy),
            Ok(EffectiveOrgLink::NotReported)
        );
        let singleton = serde_json::from_value(json!({
            "user": {"oid": person, "parentOrgRef": {"oid": workforce}}
        }))
        .unwrap();
        assert_eq!(
            observe(org(workforce), singleton, person, workforce),
            Ok(EffectiveOrgLink::Present)
        );
        assert!(serde_json::from_value::<UserResponse>(json!({
            "user": {"oid": person, "parentOrgRef": "invalid"}
        }))
        .is_err());
        let omitted = serde_json::from_value(json!({"user": {"oid": person}})).unwrap();
        assert_eq!(
            observe(org(academy), omitted, person, academy),
            Ok(EffectiveOrgLink::NotReported)
        );
        assert_eq!(
            observe(org(workforce), user(vec![academy]), person, academy),
            Err(MidpointError::InvalidResponse)
        );
        assert_eq!(
            observe(org(academy), user(vec![academy]), other, academy),
            Err(MidpointError::InvalidResponse)
        );
    }

    #[test]
    fn rejects_insecure_or_ambiguous_rest_base() {
        for url in [
            "http://midpoint.example/midpoint/ws/rest/",
            "https://user:pass@midpoint.example/midpoint/ws/rest/",
            "https://midpoint.example/midpoint/ws/rest/?options=raw",
            "https://midpoint.example/midpoint/ws/rest/#fragment",
            "https://midpoint.example/midpoint/ws/",
        ] {
            assert!(matches!(
                MidpointClient::new(
                    Uuid::from_u128(1),
                    Url::parse(url).unwrap(),
                    "reader".into(),
                    "secret".into()
                ),
                Err(MidpointError::Configuration)
            ));
        }
    }
}
