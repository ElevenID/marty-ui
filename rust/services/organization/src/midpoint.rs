//! Read-only, instance-bound midPoint client. Native lifecycle changes
//! go through midPoint approval cases, never an unconditional API write.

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

pub struct MidpointClient {
    instance_id: Uuid,
    client: Client,
    base: Url,
    username: String,
    password: String,
}

/// Accept a single item or its array form in Prism JSON and directory configuration.
pub fn one_or_many<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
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

    pub(crate) async fn get<T: serde::de::DeserializeOwned>(
        &self,
        collection: &str,
        oid: Uuid,
    ) -> Result<T, MidpointError> {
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
        serde_json::from_slice(&body).map_err(|_| MidpointError::InvalidResponse)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
