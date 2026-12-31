use std::collections::BTreeMap;

use mmf_push::{sign_event, PushError, WebhookDestinationRegistry};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{CALLBACK_EVENT_TYPE, CALLBACK_MAX_ATTEMPTS, CALLBACK_RETENTION_SECONDS};

pub const CALLBACK_AUDIENCE: &str = "marty-auth-service";

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CallbackEvent {
    pub event_id: String,
    pub flow_instance_id: String,
    pub organization_id: String,
    pub destination_url: String,
    pub audience: String,
    pub event_type: String,
    pub payload: Value,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub max_attempts: u32,
}

impl CallbackEvent {
    pub fn new(
        flow_instance_id: impl Into<String>,
        organization_id: impl Into<String>,
        destination_url: impl Into<String>,
        payload: Value,
        created_at_ms: u64,
        destinations: &WebhookDestinationRegistry,
    ) -> Result<Self, PushError> {
        Self::new_with_retention(
            flow_instance_id,
            organization_id,
            destination_url,
            payload,
            created_at_ms,
            destinations,
            CALLBACK_RETENTION_SECONDS,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_retention(
        flow_instance_id: impl Into<String>,
        organization_id: impl Into<String>,
        destination_url: impl Into<String>,
        payload: Value,
        created_at_ms: u64,
        destinations: &WebhookDestinationRegistry,
        retention_seconds: u64,
    ) -> Result<Self, PushError> {
        let flow_instance_id = flow_instance_id.into();
        let organization_id = organization_id.into();
        let destination_url = destination_url.into();
        if flow_instance_id.trim().is_empty()
            || organization_id.trim().is_empty()
            || !payload.is_object()
        {
            return Err(PushError::InvalidConfiguration(
                "callback requires flow, organization, and object payload".into(),
            ));
        }
        destinations.require(&organization_id, &destination_url)?;
        Ok(Self {
            event_id: flow_instance_id.clone(),
            flow_instance_id,
            organization_id,
            destination_url,
            audience: CALLBACK_AUDIENCE.into(),
            event_type: CALLBACK_EVENT_TYPE.into(),
            payload,
            created_at_ms,
            expires_at_ms: created_at_ms.saturating_add(retention_seconds.saturating_mul(1_000)),
            max_attempts: CALLBACK_MAX_ATTEMPTS,
        })
    }

    pub fn with_max_attempts(mut self, max_attempts: u32) -> Result<Self, PushError> {
        if !(1..=32).contains(&max_attempts) {
            return Err(PushError::InvalidConfiguration(
                "invalid callback attempt limit".into(),
            ));
        }
        self.max_attempts = max_attempts;
        Ok(self)
    }

    pub(crate) fn validate_for(
        &self,
        flow_id: &str,
        organization_id: &str,
    ) -> Result<(), crate::RepositoryError> {
        if self.event_id != flow_id
            || self.flow_instance_id != flow_id
            || self.organization_id != organization_id
            || self.destination_url.trim().is_empty()
            || self.audience != CALLBACK_AUDIENCE
            || self.event_type != CALLBACK_EVENT_TYPE
            || self.expires_at_ms <= self.created_at_ms
            || !(1..=32).contains(&self.max_attempts)
            || !self.payload.is_object()
        {
            return Err(crate::RepositoryError::Storage(
                "invalid callback for terminal flow".into(),
            ));
        }
        crate::checked_public_record(&self.payload)?;
        Ok(())
    }

    pub fn delivery_headers(
        &self,
        secret: &str,
        timestamp: &str,
        attempt_count: u32,
    ) -> Result<BTreeMap<String, String>, PushError> {
        let signature = sign_event(
            secret,
            &self.audience,
            &self.event_type,
            &self.event_id,
            timestamp,
            &self.payload,
        )?;
        Ok(BTreeMap::from([
            ("Content-Type".into(), "application/json".into()),
            ("X-MIP-Audience".into(), self.audience.clone()),
            ("X-MIP-Event".into(), self.event_type.clone()),
            ("X-MIP-Event-Id".into(), self.event_id.clone()),
            ("X-MIP-Timestamp".into(), timestamp.into()),
            ("X-MIP-Delivery-Attempt".into(), attempt_count.to_string()),
            ("X-MIP-Signature".into(), signature),
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_callback_event_preserves_authority_and_limits() {
        let registry =
            WebhookDestinationRegistry::parse("org|https://example.invalid/callback").unwrap();
        let event = CallbackEvent::new(
            "flow",
            "org",
            "https://example.invalid/callback",
            serde_json::json!({}),
            1_000,
            &registry,
        )
        .unwrap()
        .with_max_attempts(3)
        .unwrap();
        assert!(event.validate_for("flow", "org").is_ok());
        assert!(event.validate_for("flow", "other").is_err());
        assert!(event.validate_for("different", "org").is_err());
        let mut modified = event.clone();
        modified.audience = "other-audience".into();
        assert!(modified.validate_for("flow", "org").is_err());
        modified = event.clone();
        modified.expires_at_ms = modified.created_at_ms;
        assert!(modified.validate_for("flow", "org").is_err());
        assert!(event.with_max_attempts(33).is_err());
    }
}
