//! Shared transport policy metadata and wire-contract primitives.
//! Authorization, public errors and operations stay at service adapters.

pub mod application_approval;
pub mod flow_context;
pub mod integration_secret;
pub mod oidc_assurance;
pub mod oidc_provider_registry;
pub mod organization_defaults;
pub mod trust_profile;
pub mod utc_timestamp;
