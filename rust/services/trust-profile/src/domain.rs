use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustProfileStatus {
    Draft,
    Active,
    Suspended,
    Archived,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustProfileType {
    Icao,
    Aamva,
    Eudi,
    Custom,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ComplianceStatus {
    Compliant,
    NeedsAttention,
    SetupRequired,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustSourceType {
    TrustList,
    PinnedIssuer,
    RootCa,
    PkdUrl,
    RegisteredVerifier,
    ManagedFlowVerifier,
    #[serde(rename = "REGISTRY")]
    LegacyRegistry,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustPurpose {
    CredentialIssuer,
    PresentationVerifier,
    MachineIdentityCa,
    ManufacturerEndorser,
    AttestationVerifier,
    DeploymentAuthority,
    EvidenceSigner,
}

impl TrustPurpose {
    #[must_use]
    pub const fn is_machine_identity(self) -> bool {
        !matches!(self, Self::CredentialIssuer | Self::PresentationVerifier)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustedAssertionFormat {
    X509Certificate,
    Eat,
    TpmQuote,
    Jwt,
    Cwt,
    Custom,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RevocationCheckMode {
    HardFail,
    SoftFail,
    #[serde(alias = "OFF")]
    Skip,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IssuerEntityType {
    Organization,
    Government,
    Device,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IssuerEntityComplianceStatus {
    Accredited,
    Compliant,
    Suspended,
    Revoked,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustRelationshipStatus {
    Trusted,
    Denied,
    UnderReview,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CascadeRevocationPolicy {
    AutoCascade,
    Manual,
    NotifyOnly,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustAnchorType {
    Csca,
    Dsc,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RegistryOperation {
    Add,
    Remove,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RegistrySource {
    IcaoPkd,
    Aamva,
    EudiLotl,
    Manual,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RegistryImportType {
    IcaoPkd,
    EuTrustList,
    Aamva,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TrustSource {
    pub id: Uuid,
    pub name: String,
    pub source_type: TrustSourceType,
    pub url: Option<String>,
    pub certificate_pem: Option<String>,
    pub issuer_did: Option<String>,
    pub purposes: Option<Vec<TrustPurpose>>,
    pub description: Option<String>,
    pub pinned_certificates: Vec<String>,
    pub refresh_interval_hours: u16,
    pub enabled: bool,
    pub registry_sync: Option<Value>,
    pub registry_sync_token: Option<String>,
    pub registry_sequence: u64,
    pub registry_entries: Map<String, Value>,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    pub registry_last_synced_at: Option<OffsetDateTime>,
    #[serde(flatten)]
    pub extensions: Map<String, Value>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub struct ValidationRules {
    pub allowed_algorithms: Vec<String>,
    pub min_key_size_rsa: u16,
    pub min_key_size_ec: u16,
    pub require_key_usage: bool,
    pub max_chain_depth: u8,
    pub allow_self_signed: bool,
    #[serde(flatten)]
    pub extensions: Map<String, Value>,
}

/// Explicit certificate authority semantics. Absence marks a legacy profile;
/// it never silently selects a policy for governed certificate verification.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificatePolicy {
    pub trust_anchor_validity: TrustAnchorPolicy,
    pub trust_anchor_constraints: TrustAnchorPolicy,
    pub direct_pin_self_signature: DirectPinSelfSignature,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustAnchorPolicy {
    SuppliedOnly,
    Always,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DirectPinSelfSignature {
    Require,
    NotRequired,
}

impl Default for ValidationRules {
    fn default() -> Self {
        Self {
            allowed_algorithms: vec!["ES256".into(), "ES384".into(), "EdDSA".into()],
            min_key_size_rsa: 2_048,
            min_key_size_ec: 256,
            require_key_usage: true,
            max_chain_depth: 5,
            allow_self_signed: false,
            extensions: Map::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "StoredRevocationPolicy")]
pub struct RevocationPolicy {
    pub check_mode: RevocationCheckMode,
    pub check_ocsp: bool,
    pub check_crl: bool,
    pub check_status_list: bool,
    pub offline_grace_period_hours: u16,
    pub cache_ttl_seconds: u64,
}

impl Default for RevocationPolicy {
    fn default() -> Self {
        Self {
            check_mode: RevocationCheckMode::HardFail,
            check_ocsp: true,
            check_crl: true,
            check_status_list: true,
            offline_grace_period_hours: 24,
            cache_ttl_seconds: 3600,
        }
    }
}

/// Read legacy hour-valued rows losslessly; new writes have one seconds value.
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StoredRevocationPolicy {
    check_mode: RevocationCheckMode,
    check_ocsp: bool,
    check_crl: bool,
    check_status_list: bool,
    offline_grace_period_hours: u16,
    cache_ttl_seconds: Option<u64>,
    cache_duration_hours: Option<u16>,
}

impl Default for StoredRevocationPolicy {
    fn default() -> Self {
        let default = RevocationPolicy::default();
        Self {
            check_mode: default.check_mode,
            check_ocsp: default.check_ocsp,
            check_crl: default.check_crl,
            check_status_list: default.check_status_list,
            offline_grace_period_hours: default.offline_grace_period_hours,
            cache_ttl_seconds: None,
            cache_duration_hours: None,
        }
    }
}

impl TryFrom<StoredRevocationPolicy> for RevocationPolicy {
    type Error = &'static str;
    fn try_from(stored: StoredRevocationPolicy) -> Result<Self, Self::Error> {
        let legacy = stored
            .cache_duration_hours
            .map(|hours| u64::from(hours) * 3600);
        if stored
            .cache_ttl_seconds
            .zip(legacy)
            .is_some_and(|(seconds, hours)| seconds != hours)
        {
            return Err("conflicting revocation cache durations");
        }
        Ok(Self {
            check_mode: stored.check_mode,
            check_ocsp: stored.check_ocsp,
            check_crl: stored.check_crl,
            check_status_list: stored.check_status_list,
            offline_grace_period_hours: stored.offline_grace_period_hours,
            cache_ttl_seconds: stored
                .cache_ttl_seconds
                .or(legacy)
                .unwrap_or(Self::default().cache_ttl_seconds),
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "StoredTimePolicy")]
pub struct TimePolicy {
    #[serde(rename = "clock_skew_seconds")]
    pub max_clock_skew_seconds: u32,
    pub max_credential_age_seconds: Option<u64>,
    pub require_not_before: bool,
    pub require_expiration: bool,
}

impl Default for TimePolicy {
    fn default() -> Self {
        Self {
            max_clock_skew_seconds: 300,
            max_credential_age_seconds: None,
            require_not_before: true,
            require_expiration: true,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StoredTimePolicy {
    max_clock_skew_seconds: Option<u32>,
    clock_skew_seconds: Option<u32>,
    max_credential_age_seconds: Option<u64>,
    credential_freshness_hours: Option<u32>,
    require_not_before: bool,
    require_expiration: bool,
}

impl Default for StoredTimePolicy {
    fn default() -> Self {
        let default = TimePolicy::default();
        Self {
            max_clock_skew_seconds: None,
            clock_skew_seconds: None,
            max_credential_age_seconds: None,
            credential_freshness_hours: None,
            require_not_before: default.require_not_before,
            require_expiration: default.require_expiration,
        }
    }
}

impl TryFrom<StoredTimePolicy> for TimePolicy {
    type Error = &'static str;
    fn try_from(stored: StoredTimePolicy) -> Result<Self, Self::Error> {
        if stored
            .clock_skew_seconds
            .zip(stored.max_clock_skew_seconds)
            .is_some_and(|(current, old)| current != old)
        {
            return Err("conflicting clock skew settings");
        }
        let legacy = stored
            .credential_freshness_hours
            .map(|hours| u64::from(hours) * 3600);
        if stored
            .max_credential_age_seconds
            .zip(legacy)
            .is_some_and(|(seconds, hours)| seconds != hours)
        {
            return Err("conflicting credential freshness windows");
        }
        let max_credential_age_seconds = stored.max_credential_age_seconds.or(legacy);
        if max_credential_age_seconds == Some(0) {
            return Err("credential freshness must be positive");
        }
        Ok(Self {
            max_clock_skew_seconds: stored
                .clock_skew_seconds
                .or(stored.max_clock_skew_seconds)
                .unwrap_or(Self::default().max_clock_skew_seconds),
            max_credential_age_seconds,
            require_not_before: stored.require_not_before,
            require_expiration: stored.require_expiration,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TrustProfile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_policy: Option<CertificatePolicy>,
    pub id: Uuid,
    pub organization_id: String,
    pub name: String,
    pub description: Option<String>,
    pub status: TrustProfileStatus,
    pub profile_type: TrustProfileType,
    pub compliance_status: ComplianceStatus,
    pub trust_purposes: Option<Vec<TrustPurpose>>,
    pub trust_sources: Vec<TrustSource>,
    pub validation_rules: ValidationRules,
    pub allowed_issuers: Option<Vec<String>>,
    pub denied_issuers: Option<Vec<String>>,
    pub system_issuer_overrides: Map<String, Value>,
    pub compatible_compliance_codes: Vec<String>,
    pub verification_policy_set_id: Option<String>,
    pub auto_generated: bool,
    pub revocation_policy: RevocationPolicy,
    pub revocation_profile_id: Option<String>,
    pub time_policy: TimePolicy,
    pub supported_formats: Vec<String>,
    pub trusted_assertion_formats: Option<Vec<TrustedAssertionFormat>>,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub updated_at: OffsetDateTime,
}

impl TrustProfile {
    pub fn activate(&mut self, now: OffsetDateTime) {
        self.status = TrustProfileStatus::Active;
        self.updated_at = now;
    }

    pub fn suspend(&mut self, now: OffsetDateTime) {
        self.status = TrustProfileStatus::Suspended;
        self.updated_at = now;
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TrustFramework {
    pub id: Uuid,
    pub code: String,
    pub display_name: String,
    pub description: Option<String>,
    pub pkd_endpoints: Vec<String>,
    pub default_algorithms: Vec<String>,
    pub default_formats: Vec<String>,
    pub validation_ruleset: Value,
    pub sync_config: Value,
    pub is_system: bool,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub updated_at: OffsetDateTime,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OrganizationTrustProfile {
    pub id: Uuid,
    pub organization_id: String,
    pub framework_id: Uuid,
    pub name: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub enabled: bool,
    pub use_case_tags: Vec<String>,
    pub compliance_status: ComplianceStatus,
    pub auto_generated: bool,
    pub revocation_policy: Option<Value>,
    pub time_policy: Option<Value>,
    pub allowed_algorithms: Option<Vec<String>>,
    pub allowed_formats: Option<Vec<String>>,
    pub allowed_issuers: Option<Vec<String>>,
    pub denied_issuers: Option<Vec<String>>,
    pub jurisdiction_filter: Option<Vec<String>>,
    pub metadata: Value,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub updated_at: OffsetDateTime,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TrustRegistryEntry {
    pub id: Uuid,
    pub anchor_type: TrustAnchorType,
    pub operation: RegistryOperation,
    pub country_code: String,
    pub certificate_pem: Option<String>,
    pub subject_key_id: Option<String>,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    pub not_before: Option<OffsetDateTime>,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    pub not_after: Option<OffsetDateTime>,
    pub source: RegistrySource,
    pub framework_code: Option<String>,
    pub sequence: u64,
    pub is_current: bool,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub updated_at: OffsetDateTime,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IssuerEntity {
    pub id: Uuid,
    pub organization_id: Option<String>,
    pub issuer_id: String,
    pub issuer_type: IssuerEntityType,
    pub display_name: String,
    pub description: Option<String>,
    pub is_system_issuer: bool,
    pub compliance_status: IssuerEntityComplianceStatus,
    pub accreditation_body: Option<String>,
    pub accreditations: Vec<String>,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    pub accreditation_date: Option<OffsetDateTime>,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub valid_from: OffsetDateTime,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    pub valid_until: Option<OffsetDateTime>,
    pub trust_anchor_id: Option<String>,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    pub revoked_at: Option<OffsetDateTime>,
    pub revocation_reason: Option<String>,
    pub revoked_by: Option<String>,
    pub metadata: Value,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub updated_at: OffsetDateTime,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TrustProfileIssuer {
    pub id: Uuid,
    pub trust_profile_id: Uuid,
    pub issuer_id: Uuid,
    pub trust_level: u8,
    pub relationship_status: TrustRelationshipStatus,
    pub cascade_revocation_policy: CascadeRevocationPolicy,
    pub metadata: Value,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub updated_at: OffsetDateTime,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RegistryImportSource {
    pub id: Uuid,
    pub trust_profile_id: Uuid,
    pub registry_type: RegistryImportType,
    pub registry_name: String,
    pub registry_url: Option<String>,
    pub enabled: bool,
    pub sync_enabled: bool,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    pub last_synced_at: Option<OffsetDateTime>,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    pub next_sync_at: Option<OffsetDateTime>,
    pub sync_interval_hours: u16,
    pub credential_format_filter: Vec<String>,
    pub metadata: Value,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub updated_at: OffsetDateTime,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RegistryImportedIssuer {
    pub id: Uuid,
    pub registry_source_id: Uuid,
    pub trust_profile_id: Uuid,
    pub issuer_did: String,
    pub issuer_name: Option<String>,
    pub country_code: Option<String>,
    pub issuer_type: Option<String>,
    pub verification_keys: Vec<Value>,
    pub credential_templates: Vec<Value>,
    pub status: String,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub imported_at: OffsetDateTime,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    pub valid_from: Option<OffsetDateTime>,
    #[serde(default, with = "marty_service_contracts::utc_timestamp::option")]
    pub valid_until: Option<OffsetDateTime>,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub created_at: OffsetDateTime,
    #[serde(with = "marty_service_contracts::utc_timestamp")]
    pub updated_at: OffsetDateTime,
}
