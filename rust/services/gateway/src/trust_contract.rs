use marty_service_contracts::trust_profile::{
    CREATE_FIELDS as TRUST_PROFILE_FIELDS, ISSUER_UPDATE_FIELDS, RELATIONSHIP_UPDATE_FIELDS,
    UPDATE_FIELDS as TRUST_PROFILE_UPDATE_FIELDS,
};
use std::collections::BTreeSet;

use serde_json::{json, Map, Value};

#[derive(Debug)]
pub struct TrustContractError;

#[derive(Clone, Copy)]
pub enum ResponseKind {
    TrustProfile,
    RegistrySync,
    IssuerEntity,
    TrustProfileIssuer,
}

const TRUST_PURPOSES: &[&str] = &[
    "PRESENTATION_VERIFIER",
    "CREDENTIAL_ISSUER",
    "MACHINE_IDENTITY_CA",
    "MANUFACTURER_ENDORSER",
    "ATTESTATION_VERIFIER",
    "DEPLOYMENT_AUTHORITY",
    "EVIDENCE_SIGNER",
];
const MACHINE_TRUST_PURPOSES: &[&str] = &[
    "MACHINE_IDENTITY_CA",
    "MANUFACTURER_ENDORSER",
    "ATTESTATION_VERIFIER",
    "DEPLOYMENT_AUTHORITY",
    "EVIDENCE_SIGNER",
];
const TRUSTED_ASSERTION_FORMATS: &[&str] = &[
    "X509_CERTIFICATE",
    "EAT",
    "TPM_QUOTE",
    "JWT",
    "CWT",
    "CUSTOM",
];
const CREDENTIAL_FORMATS: &[&str] = &["MDOC", "SD_JWT_VC", "VC_JWT", "JSON_LD", "VDS_NC"];

const ISSUER_CREATE_FIELDS: &[&str] = &[
    "organization_id",
    "issuer_id",
    "issuer_type",
    "display_name",
    "description",
    "compliance_status",
    "accreditation_body",
    "accreditations",
    "accreditation_date",
    "valid_from",
    "valid_until",
    "trust_anchor_id",
    "metadata",
];

const RELATIONSHIP_FIELDS: &[&str] = &[
    "issuer_id",
    "trust_level",
    "relationship_status",
    "cascade_revocation_policy",
    "metadata",
];

const PRIVATE_CUSTODY_FIELDS: &[&str] = &[
    "issuer_algorithm",
    "issuer_profile_id",
    "issuer_key_id",
    "key_access_mode",
    "key_binding",
    "key_management",
    "key_name",
    "key_reference",
    "key_version",
    "kms_arn",
    "kms_provider",
    "kms_region",
    "managed_key_id",
    "provider",
    "service_id",
    "signing_agent_auth",
    "signing_agent_url",
    "signing_key_reference",
    "signing_service_id",
    "transit_mount",
    "verification_method_id",
];
const PRIVATE_JWK_FIELDS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

pub fn canonicalize_request(
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Option<Vec<u8>>, TrustContractError> {
    let operation = request_operation(method, path);
    let Some(operation) = operation else {
        return Ok(None);
    };
    let value = serde_json::from_slice::<Value>(body).map_err(|_| TrustContractError)?;
    let canonical = match operation {
        RequestOperation::TrustProfileCreate => canonicalize_trust_profile(value, false)?,
        RequestOperation::TrustProfileUpdate => canonicalize_trust_profile(value, true)?,
        RequestOperation::IssuerCreate => canonicalize_issuer_create(value)?,
        RequestOperation::IssuerUpdate => canonicalize_issuer_update(value)?,
        RequestOperation::RelationshipCreate => canonicalize_relationship_create(value)?,
        RequestOperation::RelationshipUpdate => canonicalize_relationship_update(value)?,
    };
    serde_json::to_vec(&canonical)
        .map(Some)
        .map_err(|_| TrustContractError)
}

pub fn response_shape(method: &str, path: &str) -> Option<(ResponseKind, bool)> {
    if path == "/v1/trust-profiles" {
        return match method {
            "GET" => Some((ResponseKind::TrustProfile, true)),
            "POST" => Some((ResponseKind::TrustProfile, false)),
            _ => None,
        };
    }
    if registry_sync(path) && method == "POST" {
        return Some((ResponseKind::RegistrySync, false));
    }
    if direct_child(path, "/v1/trust-profiles/") && matches!(method, "GET" | "PATCH") {
        return Some((ResponseKind::TrustProfile, false));
    }
    if profile_lifecycle(path) && method == "POST" {
        return Some((ResponseKind::TrustProfile, false));
    }
    if path == "/v1/issuer-entities" {
        return match method {
            "GET" => Some((ResponseKind::IssuerEntity, true)),
            "POST" => Some((ResponseKind::IssuerEntity, false)),
            _ => None,
        };
    }
    if direct_child(path, "/v1/issuer-entities/") && matches!(method, "GET" | "PATCH") {
        return Some((ResponseKind::IssuerEntity, false));
    }
    if relationship_collection(path) {
        return match method {
            "GET" => Some((ResponseKind::TrustProfileIssuer, true)),
            "POST" => Some((ResponseKind::TrustProfileIssuer, false)),
            _ => None,
        };
    }
    if relationship_member(path) && matches!(method, "GET" | "PATCH") {
        return Some((ResponseKind::TrustProfileIssuer, false));
    }
    None
}

pub fn project_response(
    value: Value,
    kind: ResponseKind,
    many: bool,
) -> Result<Value, TrustContractError> {
    if many {
        return value
            .as_array()
            .ok_or(TrustContractError)?
            .iter()
            .cloned()
            .map(|item| project_one(item, kind))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array);
    }
    project_one(value, kind)
}

#[derive(Clone, Copy)]
enum RequestOperation {
    TrustProfileCreate,
    TrustProfileUpdate,
    IssuerCreate,
    IssuerUpdate,
    RelationshipCreate,
    RelationshipUpdate,
}

fn request_operation(method: &str, path: &str) -> Option<RequestOperation> {
    if method == "POST" && path == "/v1/trust-profiles" {
        Some(RequestOperation::TrustProfileCreate)
    } else if method == "PATCH" && direct_child(path, "/v1/trust-profiles/") {
        Some(RequestOperation::TrustProfileUpdate)
    } else if method == "POST" && path == "/v1/issuer-entities" {
        Some(RequestOperation::IssuerCreate)
    } else if method == "PATCH" && direct_child(path, "/v1/issuer-entities/") {
        Some(RequestOperation::IssuerUpdate)
    } else if method == "POST" && relationship_collection(path) {
        Some(RequestOperation::RelationshipCreate)
    } else if method == "PATCH" && relationship_member(path) {
        Some(RequestOperation::RelationshipUpdate)
    } else {
        None
    }
}

fn direct_child(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|tail| !tail.is_empty() && !tail.contains('/'))
}

fn relationship_collection(path: &str) -> bool {
    let Some(tail) = path.strip_prefix("/v1/trust-profiles/") else {
        return false;
    };
    let segments = tail.split('/').collect::<Vec<_>>();
    segments.len() == 2 && !segments[0].is_empty() && segments[1] == "issuers"
}

fn relationship_member(path: &str) -> bool {
    let Some(tail) = path.strip_prefix("/v1/trust-profiles/") else {
        return false;
    };
    let segments = tail.split('/').collect::<Vec<_>>();
    segments.len() == 3
        && !segments[0].is_empty()
        && segments[1] == "issuers"
        && !segments[2].is_empty()
}

fn profile_lifecycle(path: &str) -> bool {
    path.strip_prefix("/v1/trust-profiles/")
        .is_some_and(|tail| {
            let segments = tail.split('/').collect::<Vec<_>>();
            segments.len() == 2
                && !segments[0].is_empty()
                && matches!(segments[1], "activate" | "suspend")
        })
}

fn registry_sync(path: &str) -> bool {
    path.strip_prefix("/v1/trust-profiles/")
        .is_some_and(|tail| {
            let segments = tail.split('/').collect::<Vec<_>>();
            segments.len() == 2 && !segments[0].is_empty() && segments[1] == "registry-sync"
        })
}

fn object(value: Value, allowed: &[&str]) -> Result<Map<String, Value>, TrustContractError> {
    let value = value.as_object().cloned().ok_or(TrustContractError)?;
    if value.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(TrustContractError);
    }
    Ok(value)
}

fn canonicalize_issuer_create(value: Value) -> Result<Value, TrustContractError> {
    let mut value = object(value, ISSUER_CREATE_FIELDS)?;
    required_string(&value, "organization_id", 0, usize::MAX)?;
    required_string(&value, "issuer_id", 1, 512)?;
    required_string(&value, "display_name", 1, 256)?;
    value.entry("issuer_type").or_insert(json!("ORGANIZATION"));
    value.entry("description").or_insert(Value::Null);
    value
        .entry("compliance_status")
        .or_insert(json!("COMPLIANT"));
    value.entry("accreditation_body").or_insert(Value::Null);
    value.entry("accreditations").or_insert_with(|| json!([]));
    value.entry("accreditation_date").or_insert(Value::Null);
    value.entry("valid_from").or_insert(Value::Null);
    value.entry("valid_until").or_insert(Value::Null);
    value.entry("trust_anchor_id").or_insert(Value::Null);
    value.entry("metadata").or_insert_with(|| json!({}));
    validate_enum(
        &value,
        "issuer_type",
        &["ORGANIZATION", "GOVERNMENT", "DEVICE"],
        false,
    )?;
    validate_enum(
        &value,
        "compliance_status",
        &["ACCREDITED", "COMPLIANT", "SUSPENDED"],
        false,
    )?;
    optional_string(&value, "description", 1024, true)?;
    optional_string(&value, "accreditation_body", 256, true)?;
    for field in [
        "accreditation_date",
        "valid_from",
        "valid_until",
        "trust_anchor_id",
    ] {
        optional_string(&value, field, usize::MAX, true)?;
    }
    normalize_accreditations(&mut value, "accreditations", false)?;
    validate_metadata(value.get("metadata"), false)?;
    Ok(Value::Object(value))
}

fn canonicalize_trust_profile(value: Value, update: bool) -> Result<Value, TrustContractError> {
    let mut value = object(
        value,
        if update {
            TRUST_PROFILE_UPDATE_FIELDS
        } else {
            TRUST_PROFILE_FIELDS
        },
    )?;
    if !update {
        required_string(&value, "organization_id", 1, 255)?;
        required_string(&value, "name", 1, 255)?;
        value.entry("description").or_insert(Value::Null);
        value.entry("profile_type").or_insert(json!("CUSTOM"));
        value
            .entry("compliance_status")
            .or_insert(json!("SETUP_REQUIRED"));
        value.entry("trust_sources").or_insert_with(|| json!([]));
        value.entry("validation_rules").or_insert(Value::Null);
        for field in [
            "allowed_algorithms",
            "min_key_size_rsa",
            "min_key_size_ec",
            "require_key_usage",
            "max_chain_depth",
            "allow_self_signed",
            "revocation_policy",
            "revocation_profile_id",
            "time_policy",
            "allowed_issuers",
            "denied_issuers",
            "verification_policy_set_id",
        ] {
            value.entry(field).or_insert(Value::Null);
        }
        value
            .entry("system_issuer_overrides")
            .or_insert_with(|| json!({}));
        value
            .entry("compatible_compliance_codes")
            .or_insert_with(|| json!([]));
        value.entry("auto_generated").or_insert(json!(false));
    }
    validate_trust_profile_fields(&mut value, update)?;
    Ok(Value::Object(value))
}

fn validate_trust_profile_fields(
    value: &mut Map<String, Value>,
    update: bool,
) -> Result<(), TrustContractError> {
    validate_enum_array(value.get("trust_purposes"), update, TRUST_PURPOSES)?;
    validate_enum_array(
        value.get("trusted_assertion_formats"),
        update,
        TRUSTED_ASSERTION_FORMATS,
    )?;
    if !update {
        let purposes = value.get("trust_purposes").and_then(Value::as_array);
        let credential_purpose = purposes.is_none_or(|purposes| {
            purposes
                .iter()
                .any(|purpose| purpose.as_str() == Some("CREDENTIAL_ISSUER"))
        });
        let machine_purpose = purposes.is_some_and(|purposes| {
            purposes.iter().any(|purpose| {
                purpose
                    .as_str()
                    .is_some_and(|purpose| MACHINE_TRUST_PURPOSES.contains(&purpose))
            })
        });
        if credential_purpose {
            value
                .entry("supported_formats")
                .or_insert_with(|| json!(["SD_JWT_VC", "MDOC"]));
        }
        if machine_purpose && !value.contains_key("trusted_assertion_formats") {
            return Err(TrustContractError);
        }
    }
    validate_enum_array(value.get("supported_formats"), false, CREDENTIAL_FORMATS)?;
    for (field, maximum) in [
        ("name", 255),
        ("description", 2000),
        ("profile_type", 50),
        ("compliance_status", 50),
        ("revocation_profile_id", usize::MAX),
        ("verification_policy_set_id", usize::MAX),
    ] {
        if field == "name" && value.contains_key(field) && !value[field].is_null() {
            required_string(value, field, 1, maximum)?;
        } else {
            optional_string(value, field, maximum, true)?;
        }
    }
    if let Some(sources) = value.get_mut("trust_sources") {
        if !sources.is_null() {
            let sources = sources.as_array_mut().ok_or(TrustContractError)?;
            for source in sources {
                *source = canonicalize_trust_source(source.take())?;
            }
        } else if !update {
            return Err(TrustContractError);
        }
    }
    if let Some(rules) = value.get_mut("validation_rules") {
        if !rules.is_null() {
            *rules = canonicalize_validation_rules(rules.take())?;
        }
    }
    if let Some(policy) = value
        .get("certificate_policy")
        .filter(|policy| !policy.is_null())
    {
        validate_certificate_policy(policy)?;
    }
    if let Some(services) = value
        .get("revocation_services")
        .filter(|services| !services.is_null())
    {
        validate_revocation_services(services)?;
    }
    if let Some(policy) = value.get_mut("revocation_policy") {
        if !policy.is_null() {
            let mut policy = object(
                policy.take(),
                &[
                    "check_mode",
                    "check_ocsp",
                    "check_crl",
                    "check_status_list",
                    "cache_ttl_seconds",
                    "cache_duration_hours",
                    "offline_grace_period_hours",
                ],
            )?;
            for field in ["check_ocsp", "check_crl", "check_status_list"] {
                validate_boolean(policy.get(field), false)?;
            }
            for field in [
                "cache_ttl_seconds",
                "cache_duration_hours",
                "offline_grace_period_hours",
            ] {
                if policy
                    .get(field)
                    .is_some_and(|value| !value.is_null() && !value.is_u64())
                {
                    return Err(TrustContractError);
                }
            }
            policy.entry("check_mode").or_insert(json!("HARD_FAIL"));
            validate_enum(
                &policy,
                "check_mode",
                &["HARD_FAIL", "SOFT_FAIL", "SKIP"],
                false,
            )?;
            value.insert("revocation_policy".into(), Value::Object(policy));
        }
    }
    if let Some(policy) = value.get_mut("time_policy") {
        if !policy.is_null() {
            *policy = canonicalize_time_policy(policy.take())?;
        }
    }
    for field in [
        "allowed_algorithms",
        "supported_formats",
        "allowed_issuers",
        "denied_issuers",
        "compatible_compliance_codes",
    ] {
        validate_string_array(value.get(field), true)?;
    }
    for field in ["min_key_size_rsa", "min_key_size_ec", "max_chain_depth"] {
        validate_integer(value.get(field), true)?;
    }
    for field in ["require_key_usage", "allow_self_signed", "auto_generated"] {
        validate_boolean(value.get(field), true)?;
    }
    if let Some(overrides) = value.get("system_issuer_overrides") {
        if !overrides.is_null() {
            validate_metadata(Some(overrides), false)?;
            let overrides = overrides.as_object().ok_or(TrustContractError)?;
            if overrides.values().any(|value| !value.is_object()) {
                return Err(TrustContractError);
            }
        }
    }
    Ok(())
}

fn verifier_registration_field(value: &Value) -> Option<&'static str> {
    match value.get("source_type")?.as_str()? {
        "REGISTERED_VERIFIER" => Some("registered_verifier"),
        "MANAGED_FLOW_VERIFIER" => Some("managed_flow_verifier"),
        _ => None,
    }
}

fn validate_verifier_source(
    value: &Value,
    field: &str,
    readback: bool,
) -> Result<(), TrustContractError> {
    use marty_oid4vp_contract::wallet_verifier::{ManagedFlowVerifier, RegisteredVerifier};
    let fields = object(
        value.clone(),
        &[
            "id",
            "source_type",
            "enabled",
            "purposes",
            "description",
            field,
        ],
    )?;
    if fields.get("purposes") != Some(&json!(["PRESENTATION_VERIFIER"])) {
        return Err(TrustContractError);
    }
    optional_string(&fields, "description", 256, true)?;
    if readback || fields.contains_key("id") {
        let id = required_string(&fields, "id", 36, 36)?;
        if uuid::Uuid::parse_str(id)
            .map_err(|_| TrustContractError)?
            .is_nil()
        {
            return Err(TrustContractError);
        }
    }
    if readback && !fields.contains_key("enabled") {
        return Err(TrustContractError);
    }
    validate_boolean(fields.get("enabled"), false)?;
    let registration = fields.get(field).ok_or(TrustContractError)?;
    validate_metadata(Some(registration), false)?;
    match field {
        "registered_verifier" => serde_json::from_value::<RegisteredVerifier>(registration.clone())
            .map_err(|_| TrustContractError)?
            .validate()
            .map_err(|_| TrustContractError),
        "managed_flow_verifier" => {
            serde_json::from_value::<ManagedFlowVerifier>(registration.clone())
                .map_err(|_| TrustContractError)?
                .validate()
                .map_err(|_| TrustContractError)
        }
        _ => Err(TrustContractError),
    }
}

fn canonicalize_trust_source(value: Value) -> Result<Value, TrustContractError> {
    if let Some(field) = verifier_registration_field(&value) {
        validate_verifier_source(&value, field, false)?;
        return Ok(value);
    }
    let mut value = object(
        value,
        &[
            "source_type",
            "enabled",
            "url",
            "certificate_pem",
            "issuer_did",
            "organization_id",
            "verification_method_ids",
            "did_resolution",
            "purposes",
            "description",
            "registry_sync",
        ],
    )?;
    if [
        "organization_id",
        "verification_method_ids",
        "did_resolution",
    ]
    .iter()
    .any(|field| value.contains_key(*field))
    {
        let did = required_string(&value, "issuer_did", 1, usize::MAX)?;
        let organization = value
            .get("organization_id")
            .map(|v| v.as_str().ok_or(TrustContractError))
            .transpose()?;
        let pins = value
            .get("verification_method_ids")
            .map(|v| {
                serde_json::from_value::<Vec<String>>(v.clone()).map_err(|_| TrustContractError)
            })
            .transpose()?
            .unwrap_or_default();
        marty_issuer_key_resolution::policy::validate_source_controls(did, organization, &pins)
            .map_err(|_| TrustContractError)?;
        if let Some(policy) = value.get("did_resolution") {
            serde_json::from_value::<marty_issuer_key_resolution::policy::DidResolutionPolicy>(
                policy.clone(),
            )
            .map_err(|_| TrustContractError)?;
        }
    }
    validate_boolean(value.get("enabled"), false)?;
    let source_type = required_string(&value, "source_type", 0, usize::MAX)?.to_uppercase();
    if !["TRUST_LIST", "PINNED_ISSUER", "ROOT_CA", "PKD_URL"].contains(&source_type.as_str()) {
        return Err(TrustContractError);
    }
    value.insert("source_type".into(), Value::String(source_type.clone()));
    for field in [
        "url",
        "certificate_pem",
        "issuer_did",
        "description",
        "registry_sync",
    ] {
        value.entry(field).or_insert(Value::Null);
    }
    optional_string(&value, "description", 256, true)?;
    validate_enum_array(value.get("purposes"), false, TRUST_PURPOSES)?;
    let selectors = ["url", "certificate_pem", "issuer_did"]
        .iter()
        .filter(|field| value.get(**field).is_some_and(|entry| !entry.is_null()))
        .count();
    if selectors != 1 {
        return Err(TrustContractError);
    }
    if let Some(url) = value.get("url").and_then(Value::as_str) {
        validate_registry_url(url)?;
    } else if value.get("url").is_some_and(|url| !url.is_null()) {
        return Err(TrustContractError);
    }
    if let Some(certificate) = value.get("certificate_pem").and_then(Value::as_str) {
        if !certificate.starts_with("-----BEGIN CERTIFICATE-----") {
            return Err(TrustContractError);
        }
    } else if value
        .get("certificate_pem")
        .is_some_and(|certificate| !certificate.is_null())
    {
        return Err(TrustContractError);
    }
    if let Some(did) = value.get("issuer_did").and_then(Value::as_str) {
        if !did.starts_with("did:") {
            return Err(TrustContractError);
        }
    } else if value.get("issuer_did").is_some_and(|did| !did.is_null()) {
        return Err(TrustContractError);
    }
    let registry_kind = matches!(source_type.as_str(), "TRUST_LIST" | "PKD_URL");
    let has_url = value.get("url").is_some_and(|url| !url.is_null());
    match value.get_mut("registry_sync") {
        Some(sync) if !sync.is_null() => {
            if !registry_kind || !has_url {
                return Err(TrustContractError);
            }
            let config = object(sync.take(), &["protocol", "refresh_interval_hours"])?;
            required_enum(&config, "protocol", &["MARTY_TRUST_REGISTRY_SYNC_V1"])?;
            let interval = config
                .get("refresh_interval_hours")
                .and_then(Value::as_u64)
                .ok_or(TrustContractError)?;
            if !(1..=720).contains(&interval) {
                return Err(TrustContractError);
            }
            *sync = Value::Object(config);
        }
        _ if registry_kind && has_url => return Err(TrustContractError),
        _ => {}
    }
    Ok(Value::Object(value))
}

fn canonicalize_validation_rules(value: Value) -> Result<Value, TrustContractError> {
    let mut value = object(
        value,
        &[
            "allowed_algorithms",
            "min_key_size_rsa",
            "min_key_size_ec",
            "require_key_usage",
            "max_chain_depth",
            "allow_self_signed",
        ],
    )?;
    value
        .entry("allowed_algorithms")
        .or_insert_with(|| json!(["ES256", "ES384", "EdDSA"]));
    value.entry("min_key_size_rsa").or_insert(json!(2048));
    value.entry("min_key_size_ec").or_insert(json!(256));
    value.entry("require_key_usage").or_insert(json!(true));
    value.entry("max_chain_depth").or_insert(json!(5));
    value.entry("allow_self_signed").or_insert(json!(false));
    validate_string_array(value.get("allowed_algorithms"), false)?;
    for field in ["min_key_size_rsa", "min_key_size_ec", "max_chain_depth"] {
        validate_integer(value.get(field), false)?;
    }
    for field in ["require_key_usage", "allow_self_signed"] {
        validate_boolean(value.get(field), false)?;
    }
    Ok(Value::Object(value))
}

fn validate_certificate_policy(value: &Value) -> Result<(), TrustContractError> {
    let value = object(
        value.clone(),
        &[
            "trust_anchor_validity",
            "trust_anchor_constraints",
            "direct_pin_self_signature",
        ],
    )?;
    for field in ["trust_anchor_validity", "trust_anchor_constraints"] {
        required_enum(&value, field, &["SUPPLIED_ONLY", "ALWAYS"])?;
    }
    required_enum(
        &value,
        "direct_pin_self_signature",
        &["REQUIRE", "NOT_REQUIRED"],
    )
}

fn validate_revocation_services(value: &Value) -> Result<(), TrustContractError> {
    let value = object(
        value.clone(),
        &["enabled_methods", "auto_discover", "merge_discovered"],
    )?;
    let methods = value
        .get("enabled_methods")
        .and_then(Value::as_array)
        .ok_or(TrustContractError)?;
    let mut seen = BTreeSet::new();
    for method in methods {
        let method = method.as_str().ok_or(TrustContractError)?;
        if !["CRL", "OCSP", "STATUS_LIST"].contains(&method) || !seen.insert(method) {
            return Err(TrustContractError);
        }
    }
    for field in ["auto_discover", "merge_discovered"] {
        if value
            .get(field)
            .is_some_and(|value| value != &Value::Bool(false))
        {
            return Err(TrustContractError);
        }
    }
    Ok(())
}

fn canonicalize_time_policy(value: Value) -> Result<Value, TrustContractError> {
    let mut value = object(
        value,
        &[
            "clock_skew_seconds",
            "require_freshness",
            "freshness_window_seconds",
            "max_credential_age_seconds",
            "require_not_before",
            "require_expiration",
        ],
    )?;
    value.entry("clock_skew_seconds").or_insert(json!(300));
    value.entry("require_freshness").or_insert(json!(false));
    value
        .entry("freshness_window_seconds")
        .or_insert(Value::Null);
    let skew = value
        .get("clock_skew_seconds")
        .and_then(Value::as_u64)
        .ok_or(TrustContractError)?;
    if skew > 86_400 {
        return Err(TrustContractError);
    }
    for field in [
        "require_freshness",
        "require_not_before",
        "require_expiration",
    ] {
        validate_boolean(value.get(field), false)?;
    }
    let seconds = |field| -> Result<Option<u64>, TrustContractError> {
        value
            .get(field)
            .filter(|entry| !entry.is_null())
            .map(|entry| {
                entry
                    .as_u64()
                    .filter(|seconds| *seconds > 0)
                    .ok_or(TrustContractError)
            })
            .transpose()
    };
    let window = seconds("freshness_window_seconds")?;
    let maximum = seconds("max_credential_age_seconds")?;
    if window
        .zip(maximum)
        .is_some_and(|(left, right)| left != right)
        || (value.get("require_freshness") == Some(&Value::Bool(true))
            && window.or(maximum).is_none())
    {
        return Err(TrustContractError);
    }
    Ok(Value::Object(value))
}

fn canonicalize_issuer_update(value: Value) -> Result<Value, TrustContractError> {
    let mut value = object(value, ISSUER_UPDATE_FIELDS)?;
    required_string(&value, "organization_id", 0, usize::MAX)?;
    if value.len() == 1 {
        return Err(TrustContractError);
    }
    if value.contains_key("display_name") {
        required_string(&value, "display_name", 1, 256)?;
    }
    optional_string(&value, "description", 1024, true)?;
    optional_string(&value, "accreditation_body", 256, true)?;
    for field in [
        "accreditation_date",
        "valid_until",
        "trust_anchor_id",
        "revocation_reason",
    ] {
        optional_string(
            &value,
            field,
            if field == "revocation_reason" {
                512
            } else {
                usize::MAX
            },
            true,
        )?;
    }
    if value.contains_key("valid_from") {
        required_string(&value, "valid_from", 0, usize::MAX)?;
    }
    validate_enum(
        &value,
        "issuer_type",
        &["ORGANIZATION", "GOVERNMENT", "DEVICE"],
        true,
    )?;
    validate_enum(
        &value,
        "compliance_status",
        &["ACCREDITED", "COMPLIANT", "SUSPENDED", "REVOKED"],
        true,
    )?;
    if value.contains_key("accreditations") {
        normalize_accreditations(&mut value, "accreditations", false)?;
    }
    if value.contains_key("metadata") {
        validate_metadata(value.get("metadata"), false)?;
    }
    let status = value.get("compliance_status").and_then(Value::as_str);
    let reason = value
        .get("revocation_reason")
        .and_then(Value::as_str)
        .filter(|reason| !reason.is_empty());
    if status == Some("REVOKED") && reason.is_none() {
        return Err(TrustContractError);
    }
    if value
        .get("revocation_reason")
        .is_some_and(|reason| !reason.is_null())
        && status != Some("REVOKED")
    {
        return Err(TrustContractError);
    }
    Ok(Value::Object(value))
}

fn canonicalize_relationship_create(value: Value) -> Result<Value, TrustContractError> {
    let mut value = object(value, RELATIONSHIP_FIELDS)?;
    let issuer_id = required_string(&value, "issuer_id", 0, usize::MAX)?;
    if !uuid_shape(issuer_id) {
        return Err(TrustContractError);
    }
    value.entry("trust_level").or_insert(json!(100));
    value
        .entry("relationship_status")
        .or_insert(json!("TRUSTED"));
    value
        .entry("cascade_revocation_policy")
        .or_insert(json!("NOTIFY_ONLY"));
    value.entry("metadata").or_insert_with(|| json!({}));
    validate_trust_level(value.get("trust_level"), false)?;
    validate_relationship_enums(&value, false)?;
    validate_metadata(value.get("metadata"), false)?;
    Ok(Value::Object(value))
}

fn canonicalize_relationship_update(value: Value) -> Result<Value, TrustContractError> {
    let value = object(value, RELATIONSHIP_UPDATE_FIELDS)?;
    if value.is_empty() {
        return Err(TrustContractError);
    }
    validate_trust_level(value.get("trust_level"), true)?;
    validate_relationship_enums(&value, true)?;
    if value.contains_key("metadata") {
        validate_metadata(value.get("metadata"), false)?;
    }
    Ok(Value::Object(value))
}

fn project_one(value: Value, kind: ResponseKind) -> Result<Value, TrustContractError> {
    match kind {
        ResponseKind::TrustProfile => project_trust_profile(value),
        ResponseKind::RegistrySync => project_registry_sync(value),
        ResponseKind::IssuerEntity => project_issuer(value),
        ResponseKind::TrustProfileIssuer => project_relationship(value),
    }
}

fn project_issuer(value: Value) -> Result<Value, TrustContractError> {
    const FIELDS: &[&str] = &[
        "id",
        "organization_id",
        "issuer_id",
        "issuer_type",
        "display_name",
        "description",
        "is_system_issuer",
        "compliance_status",
        "accreditation_body",
        "accreditations",
        "accreditation_date",
        "valid_from",
        "valid_until",
        "trust_anchor_id",
        "revoked_at",
        "revocation_reason",
        "revoked_by",
        "metadata",
        "created_at",
        "updated_at",
    ];
    let mut value = object(value, FIELDS)?;
    for field in [
        "id",
        "issuer_id",
        "issuer_type",
        "display_name",
        "compliance_status",
        "valid_from",
        "created_at",
        "updated_at",
    ] {
        required_string(&value, field, 0, usize::MAX)?;
    }
    if !value.get("is_system_issuer").is_some_and(Value::is_boolean) {
        return Err(TrustContractError);
    }
    for field in [
        "organization_id",
        "description",
        "accreditation_body",
        "accreditation_date",
        "valid_until",
        "trust_anchor_id",
        "revoked_at",
        "revocation_reason",
        "revoked_by",
    ] {
        optional_string(&value, field, usize::MAX, true)?;
        if value.get(field).is_some_and(Value::is_null) {
            value.remove(field);
        }
    }
    normalize_accreditations(&mut value, "accreditations", false)?;
    validate_metadata(value.get("metadata"), false)?;
    Ok(Value::Object(value))
}

fn project_trust_profile(value: Value) -> Result<Value, TrustContractError> {
    const FIELDS: &[&str] = &[
        "id",
        "organization_id",
        "name",
        "description",
        "status",
        "profile_type",
        "compliance_status",
        "trust_purposes",
        "trust_sources",
        "allowed_algorithms",
        "min_key_size_rsa",
        "min_key_size_ec",
        "require_key_usage",
        "max_chain_depth",
        "allow_self_signed",
        "certificate_policy",
        "revocation_policy",
        "revocation_services",
        "revocation_profile_id",
        "time_policy",
        "supported_formats",
        "trusted_assertion_formats",
        "allowed_issuers",
        "denied_issuers",
        "system_issuer_overrides",
        "compatible_compliance_codes",
        "verification_policy_set_id",
        "auto_generated",
        "created_at",
        "updated_at",
    ];
    let mut value = object(value, FIELDS)?;
    for field in [
        "id",
        "organization_id",
        "name",
        "profile_type",
        "compliance_status",
        "created_at",
    ] {
        required_string(&value, field, 0, usize::MAX)?;
    }
    required_enum(
        &value,
        "status",
        &["draft", "active", "suspended", "archived"],
    )?;
    for field in ["trust_sources", "allowed_algorithms"] {
        if !value.get(field).is_some_and(Value::is_array) {
            return Err(TrustContractError);
        }
    }
    validate_enum_array(value.get("trust_purposes"), false, TRUST_PURPOSES)?;
    validate_enum_array(
        value.get("trusted_assertion_formats"),
        false,
        TRUSTED_ASSERTION_FORMATS,
    )?;
    for source in value["trust_sources"]
        .as_array()
        .ok_or(TrustContractError)?
    {
        if let Some(field) = verifier_registration_field(source) {
            validate_verifier_source(source, field, true)?;
        }
    }
    for (field, maximum) in [
        ("min_key_size_rsa", u64::from(u16::MAX)),
        ("min_key_size_ec", u64::from(u16::MAX)),
        ("max_chain_depth", u64::from(u8::MAX)),
    ] {
        if value.get(field).is_some_and(|entry| {
            entry
                .as_u64()
                .is_none_or(|number| number == 0 || number > maximum)
        }) {
            return Err(TrustContractError);
        }
    }
    for field in ["require_key_usage", "allow_self_signed"] {
        validate_boolean(value.get(field), false)?;
    }
    if let Some(policy) = value.get("certificate_policy") {
        validate_certificate_policy(policy)?;
    }
    let purposes = value.get("trust_purposes").and_then(Value::as_array);
    let credential_purpose = purposes.is_none_or(|purposes| {
        purposes
            .iter()
            .any(|purpose| purpose.as_str() == Some("CREDENTIAL_ISSUER"))
    });
    let machine_purpose = purposes.is_some_and(|purposes| {
        purposes.iter().any(|purpose| {
            purpose
                .as_str()
                .is_some_and(|purpose| MACHINE_TRUST_PURPOSES.contains(&purpose))
        })
    });
    if credential_purpose && !value.get("supported_formats").is_some_and(Value::is_array) {
        return Err(TrustContractError);
    }
    if machine_purpose && !value.contains_key("trusted_assertion_formats") {
        return Err(TrustContractError);
    }
    validate_enum_array(value.get("supported_formats"), false, CREDENTIAL_FORMATS)?;
    for field in [
        "description",
        "revocation_profile_id",
        "verification_policy_set_id",
        "updated_at",
    ] {
        optional_string(&value, field, usize::MAX, true)?;
    }
    for field in [
        "revocation_policy",
        "revocation_services",
        "time_policy",
        "system_issuer_overrides",
    ] {
        if let Some(entry) = value.get(field) {
            if !entry.is_null() && !entry.is_object() {
                return Err(TrustContractError);
            }
        }
    }
    for field in [
        "allowed_issuers",
        "denied_issuers",
        "compatible_compliance_codes",
    ] {
        validate_string_array(value.get(field), true)?;
    }
    validate_boolean(value.get("auto_generated"), true)?;
    if let Some(overrides) = value.get("system_issuer_overrides") {
        validate_metadata(Some(overrides), true)?;
    }
    value
        .entry("system_issuer_overrides")
        .or_insert_with(|| json!({}));
    value
        .entry("compatible_compliance_codes")
        .or_insert_with(|| json!([]));
    value.entry("auto_generated").or_insert(json!(false));
    for field in [
        "description",
        "revocation_policy",
        "revocation_services",
        "revocation_profile_id",
        "time_policy",
        "allowed_issuers",
        "denied_issuers",
        "verification_policy_set_id",
        "updated_at",
    ] {
        if value.get(field).is_some_and(Value::is_null) {
            value.remove(field);
        }
    }
    Ok(Value::Object(value))
}

fn project_registry_sync(value: Value) -> Result<Value, TrustContractError> {
    let mut value = object(value, &["trust_profile_id", "sources", "synchronized_at"])?;
    let profile_id =
        uuid::Uuid::parse_str(required_string(&value, "trust_profile_id", 0, usize::MAX)?)
            .map_err(|_| TrustContractError)?;
    value.insert("trust_profile_id".into(), json!(profile_id));
    required_timestamp(&value, "synchronized_at")?;
    let sources = value
        .get_mut("sources")
        .and_then(Value::as_array_mut)
        .filter(|sources| !sources.is_empty())
        .ok_or(TrustContractError)?;
    for source in sources {
        let mut entry = object(
            source.take(),
            &[
                "url",
                "protocol",
                "sequence",
                "csca_entries",
                "dsc_entries",
                "synchronized_at",
            ],
        )?;
        let url = required_string(&entry, "url", 0, usize::MAX)?;
        validate_registry_url(url)?;
        required_enum(&entry, "protocol", &["MARTY_TRUST_REGISTRY_SYNC_V1"])?;
        for field in ["sequence", "csca_entries", "dsc_entries"] {
            validate_nonnegative_integer(entry.get(field), false)?;
        }
        required_timestamp(&entry, "synchronized_at")?;
        *source = Value::Object(std::mem::take(&mut entry));
    }
    Ok(Value::Object(value))
}

fn project_relationship(value: Value) -> Result<Value, TrustContractError> {
    const FIELDS: &[&str] = &[
        "id",
        "trust_profile_id",
        "issuer_id",
        "trust_level",
        "relationship_status",
        "cascade_revocation_policy",
        "metadata",
        "created_at",
        "updated_at",
    ];
    let mut value = object(value, FIELDS)?;
    for field in ["id", "trust_profile_id", "issuer_id"] {
        let id = required_string(&value, field, 0, usize::MAX)?;
        if !uuid_shape(id) {
            return Err(TrustContractError);
        }
    }
    required_string(&value, "created_at", 0, usize::MAX)?;
    validate_trust_level(value.get("trust_level"), false)?;
    validate_relationship_enums(&value, false)?;
    if !value.contains_key("metadata") {
        value.insert("metadata".into(), json!({}));
    }
    validate_metadata(value.get("metadata"), false)?;
    optional_string(&value, "updated_at", usize::MAX, true)?;
    if value.get("updated_at").is_some_and(Value::is_null) {
        value.remove("updated_at");
    }
    Ok(Value::Object(value))
}

fn required_string<'a>(
    value: &'a Map<String, Value>,
    field: &str,
    minimum: usize,
    maximum: usize,
) -> Result<&'a str, TrustContractError> {
    let value = value
        .get(field)
        .and_then(Value::as_str)
        .ok_or(TrustContractError)?;
    let length = value.chars().count();
    if length < minimum || length > maximum {
        return Err(TrustContractError);
    }
    Ok(value)
}

fn optional_string(
    value: &Map<String, Value>,
    field: &str,
    maximum: usize,
    allow_null: bool,
) -> Result<(), TrustContractError> {
    let Some(value) = value.get(field) else {
        return Ok(());
    };
    if allow_null && value.is_null() {
        return Ok(());
    }
    if value
        .as_str()
        .is_none_or(|value| value.chars().count() > maximum)
    {
        return Err(TrustContractError);
    }
    Ok(())
}

fn validate_enum(
    value: &Map<String, Value>,
    field: &str,
    allowed: &[&str],
    allow_null: bool,
) -> Result<(), TrustContractError> {
    let Some(value) = value.get(field) else {
        return Ok(());
    };
    if allow_null && value.is_null() {
        return Ok(());
    }
    if value.as_str().is_none_or(|value| !allowed.contains(&value)) {
        return Err(TrustContractError);
    }
    Ok(())
}

fn required_enum(
    value: &Map<String, Value>,
    field: &str,
    allowed: &[&str],
) -> Result<(), TrustContractError> {
    let entry = value
        .get(field)
        .and_then(Value::as_str)
        .ok_or(TrustContractError)?;
    if !allowed.contains(&entry) {
        return Err(TrustContractError);
    }
    Ok(())
}

fn validate_string_array(
    value: Option<&Value>,
    allow_null: bool,
) -> Result<(), TrustContractError> {
    let Some(value) = value else {
        return Ok(());
    };
    if allow_null && value.is_null() {
        return Ok(());
    }
    if value
        .as_array()
        .is_none_or(|values| values.iter().any(|value| !value.is_string()))
    {
        return Err(TrustContractError);
    }
    Ok(())
}

fn validate_enum_array(
    value: Option<&Value>,
    allow_null: bool,
    allowed: &[&str],
) -> Result<(), TrustContractError> {
    let Some(value) = value else {
        return Ok(());
    };
    if allow_null && value.is_null() {
        return Ok(());
    }
    let values = value
        .as_array()
        .filter(|values| !values.is_empty())
        .ok_or(TrustContractError)?;
    let mut seen = BTreeSet::new();
    for value in values {
        let value = value.as_str().ok_or(TrustContractError)?;
        if !allowed.contains(&value) || !seen.insert(value) {
            return Err(TrustContractError);
        }
    }
    Ok(())
}

fn validate_nonnegative_integer(
    value: Option<&Value>,
    allow_null: bool,
) -> Result<(), TrustContractError> {
    let Some(value) = value else {
        return if allow_null {
            Ok(())
        } else {
            Err(TrustContractError)
        };
    };
    if allow_null && value.is_null() {
        return Ok(());
    }
    value.as_u64().map(|_| ()).ok_or(TrustContractError)
}

fn validate_integer(value: Option<&Value>, allow_null: bool) -> Result<(), TrustContractError> {
    let Some(value) = value else {
        return if allow_null {
            Ok(())
        } else {
            Err(TrustContractError)
        };
    };
    if allow_null && value.is_null() {
        return Ok(());
    }
    value.as_i64().map(|_| ()).ok_or(TrustContractError)
}

fn validate_boolean(value: Option<&Value>, allow_null: bool) -> Result<(), TrustContractError> {
    let Some(value) = value else {
        return Ok(());
    };
    if allow_null && value.is_null() {
        return Ok(());
    }
    value.as_bool().map(|_| ()).ok_or(TrustContractError)
}

fn validate_registry_url(value: &str) -> Result<(), TrustContractError> {
    let url = url::Url::parse(value).map_err(|_| TrustContractError)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some_and(|port| port != 443)
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(TrustContractError);
    }
    Ok(())
}

fn required_timestamp(value: &Map<String, Value>, field: &str) -> Result<(), TrustContractError> {
    let value = required_string(value, field, 1, usize::MAX)?;
    let offset = regex::Regex::new(r"[+-][0-9]{2}:[0-9]{2}$").expect("timestamp offset regex");
    if !value.contains('T') || (!value.ends_with('Z') && !offset.is_match(value)) {
        return Err(TrustContractError);
    }
    Ok(())
}

fn validate_relationship_enums(
    value: &Map<String, Value>,
    allow_null: bool,
) -> Result<(), TrustContractError> {
    validate_enum(
        value,
        "relationship_status",
        &["TRUSTED", "DENIED", "UNDER_REVIEW"],
        allow_null,
    )?;
    validate_enum(
        value,
        "cascade_revocation_policy",
        &["AUTO_CASCADE", "MANUAL", "NOTIFY_ONLY"],
        allow_null,
    )
}

fn validate_trust_level(value: Option<&Value>, allow_null: bool) -> Result<(), TrustContractError> {
    let Some(value) = value else {
        return Ok(());
    };
    if allow_null && value.is_null() {
        return Ok(());
    }
    if value.as_u64().is_none_or(|value| value > 100) {
        return Err(TrustContractError);
    }
    Ok(())
}

fn normalize_accreditations(
    value: &mut Map<String, Value>,
    field: &str,
    allow_null: bool,
) -> Result<(), TrustContractError> {
    let Some(entries) = value.get_mut(field) else {
        return Err(TrustContractError);
    };
    if allow_null && entries.is_null() {
        return Ok(());
    }
    let entries = entries.as_array_mut().ok_or(TrustContractError)?;
    if entries.len() > 64 {
        return Err(TrustContractError);
    }
    let mut seen = BTreeSet::new();
    for entry in entries {
        let cleaned = entry.as_str().ok_or(TrustContractError)?.trim().to_owned();
        if cleaned.is_empty() || cleaned.chars().count() > 128 {
            return Err(TrustContractError);
        }
        if !seen.insert(cleaned.to_lowercase()) {
            return Err(TrustContractError);
        }
        *entry = Value::String(cleaned);
    }
    Ok(())
}

fn validate_metadata(value: Option<&Value>, allow_null: bool) -> Result<(), TrustContractError> {
    let Some(value) = value else {
        return Err(TrustContractError);
    };
    if allow_null && value.is_null() {
        return Ok(());
    }
    if !value.is_object() || contains_private_metadata(value) {
        return Err(TrustContractError);
    }
    Ok(())
}

fn contains_private_metadata(value: &Value) -> bool {
    match value {
        Value::Object(value) => {
            let keys = value
                .keys()
                .map(|key| key.to_lowercase())
                .collect::<BTreeSet<_>>();
            (keys.contains("kty") && PRIVATE_JWK_FIELDS.iter().any(|key| keys.contains(*key)))
                || keys
                    .iter()
                    .any(|key| PRIVATE_CUSTODY_FIELDS.contains(&key.as_str()))
                || value.values().any(contains_private_metadata)
        }
        Value::Array(value) => value.iter().any(contains_private_metadata),
        _ => false,
    }
}

fn uuid_shape(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, value)| {
            matches!(index, 8 | 13 | 18 | 23).then_some(b'-') == Some(*value)
                || (!matches!(index, 8 | 13 | 18 | 23) && value.is_ascii_hexdigit())
        })
}

#[cfg(test)]
mod tests {
    #[test]
    fn shared_issuer_and_relationship_fields_preserve_patch_and_lifecycle_rules() {
        for patch in [
            json!({"organization_id":"org-1","description":null}),
            json!({"organization_id":"org-1","display_name":"Renamed"}),
        ] {
            assert_eq!(canonicalize_issuer_update(patch.clone()).unwrap(), patch);
        }
        for invalid in [
            json!({}),
            json!({"description":null}),
            json!({"organization_id":"org-1"}),
            json!({"organization_id":"org-1","unknown":null}),
            json!({"organization_id":"org-1","compliance_status":"REVOKED"}),
        ] {
            assert!(canonicalize_issuer_update(invalid).is_err());
        }
        assert!(canonicalize_issuer_update(json!({"organization_id":"org-1","compliance_status":"REVOKED","revocation_reason":"withdrawn"})).is_ok());
        let patch = json!({"trust_level":50,"metadata":{"public":true}});
        assert_eq!(
            canonicalize_relationship_update(patch.clone()).unwrap(),
            patch
        );
        // Gateway preserves nullable patches; native validation remains authoritative.
        let nullable = json!({"trust_level":null});
        assert_eq!(
            canonicalize_relationship_update(nullable.clone()).unwrap(),
            nullable
        );
        for invalid in [
            json!({}),
            json!({"organization_id":"other"}),
            json!({"trust_level":101}),
        ] {
            assert!(canonicalize_relationship_update(invalid).is_err());
        }
    }

    #[test]
    fn shared_profile_fields_preserve_patch_null_omission_and_organization_binding() {
        let patch = json!({"description": null, "name": "Renamed"});
        assert_eq!(
            canonicalize_trust_profile(patch.clone(), true).unwrap(),
            patch
        );
        assert_eq!(
            canonicalize_trust_profile(json!({"name": "Renamed"}), true).unwrap(),
            json!({"name": "Renamed"})
        );
        for invalid in [
            json!({"organization_id": "other"}),
            json!({"unexpected": null}),
        ] {
            assert!(canonicalize_trust_profile(invalid, true).is_err());
        }
        assert!(canonicalize_trust_profile(
            json!({"organization_id": "org-1", "name": "Created"}),
            false
        )
        .is_ok());
    }

    #[test]
    fn did_trust_controls_are_preserved_and_invalid_nested_fields_fail_closed() {
        let source = serde_json::json!({
            "source_type":"PINNED_ISSUER", "issuer_did":"did:web:issuer.example",
            "organization_id":"org-1", "verification_method_ids":["did:web:issuer.example#key"],
            "did_resolution":{"resolver_type":"ORGANIZATION_REGISTRY", "allow_public_fallback":false, "cache_ttl_seconds":0}
        });
        let normalized = super::canonicalize_trust_source(source.clone()).unwrap();
        for field in [
            "organization_id",
            "verification_method_ids",
            "did_resolution",
        ] {
            assert_eq!(normalized[field], source[field]);
        }
        for invalid in [
            serde_json::json!({"resolver_url":"https://untrusted.example"}),
            serde_json::json!({"cache_ttl_seconds":-1}),
            serde_json::json!({"allow_public_fallback":"true"}),
        ] {
            let mut request = source.clone();
            request["did_resolution"] = invalid;
            assert!(super::canonicalize_trust_source(request).is_err());
        }
        let mut request = source;
        request["verification_method_ids"] = serde_json::json!(["did:web:other.example#key"]);
        assert!(super::canonicalize_trust_source(request).is_err());
    }

    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Contract {
        schema_version: u32,
        request_cases: Vec<RequestCase>,
        invalid_requests: Vec<RequestCase>,
        response_cases: Vec<ResponseCase>,
        private_metadata_response: ResponseCase,
    }
    #[derive(Deserialize)]
    struct RequestCase {
        name: String,
        method: String,
        path: String,
        input: Value,
        #[serde(default)]
        expected: Value,
    }
    #[derive(Deserialize)]
    struct ResponseCase {
        name: String,
        kind: String,
        many: bool,
        input: Value,
        #[serde(default)]
        expected: Value,
    }

    #[test]
    fn language_neutral_trust_contract() {
        let contract: Contract = serde_json::from_str(include_str!(
            "../../../../contracts/gateway-trust-behavior.json"
        ))
        .expect("trust contract");
        assert_eq!(contract.schema_version, 1);
        for case in contract.request_cases {
            let canonical = canonicalize_request(
                &case.method,
                &case.path,
                &serde_json::to_vec(&case.input).expect("fixture"),
            )
            .unwrap_or_else(|_| panic!("{}", case.name))
            .expect("canonical request");
            assert_eq!(
                serde_json::from_slice::<Value>(&canonical).expect("JSON"),
                case.expected,
                "{}",
                case.name
            );
        }
        for case in contract.invalid_requests {
            assert!(
                canonicalize_request(
                    &case.method,
                    &case.path,
                    &serde_json::to_vec(&case.input).expect("fixture")
                )
                .is_err(),
                "{}",
                case.name
            );
        }
        for case in contract.response_cases {
            let kind = response_kind(&case.kind);
            assert_eq!(
                project_response(case.input, kind, case.many)
                    .unwrap_or_else(|_| panic!("{}", case.name)),
                case.expected,
                "{}",
                case.name
            );
        }
        let private = contract.private_metadata_response;
        assert!(
            project_response(private.input, response_kind(&private.kind), private.many).is_err()
        );
    }

    fn response_kind(value: &str) -> ResponseKind {
        match value {
            "trust_profile" => ResponseKind::TrustProfile,
            "registry_sync" => ResponseKind::RegistrySync,
            "issuer_entity" => ResponseKind::IssuerEntity,
            "trust_profile_issuer" => ResponseKind::TrustProfileIssuer,
            _ => panic!("unknown response kind"),
        }
    }

    #[test]
    fn profile_override_boundary_rejects_private_writes_and_readbacks() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../contracts/trust-profile-override-boundary.json"
        ))
        .unwrap();
        let legacy: Value = serde_json::from_str(include_str!(
            "../../../../contracts/gateway-trust-behavior.json"
        ))
        .unwrap();
        let response = legacy["response_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["kind"] == "trust_profile")
            .unwrap()["input"]
            .clone();
        for (group, accepted) in [("supported", true), ("rejected", false)] {
            for case in fixture[group].as_array().unwrap() {
                for (method, path) in [
                    ("POST", "/v1/trust-profiles"),
                    ("PATCH", "/v1/trust-profiles/profile-1"),
                ] {
                    let mut request = json!({"system_issuer_overrides":case["overrides"]});
                    if method == "POST" {
                        request["organization_id"] = json!("org-1");
                        request["name"] = json!("Public trust");
                    }
                    assert_eq!(
                        canonicalize_request(method, path, &serde_json::to_vec(&request).unwrap())
                            .is_ok(),
                        accepted,
                        "{} {method}",
                        case["name"]
                    );
                }
                let mut input = response.clone();
                input["system_issuer_overrides"] = case["overrides"].clone();
                for many in [false, true] {
                    let input = if many {
                        json!([input.clone()])
                    } else {
                        input.clone()
                    };
                    assert_eq!(
                        project_response(input, ResponseKind::TrustProfile, many).is_ok(),
                        accepted,
                        "{} many={many}",
                        case["name"]
                    );
                }
            }
        }
    }
    #[test]
    fn preserve_explicit_revocation_services_for_authorized_profile_writes() {
        let mut profile = json!({"organization_id":"org-1","name":"Wallet issuer",
            "revocation_policy":{"check_ocsp":false,"check_crl":true,"check_status_list":false}});
        for update in [false, true] {
            let request = if update {
                json!({"revocation_policy": profile["revocation_policy"]})
            } else {
                profile.clone()
            };
            let value = canonicalize_trust_profile(request, update).unwrap();
            assert_eq!(
                value["revocation_policy"],
                json!({"check_mode":"HARD_FAIL",
                "check_ocsp":false,"check_crl":true,"check_status_list":false})
            );
        }
        for invalid in [json!(null), json!(0), json!("false")] {
            profile["revocation_policy"]["check_crl"] = invalid;
            assert!(canonicalize_trust_profile(profile.clone(), false).is_err());
        }
    }

    #[test]
    fn verifier_registration_round_trips_without_admitting_private_material() {
        let registration = json!({
          "client_id": "registered-client",
          "request_key_id": "request-1",
          "public_jwk": {
            "kty": "EC",
            "crv": "P-256",
            "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
            "y": "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
          },
          "response_uris": [
            "https://verifier.example/response"
          ],
          "valid_from": "2026-11-01T00:00:00Z",
          "valid_until": "2026-12-01T00:00:00Z"
        });
        let mut source = json!({"source_type":"REGISTERED_VERIFIER", "purposes":["PRESENTATION_VERIFIER"], "registered_verifier":registration});
        assert_eq!(canonicalize_trust_source(source.clone()).unwrap(), source);
        assert!(validate_verifier_source(&source, "registered_verifier", true).is_err());
        source["id"] = json!("00000000-0000-4000-8000-000000000001");
        source["enabled"] = json!(false);
        assert!(validate_verifier_source(&source, "registered_verifier", true).is_ok());
        let mut managed = json!({"id":source["id"], "enabled":true, "source_type":"MANAGED_FLOW_VERIFIER",
        "purposes":["PRESENTATION_VERIFIER"], "managed_flow_verifier":{
            "producer_id":"flow-primary","public_base_url":"https://verifier.example",
            "verifier_did":"did:web:verifier.example","request_key_id":"did:web:verifier.example#requests",
            "public_jwk":registration["public_jwk"], "valid_from":registration["valid_from"], "valid_until":registration["valid_until"]
        }});
        assert_eq!(canonicalize_trust_source(managed.clone()).unwrap(), managed);
        assert!(validate_verifier_source(&managed, "managed_flow_verifier", true).is_ok());
        managed["purposes"] = json!(["CREDENTIAL_ISSUER", "PRESENTATION_VERIFIER"]);
        assert!(canonicalize_trust_source(managed).is_err());
        let mut mixed = source.clone();
        mixed["issuer_did"] = json!("did:web:wrong.example");
        assert!(canonicalize_trust_source(mixed).is_err());
        source["registered_verifier"]["public_jwk"]["d"] = json!("private");
        assert!(canonicalize_trust_source(source.clone()).is_err());
        assert!(validate_verifier_source(&source, "registered_verifier", true).is_err());
    }

    #[test]
    fn certificate_controls_preserve_exact_seconds_and_disabled_sources() {
        let policy = json!({
            "trust_anchor_validity": "ALWAYS",
            "trust_anchor_constraints": "SUPPLIED_ONLY",
            "direct_pin_self_signature": "REQUIRE"
        });
        let input = json!({
            "certificate_policy": policy,
            "trust_sources": [{
                "source_type": "PINNED_ISSUER",
                "issuer_did": "did:web:issuer.example",
                "enabled": false
            }],
            "revocation_policy": {"cache_ttl_seconds": 300},
            "revocation_services": {
                "enabled_methods": ["STATUS_LIST"],
                "auto_discover": false,
                "merge_discovered": false
            },
            "time_policy": {
                "require_freshness": true,
                "freshness_window_seconds": 90,
                "require_not_before": true,
                "require_expiration": false
            }
        });
        let canonical = canonicalize_trust_profile(input.clone(), true).unwrap();
        assert_eq!(canonical["certificate_policy"], policy);
        assert_eq!(canonical["trust_sources"][0]["enabled"], false);
        assert_eq!(canonical["revocation_policy"]["cache_ttl_seconds"], 300);
        assert_eq!(
            canonical["revocation_services"],
            input["revocation_services"]
        );
        assert_eq!(canonical["time_policy"]["freshness_window_seconds"], 90);
        assert_eq!(canonical["time_policy"]["require_expiration"], false);
        let mut invalid = input.clone();
        invalid["certificate_policy"]["unexpected"] = json!(true);
        assert!(canonicalize_trust_profile(invalid, true).is_err());
        let mut invalid = input.clone();
        invalid["time_policy"]["max_credential_age_seconds"] = json!(91);
        assert!(canonicalize_trust_profile(invalid, true).is_err());
        let mut invalid = input;
        invalid["trust_sources"][0]["enabled"] = Value::Null;
        assert!(canonicalize_trust_profile(invalid, true).is_err());
    }

    #[test]
    fn native_trust_readbacks_survive_gateway_projection() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../contracts/trust-profile-readback-behavior.json"
        ))
        .unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            assert_eq!(
                project_response(case["expected"].clone(), ResponseKind::TrustProfile, false)
                    .unwrap(),
                case["expected"],
                "{}",
                case["name"]
            );
        }
    }
}
