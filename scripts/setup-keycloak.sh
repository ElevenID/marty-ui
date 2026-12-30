#!/usr/bin/env bash
# Keep LF line endings; this script is executed directly inside Linux containers.
# =============================================================================
# setup-keycloak.sh — Keycloak post-startup configurator
# =============================================================================
# Patches Keycloak via kcadm after realm import so that runtime secrets,
# CSV/list settings, and deployment-specific hostnames are applied correctly.
#
# Realm imports can resolve env placeholders, but the post-import patch remains
# necessary for secret-bearing values and comma-separated additional UI origins.
#
# Usage:
#   Inside container (KC_URL=http://keycloak:8080): called by keycloak-configurator
#   'make setup-keycloak' runs the Compose configurator with its pinned image.
# =============================================================================
set -euo pipefail
# Configuration can contain operator, SMTP, or identity-provider credentials.
# Disable tracing before reading any of them, including ordinary Compose inputs.
set +x

# ─── Configuration ───────────────────────────────────────────────────────────
KC_URL="${KC_URL:-http://localhost:8180}"
REALM="${KEYCLOAK_REALM:-11id}"
ADMIN="${KEYCLOAK_ADMIN:-admin}"
PASS="${KEYCLOAK_ADMIN_PASSWORD:-admin}"
GOOGLE_CID="${GOOGLE_CLIENT_ID:-}"
GOOGLE_SEC="${GOOGLE_CLIENT_SECRET:-}"
PUBLIC_DOMAIN="${PUBLIC_DOMAIN:-}"
UI_BASE_URL="${UI_BASE_URL:-}"
UI_ADDITIONAL_BASE_URLS="${UI_ADDITIONAL_BASE_URLS:-${AUTH_ADDITIONAL_UI_BASE_URLS:-}}"
KEYCLOAK_REPLACE_UI_ORIGINS="${KEYCLOAK_REPLACE_UI_ORIGINS:-false}"
MARTY_API_SECRET="${MARTY_API_CLIENT_SECRET:-}"
MARTY_ORG_NAME="${MARTY_ORG_NAME:-Marty}"
MARTY_ORG_DOMAIN="${MARTY_ORG_DOMAIN:-${PUBLIC_DOMAIN:-marty.local}}"
MARTY_ORG_ADMIN_EMAIL="$(printf '%s' "${MARTY_ORG_ADMIN_EMAIL:-}" | tr '[:upper:]' '[:lower:]' | tr -d '\r')"
MARTY_ORG_ADMIN_PASSWORD="${MARTY_ORG_ADMIN_PASSWORD:-}"
MARTY_ORG_ADMIN_FIRST_NAME="${MARTY_ORG_ADMIN_FIRST_NAME:-Marty}"
MARTY_ORG_ADMIN_LAST_NAME="${MARTY_ORG_ADMIN_LAST_NAME:-Administrator}"
DEMO_REVIEWER_EMAIL="$(printf '%s' "${DEMO_REVIEWER_EMAIL:-reviewer@marty.demo}" | tr '[:upper:]' '[:lower:]' | tr -d '\r')"
DEMO_REVIEWER_PASSWORD="${DEMO_REVIEWER_PASSWORD:-}"
DEMO_REVIEWER_FIRST_NAME="${DEMO_REVIEWER_FIRST_NAME:-Review}"
DEMO_REVIEWER_LAST_NAME="${DEMO_REVIEWER_LAST_NAME:-User}"
KCADM="${KCADM_PATH:-/opt/keycloak/bin/kcadm.sh}"

KEYCLOAK_USER_REGISTRATION_ENABLED="${KEYCLOAK_USER_REGISTRATION_ENABLED:-false}"
KEYCLOAK_VERIFY_EMAIL="${KEYCLOAK_VERIFY_EMAIL:-false}"
KEYCLOAK_RESET_PASSWORD_ENABLED="${KEYCLOAK_RESET_PASSWORD_ENABLED:-true}"
KEYCLOAK_SOCIAL_LOGIN_ENABLED="${KEYCLOAK_SOCIAL_LOGIN_ENABLED:-false}"
KEYCLOAK_ORGANIZATION_IDENTITY_FIRST_ENABLED="${KEYCLOAK_ORGANIZATION_IDENTITY_FIRST_ENABLED:-false}"
# Empty preserves existing policy, including legacy Keycloak installations.
KEYCLOAK_PASSKEYS_ENABLED="${KEYCLOAK_PASSKEYS_ENABLED:-}"
KEYCLOAK_PASSKEY_RP_ID="${KEYCLOAK_PASSKEY_RP_ID:-}"
KEYCLOAK_SMTP_HOST="${KEYCLOAK_SMTP_HOST:-${SMTP_HOST:-}}"
KEYCLOAK_SMTP_PORT="${KEYCLOAK_SMTP_PORT:-${SMTP_PORT:-1025}}"
KEYCLOAK_SMTP_FROM="${KEYCLOAK_SMTP_FROM:-${SMTP_FROM:-noreply@marty.demo}}"
KEYCLOAK_SMTP_FROM_DISPLAY_NAME="${KEYCLOAK_SMTP_FROM_DISPLAY_NAME:-${SMTP_FROM_DISPLAY_NAME:-Marty Trust Services}}"
KEYCLOAK_SMTP_USERNAME="${KEYCLOAK_SMTP_USERNAME:-${SMTP_USERNAME:-}}"
KEYCLOAK_SMTP_PASSWORD="${KEYCLOAK_SMTP_PASSWORD:-${SMTP_PASSWORD:-}}"
KEYCLOAK_SMTP_SSL="${KEYCLOAK_SMTP_SSL:-${SMTP_SSL:-false}}"
KEYCLOAK_SMTP_STARTTLS="${KEYCLOAK_SMTP_STARTTLS:-${SMTP_STARTTLS:-false}}"

# Retry configuration
MAX_RETRIES=60
RETRY_DELAY=2

# ─── Logging Utilities ───────────────────────────────────────────────────────
log_info() {
    echo "[INFO] $*"
}

log_warning() {
    echo "[WARN] $*" >&2
}

log_error() {
    echo "[ERROR] $*" >&2
}

log_success() {
    echo "[✓] $*"
}

# ─── Helper Functions ────────────────────────────────────────────────────────
cleanup_temp_files() {
    local cleanup_status=0
    if [ -n "${TEMP_FILES:-}" ]; then
        for file in $TEMP_FILES; do
            if [ -f "$file" ]; then
                rm -f -- "$file" || cleanup_status=1
            fi
        done
    fi
    # Already removed secret files are expected; do not turn successful setup
    # into an errexit failure from the EXIT trap's final file predicate.
    return "$cleanup_status"
}

trap cleanup_temp_files EXIT

create_temp_file() {
    local temp_file
    temp_file=$(mktemp /tmp/kc-setup-XXXXXX.json)
    TEMP_FILES="${TEMP_FILES:-} $temp_file"
    echo "$temp_file"
}

# The caller supplies a trusted readonly secret mount. Refuse aliases, special
# files, shared writable files and ambiguous values; never export file contents.
load_org_admin_password_file() {
    local source="${MARTY_ORG_ADMIN_PASSWORD_FILE:-}"
    [ -n "$source" ] || return 0
    if [ -n "$MARTY_ORG_ADMIN_PASSWORD" ] || [ -z "$MARTY_ORG_ADMIN_EMAIL" ]; then
        log_error "Operator password file requires email and no direct password"
        return 1
    fi
    local metadata mode links size canonical snapshot contents invalid
    canonical=$(readlink -f -- "$source") || return 1
    if [[ "$source" != /* || "$canonical" != "$source" || ! -f "$source" || -L "$source" || ! -r "$source" ]]; then
        log_error "Operator password file is not a readable ordinary canonical file"
        return 1
    fi
    metadata=$(stat -c '%a %h %s %d:%i:%Y:%Z' -- "$source") || return 1
    read -r mode links size _ <<< "$metadata"
    if [[ ! "$mode" =~ ^[0-7]{3,4}$ ]] || (( (8#$mode & 8#7133) != 0 || links != 1 || size < 1 || size > 4096 )); then
        log_error "Operator password file permissions, links or size are invalid"
        return 1
    fi
    snapshot=$(mktemp /tmp/kc-setup-XXXXXX.json) || return 1
    TEMP_FILES="${TEMP_FILES:-} $snapshot"
    # GNU dd refuses a raced final symlink/FIFO and bounds every read. Metadata
    # recheck detects replacement; the mounted source must remain caller-owned.
    if ! dd if="$source" of="$snapshot" iflag=nofollow,nonblock,count_bytes count=4097 status=none 2>/dev/null ||
       [ "$metadata" != "$(stat -c '%a %h %s %d:%i:%Y:%Z' -- "$source")" ] ||
       [ "$(wc -c < "$snapshot")" -ne "$size" ]; then
        log_error "Operator password file changed or could not be read"
        return 1
    fi
    invalid=$(LC_ALL=C tr -d '\12\40-\176' < "$snapshot" | wc -c) || return 1
    if [ "$invalid" -ne 0 ]; then
        log_error "Operator password file contains unsupported bytes"
        return 1
    fi
    # Sentinel preserves trailing newlines for exact single-line validation.
    contents="$(cat "$snapshot" && printf '.')" || return 1
    contents="${contents%.}"
    contents="${contents%$'\n'}"
    if [[ -z "$contents" || "$contents" == *$'\n'* ]]; then
        log_error "Operator password file must contain one nonempty line"
        return 1
    fi
    unset MARTY_ORG_ADMIN_PASSWORD
    MARTY_ORG_ADMIN_PASSWORD="$contents"
    rm -f -- "$snapshot"
}

kcadm_safe() {
    local output
    local exit_code
    
    if output=$("$KCADM" "$@" 2>&1); then
        echo "$output"
        return 0
    else
        exit_code=$?
        log_error "kcadm command failed (exit $exit_code): $*"
        log_error "Output: $output"
        return "$exit_code"
    fi
}

get_client_uuid() {
    local client_id="$1"
    local uuid
    
    uuid=$(kcadm_safe get clients -r "$REALM" -q "clientId=$client_id" \
        --fields id 2>/dev/null \
        | grep '"id"' | sed 's/.*"id" : "//;s/".*//' | head -1)
    
    echo "$uuid"
}

array_contains() {
    local needle="$1"
    local haystack="$2"
    echo "$haystack" | grep -qF "$needle"
}

normalize_bool() {
    local raw default normalized
    raw="$1"
    default="$2"
    normalized="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]')"
    case "$normalized" in
        true|1|yes|y|on) echo "true" ;;
        false|0|no|n|off) echo "false" ;;
        *) echo "$default" ;;
    esac
}

json_array_from_csv() {
    local csv="$1"
    local output="["
    local first="true"
    local item escaped

    IFS=',' read -r -a items <<< "$csv"
    for item in "${items[@]}"; do
        item="$(echo "$item" | xargs)"
        if [ -z "$item" ]; then
            continue
        fi
        escaped="$(printf '%s' "$item" | sed 's/\\/\\\\/g; s/"/\\"/g')"
        if [ "$first" = "true" ]; then
            output="${output}\"${escaped}\""
            first="false"
        else
            output="${output}, \"${escaped}\""
        fi
    done

    output="${output}]"
    printf '%s' "$output"
}

post_logout_from_csv() {
    local csv="$1"
    local output=""
    local item

    IFS=',' read -r -a items <<< "$csv"
    for item in "${items[@]}"; do
        item="$(echo "$item" | xargs)"
        if [ -z "$item" ]; then
            continue
        fi
        if [ -z "$output" ]; then
            output="$item"
        else
            output="${output}##${item}"
        fi
    done

    printf '%s' "$output"
}

json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

kcadm_secret_safe() {
    local exit_code

    if "$KCADM" "$@" >/dev/null 2>&1; then
        return 0
    else
        exit_code=$?
        log_error "kcadm command failed while applying secret-bearing configuration (exit $exit_code)"
        return "$exit_code"
    fi
}

# ─── Main Setup ──────────────────────────────────────────────────────────────
main() {
    load_org_admin_password_file || return 1
    log_info "=== Keycloak Setup Starting ==="
    log_info "  URL   : $KC_URL"
    log_info "  Realm : $REALM"
    log_info "  Domain: ${PUBLIC_DOMAIN:-<not set>}"
    echo ""
    
    authenticate_keycloak
    configure_managed_authentication
    configure_realm_login_settings
    configure_realm_smtp_settings
    configure_google_idp
    configure_profile_scope_picture_mapper
    configure_marty_ui_auth_time
    configure_marty_ui_redirect_uris
    configure_marty_api_secret
    ensure_marty_org_exists
    ensure_demo_reviewer_user
    ensure_marty_org_admin_user
    ensure_marty_org_admin_role
    # Apply/read back passkey policy after other realm updates, so the final
    # reported state includes the existing provider, email and browser settings.
    configure_passkey_login
    
    log_success "=== Keycloak Setup Complete ==="
}

find_user_id_by_email() {
    local email="$1"
    local payload
    payload=$(kcadm_safe get users -r "$REALM" -q "email=${email}" --fields id,email 2>/dev/null || echo "")
    echo "$payload" | tr -d '\n' | sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'
}

get_realm_role_id() {
    local role_name="$1"
    local payload
    payload=$(kcadm_safe get "roles/${role_name}" -r "$REALM" 2>/dev/null || echo "")
    echo "$payload" | tr -d '\n' | sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'
}

ensure_realm_role() {
    local role_name="$1"
    if [ -n "$(get_realm_role_id "$role_name")" ]; then
        return 0
    fi

    local payload
    payload=$(create_temp_file)
    cat > "$payload" <<EOF
{
  "name": "${role_name}",
  "description": "Marty application role managed by the Keycloak configurator"
}
EOF
    if kcadm_safe create roles -r "$REALM" -f "$payload" > /dev/null; then
        log_success "Created Keycloak ${role_name} realm role"
        return 0
    fi

    # A concurrent or previous configurator may have created it after the
    # lookup. Verify before treating the create error as fatal.
    if [ -n "$(get_realm_role_id "$role_name")" ]; then
        return 0
    fi
    log_error "Failed to create Keycloak ${role_name} realm role"
    return 1
}

grant_realm_role_to_user() {
    local user_id="$1"
    local user_label="$2"
    local role_name="$3"

    ensure_realm_role "$role_name" || return 1

    local role_id
    role_id=$(get_realm_role_id "$role_name")
    if [ -z "$role_id" ]; then
        log_error "Realm role '${role_name}' not found in realm ${REALM}"
        return 1
    fi

    local current_roles
    current_roles=$(kcadm_safe get "users/${user_id}/role-mappings/realm" -r "$REALM" 2>/dev/null || echo "[]")
    if echo "$current_roles" | tr -d '\n' | grep -q "\"name\"[[:space:]]*:[[:space:]]*\"${role_name}\""; then
        log_success "Keycloak user already has ${role_name} role: ${user_label}"
        return 0
    fi

    local role_payload
    role_payload=$(create_temp_file)
    cat > "$role_payload" <<EOF
[
  {
    "id": "${role_id}",
    "name": "${role_name}"
  }
]
EOF

    if kcadm_safe create "users/${user_id}/role-mappings/realm" -r "$REALM" -f "$role_payload" > /dev/null; then
        log_success "Granted Keycloak ${role_name} role to ${user_label}"
    else
        log_error "Failed to grant Keycloak ${role_name} role to ${user_label}"
        return 1
    fi
}

ensure_marty_org_exists() {
    log_info "Ensuring Keycloak organization exists: ${MARTY_ORG_NAME}"

    local orgs required
    required="$(normalize_bool "$KEYCLOAK_ORGANIZATION_IDENTITY_FIRST_ENABLED" false)"
    if ! orgs=$(kcadm_safe get organizations -r "$REALM" --fields name 2>/dev/null); then
        if [ "$required" = true ]; then
            log_error "Cannot inspect the organization required for identity-first login"
            return 1
        fi
        log_info "Optional Keycloak organization API is unavailable"
        return 0
    fi
    if organization_names_contain "$orgs" "$MARTY_ORG_NAME"; then
        log_success "Keycloak organization already present: ${MARTY_ORG_NAME}"
        return 0
    fi

    local payload
    payload=$(create_temp_file)
    TEMP_FILES="${TEMP_FILES:-} $payload"
    cat > "$payload" <<EOF
{
    "name": "$(json_escape "$MARTY_ORG_NAME")",
    "enabled": true,
    "domains": [
        {
            "name": "$(json_escape "$MARTY_ORG_DOMAIN")",
            "verified": true
        }
    ]
}
EOF

    if ! kcadm_safe create organizations -r "$REALM" -f "$payload" > /dev/null; then
        rm -f -- "$payload"
        if [ "$required" = true ]; then
            log_error "Failed to create the organization required for identity-first login"
            return 1
        fi
        log_warning "Could not create Keycloak organization '${MARTY_ORG_NAME}' (may already exist or org API unavailable)"
        return 0
    fi
    rm -f -- "$payload"
    if [ "$required" = true ]; then
        if ! orgs=$(kcadm_safe get organizations -r "$REALM" --fields name 2>/dev/null) \
            || ! organization_names_contain "$orgs" "$MARTY_ORG_NAME"; then
            log_error "Cannot verify the organization required for identity-first login"
            return 1
        fi
    fi
    log_success "Created Keycloak organization: ${MARTY_ORG_NAME}"
}

organization_names_contain() {
    # Treat the selected display name literally, including JSON quotation.
    printf '%s' "$1" | sed 's/"name"[[:space:]]*:[[:space:]]*/"name":/g' \
        | grep -F -- "\"name\":\"$(json_escape "$2")\"" > /dev/null
}

ensure_demo_reviewer_user() {
    if [ -z "$DEMO_REVIEWER_EMAIL" ]; then
        log_info "DEMO_REVIEWER_EMAIL not set - skipping reviewer bootstrap"
        return 0
    fi

    log_info "Ensuring demo reviewer user exists: ${DEMO_REVIEWER_EMAIL}"
    local user_id
    user_id=$(find_user_id_by_email "$DEMO_REVIEWER_EMAIL")
    if [ -z "$user_id" ]; then
        local payload email first_name last_name
        payload=$(create_temp_file)
        email="$(json_escape "$DEMO_REVIEWER_EMAIL")"
        first_name="$(json_escape "$DEMO_REVIEWER_FIRST_NAME")"
        last_name="$(json_escape "$DEMO_REVIEWER_LAST_NAME")"
        cat > "$payload" <<EOF
{
    "username": "${email}",
    "email": "${email}",
    "emailVerified": true,
    "enabled": true,
    "firstName": "${first_name}",
    "lastName": "${last_name}",
    "attributes": {
        "user_type": ["reviewer"],
        "onboarding_completed": ["true"]
    }
}
EOF
        if ! kcadm_safe create users -r "$REALM" -f "$payload" > /dev/null; then
            log_error "Failed to create demo reviewer user: ${DEMO_REVIEWER_EMAIL}"
            return 1
        fi
        user_id=$(find_user_id_by_email "$DEMO_REVIEWER_EMAIL")
    fi

    if [ -z "$user_id" ]; then
        log_error "Demo reviewer lookup failed after create: ${DEMO_REVIEWER_EMAIL}"
        return 1
    fi

    if [ -n "$DEMO_REVIEWER_PASSWORD" ]; then
        local password_payload password_value
        password_payload=$(create_temp_file)
        password_value="$(json_escape "$DEMO_REVIEWER_PASSWORD")"
        cat > "$password_payload" <<EOF
{
    "type": "password",
    "value": "${password_value}",
    "temporary": false
}
EOF
        kcadm_secret_safe update "users/${user_id}/reset-password" -r "$REALM" -f "$password_payload" -n > /dev/null
    fi

    grant_realm_role_to_user "$user_id" "$DEMO_REVIEWER_EMAIL" "reviewer"
}

ensure_marty_org_admin_user() {
    if [ -z "$MARTY_ORG_ADMIN_EMAIL" ] || [ -z "$MARTY_ORG_ADMIN_PASSWORD" ]; then
        log_info "MARTY_ORG_ADMIN_EMAIL or MARTY_ORG_ADMIN_PASSWORD not set - skipping organization admin user bootstrap"
        return 0
    fi

    log_info "Ensuring Marty organization admin user exists: ${MARTY_ORG_ADMIN_EMAIL}"
    local user_id
    user_id=$(find_user_id_by_email "$MARTY_ORG_ADMIN_EMAIL")
    if [ -z "$user_id" ]; then
        local payload email first_name last_name
        payload=$(create_temp_file)
        email="$(json_escape "$MARTY_ORG_ADMIN_EMAIL")"
        first_name="$(json_escape "$MARTY_ORG_ADMIN_FIRST_NAME")"
        last_name="$(json_escape "$MARTY_ORG_ADMIN_LAST_NAME")"
        cat > "$payload" <<EOF
{
    "username": "${email}",
    "email": "${email}",
    "emailVerified": true,
    "enabled": true,
    "firstName": "${first_name}",
    "lastName": "${last_name}",
    "attributes": {
        "user_type": ["administrator"],
        "onboarding_completed": ["true"]
    }
}
EOF
        if ! kcadm_safe create users -r "$REALM" -f "$payload" > /dev/null; then
            log_error "Failed to create Marty organization admin user: ${MARTY_ORG_ADMIN_EMAIL}"
            return 1
        fi
        user_id=$(find_user_id_by_email "$MARTY_ORG_ADMIN_EMAIL")
    fi

    if [ -z "$user_id" ]; then
        log_error "Marty organization admin user lookup failed after create: ${MARTY_ORG_ADMIN_EMAIL}"
        return 1
    fi

    local password_payload password_value
    password_payload=$(create_temp_file)
    TEMP_FILES="${TEMP_FILES:-} $password_payload"
    password_value="$(json_escape "$MARTY_ORG_ADMIN_PASSWORD")"
    cat > "$password_payload" <<EOF
{
    "type": "password",
    "value": "${password_value}",
    "temporary": false
}
EOF
    if ! kcadm_secret_safe update "users/${user_id}/reset-password" -r "$REALM" -f "$password_payload" -n > /dev/null; then
        rm -f -- "$password_payload"
        log_error "Failed to configure Marty organization admin password"
        return 1
    fi
    rm -f -- "$password_payload"
    grant_realm_role_to_user "$user_id" "$MARTY_ORG_ADMIN_EMAIL" "administrator"
}

ensure_marty_org_admin_role() {
    if [ -z "$MARTY_ORG_ADMIN_EMAIL" ]; then
        log_info "MARTY_ORG_ADMIN_EMAIL not set — skipping Keycloak admin role bootstrap"
        return 0
    fi

    log_info "Ensuring Keycloak administrator role for ${MARTY_ORG_ADMIN_EMAIL}"

    local user_id
    user_id=$(find_user_id_by_email "$MARTY_ORG_ADMIN_EMAIL")
    if [ -z "$user_id" ]; then
        log_warning "User ${MARTY_ORG_ADMIN_EMAIL} not found in Keycloak yet — role will be applied after first login"
        return 0
    fi

    grant_realm_role_to_user "$user_id" "$MARTY_ORG_ADMIN_EMAIL" "administrator"
}

# Reuse Keycloak's installed browser graph (including OTP/passkeys). Import runs
# before Keycloak creates its built-in flows, so the wrapper is installed here.
managed_flow_id() {
    local alias="$1" rows id found
    rows=$(kcadm_safe get authentication/flows -r "$REALM" --fields id,alias --format csv --noquotes) || return 1
    while IFS=, read -r id found; do
        if [ "$found" = "$alias" ]; then printf '%s\n' "$id"; return 0; fi
    done <<< "$rows"
}

# Keycloak lists top-level flows only. Resolve the managed subflow through
# the parent ID of its own top-level method execution.
managed_subflow_id() {
    local alias="$1" expected_provider="$2" rows execution_id provider level extra method_id= native flow
    local uuid='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    if ! rows=$("$KCADM" get "authentication/flows/$alias/executions" -r "$REALM" \
            --fields id,providerId,level --format csv --noquotes 2>/dev/null); then
        return 0
    fi
    while IFS=, read -r execution_id provider level extra; do
        [[ "$level" == 0 && "$provider" == "$expected_provider" ]] || continue
        if [[ -n "$method_id" || ! "$execution_id" =~ $uuid ]]; then
            log_error "Managed subflow execution identity is ambiguous"
            return 1
        fi
        method_id="$execution_id"
    done <<< "$rows"
    if [ -z "$method_id" ]; then
        log_error "Managed subflow has no identifiable execution"
        return 1
    fi
    native=$(kcadm_safe get "authentication/executions/$method_id" -r "$REALM" \
        --fields parentFlow --format csv --noquotes) || return 1
    if [[ ! "$native" =~ $uuid ]]; then
        log_error "Managed subflow parent identity is invalid"
        return 1
    fi
    flow=$(kcadm_safe get "authentication/flows/$native" -r "$REALM" \
        --fields id,alias,providerId,topLevel,builtIn --format csv --noquotes) || return 1
    if [ "$flow" != "$native,$alias,basic-flow,false,false" ]; then
        log_error "Managed execution parent does not match the expected subflow"
        return 1
    fi
    printf '%s\n' "$native"
}

ensure_managed_flow() {
    local alias="$1" top_level="${2:-true}" id
    if [ "$top_level" = true ]; then
        id=$(managed_flow_id "$alias") || return 1
    else
        id=$(managed_subflow_id "$alias" marty-flow-native-method) || return 1
    fi
    if [ -z "$id" ]; then
        id=$(kcadm_safe create authentication/flows -r "$REALM" -i \
            -s "alias=$alias" -s providerId=basic-flow -s "topLevel=$top_level" -s builtIn=false) || return 1
    fi
    printf '%s\n' "$id"
}

managed_execution_rows() {
    local rows provider_id authentication_flow requirement flow_id level extra
    rows=$(kcadm_safe get "authentication/flows/$1/executions" -r "$REALM" \
        --fields providerId,authenticationFlow,requirement,flowId,level --format csv --noquotes) || return 1
    # The admin API includes descendants. Compare the complete outer graph only.
    # Use Bash builtins to match the tools in the packaged Keycloak image.
    while IFS=, read -r provider_id authentication_flow requirement flow_id level extra; do
        [[ "$level" == 0 ]] || continue
        if [[ "$provider_id" == null ]]; then provider_id=; fi
        if [[ -z "$authentication_flow" || "$authentication_flow" == null ]]; then authentication_flow=false; fi
        if [[ "$flow_id" == null ]]; then flow_id=; fi
        printf '%s,%s,%s,%s\n' "$provider_id" "$authentication_flow" "$requirement" "$flow_id"
    done <<< "$rows"
}

ensure_managed_leaf_flow() {
    local alias="$1" provider="$2" id rows
    id=$(ensure_managed_flow "$alias") || return 1
    rows=$(managed_execution_rows "$alias") || return 1
    if [ -z "$rows" ]; then
        kcadm_safe create authentication/executions -r "$REALM" \
            -s "parentFlow=$id" -s "authenticator=$provider" -s authenticatorFlow=false \
            -s requirement=REQUIRED -s priority=10 >/dev/null || return 1
        rows=$(managed_execution_rows "$alias") || return 1
    fi
    if [ "$rows" != "$provider,false,REQUIRED," ]; then
        log_error "Managed flow $alias differs from its required execution; repair it before enabling sign-in"
        return 1
    fi
}

# Keycloak verifies that a submitted execution belongs to the active browser
# flow. Use a private copy with its own execution IDs and nested parent chain.
ensure_managed_browser_copy() {
    local alias=marty-managed-native-browser-v3 browser copy metadata upstream_rows copied_rows
    browser=$(managed_flow_id browser) || return 1
    [ -n "$browser" ] || { log_error "Keycloak's built-in browser flow is unavailable"; return 1; }
    metadata=$(kcadm_safe get "authentication/flows/$browser" -r "$REALM" \
        --fields id,alias,providerId,topLevel,builtIn --format csv --noquotes) || return 1
    [ "$metadata" = "$browser,browser,basic-flow,true,true" ] || return 1

    copy=$(managed_flow_id "$alias") || return 1
    if [ -z "$copy" ]; then
        copy=$(managed_subflow_id "$alias" auth-cookie) || return 1
    fi
    if [ -z "$copy" ]; then
        copy=$(kcadm_safe create authentication/flows/browser/copy -r "$REALM" -i \
            -s "newName=$alias") || return 1
    fi
    metadata=$(kcadm_safe get "authentication/flows/$copy" -r "$REALM" \
        --fields id,alias,providerId,topLevel,builtIn --format csv --noquotes) || return 1
    if [ "$metadata" = "$copy,$alias,basic-flow,true,false" ]; then
        kcadm_safe update "authentication/flows/$copy" -r "$REALM" -s topLevel=false >/dev/null || return 1
    elif [ "$metadata" != "$copy,$alias,basic-flow,false,false" ]; then
        log_error "Managed browser copy has unexpected ownership or flow settings"
        return 1
    fi
    metadata=$(kcadm_safe get "authentication/flows/$copy" -r "$REALM" \
        --fields id,alias,providerId,topLevel,builtIn --format csv --noquotes) || return 1
    [ "$metadata" = "$copy,$alias,basic-flow,false,false" ] || return 1
    upstream_rows=$(kcadm_safe get authentication/flows/browser/executions -r "$REALM" \
        --fields providerId,authenticationFlow,requirement,level,index,priority --format csv --noquotes) || return 1
    copied_rows=$(kcadm_safe get "authentication/flows/$alias/executions" -r "$REALM" \
        --fields providerId,authenticationFlow,requirement,level,index,priority --format csv --noquotes) || return 1
    if [ -z "$upstream_rows" ] || [ "$upstream_rows" != "$copied_rows" ]; then
        log_error "Managed browser copy differs from Keycloak's built-in browser"
        return 1
    fi
    printf '%s\n' "$copy"
}

# The conditional subflow runs the copied browser for the method selected by
# Flow. Proved credential authentication still reaches the completion gate.
ensure_managed_native_flow() {
    local browser="$1" native rows condition expected
    native=$(ensure_managed_flow marty-managed-native-v3 false) || return 1
    condition='marty-flow-native-method,false,REQUIRED,'
    expected=$(printf '%s\n,true,REQUIRED,%s' "$condition" "$browser")
    rows=$(managed_execution_rows marty-managed-native-v3) || return 1
    if [ -z "$rows" ]; then
        kcadm_safe create authentication/executions -r "$REALM" -s "parentFlow=$native" \
            -s authenticator=marty-flow-native-method -s authenticatorFlow=false \
            -s requirement=REQUIRED -s priority=10 >/dev/null || return 1
        rows=$(managed_execution_rows marty-managed-native-v3) || return 1
    fi
    if [ "$rows" = "$condition" ]; then
        kcadm_safe create authentication/executions -r "$REALM" -s "parentFlow=$native" \
            -s "flowId=$browser" -s authenticatorFlow=true -s requirement=REQUIRED \
            -s priority=20 >/dev/null || return 1
        rows=$(managed_execution_rows marty-managed-native-v3) || return 1
    fi
    if [ "$rows" != "$expected" ]; then
        log_error "Managed native method differs from its condition and upstream browser; sign-in is not enabled"
        return 1
    fi
    printf '%s\n' "$native"
}

# A new wrapper avoids replacing/deleting an execution that references the
# shared native browser: the pinned Admin API deep-deletes child flows. The
# previous wrapper remains untouched and is never a fallback for this image.
ensure_managed_method_wrapper() {
    local native="$1" wrapper rows admitted selected expected
    wrapper=$(ensure_managed_flow marty-managed-browser-v3) || return 1
    admitted='marty-flow-admission,false,REQUIRED,'
    selected=$(printf '%s\n,true,CONDITIONAL,%s' "$admitted" "$native")
    expected=$(printf '%s\nmarty-flow-completion,false,REQUIRED,' "$selected")
    rows=$(managed_execution_rows marty-managed-browser-v3) || return 1
    # Resume only exact prefixes of this owned graph. An unexpected execution,
    # requirement, order or child reference is never overwritten.
    if [ -z "$rows" ]; then
        kcadm_safe create authentication/executions -r "$REALM" -s "parentFlow=$wrapper" \
            -s authenticator=marty-flow-admission -s authenticatorFlow=false \
            -s requirement=REQUIRED -s priority=10 >/dev/null || return 1
        rows=$(managed_execution_rows marty-managed-browser-v3) || return 1
    fi
    if [ "$rows" = "$admitted" ]; then
        kcadm_safe create authentication/executions -r "$REALM" -s "parentFlow=$wrapper" \
            -s "flowId=$native" -s authenticatorFlow=true -s requirement=CONDITIONAL \
            -s priority=20 >/dev/null || return 1
        rows=$(managed_execution_rows marty-managed-browser-v3) || return 1
    fi
    if [ "$rows" = "$selected" ]; then
        kcadm_safe create authentication/executions -r "$REALM" -s "parentFlow=$wrapper" \
            -s authenticator=marty-flow-completion -s authenticatorFlow=false \
            -s requirement=REQUIRED -s priority=30 >/dev/null || return 1
        rows=$(managed_execution_rows marty-managed-browser-v3) || return 1
    fi
    if [ "$rows" != "$expected" ]; then
        log_error "Managed browser v3 differs from admission, conditional native method and completion; sign-in is not enabled"
        return 1
    fi
    printf '%s\n' "$wrapper"
}

# Client-policy endpoints replace the complete realm-local collection. Prepare
# the update with the provider's existing Jackson dependency, retain every other
# entry, and refuse a conflicting managed entry instead of silently repairing it.
# All network access remains in kcadm; the helper only reads private JSON files.
configure_managed_issuer_policy() {
    local managed_java server_info version collection snapshot proposed observed index
    local -a policy_updates=() policy_readbacks=() policy_collections=(profiles policies)
    if [ -z "$REALM" ] || [ "$REALM" = master ]; then
        log_error "Managed issuer policy requires the application realm, never the operator master realm"
        return 1
    fi
    server_info=$("$KCADM" get serverinfo 2>/dev/null) || return 1
    server_info=$(printf '%s' "$server_info" | tr -d '\n\r\t ')
    version=$(printf '%s' "$server_info" | sed -n 's/.*"systemInfo":{[^}]*"version":"\([^"]*\)".*/\1/p')
    if [ "$version" != "26.8.0" ] && [ "$version" != "26.8.3" ]; then
        log_error "Managed issuer policy requires qualified Keycloak 26.8.0 or 26.8.3"
        return 1
    fi
    managed_java=java
    if [ -n "${JAVA_HOME:-}" ]; then managed_java="$JAVA_HOME/bin/java"; fi
    for collection in "${policy_collections[@]}"; do
        snapshot=$(mktemp /tmp/kc-setup-XXXXXX.json) || return 1
        TEMP_FILES="${TEMP_FILES:-} $snapshot"
        proposed=$(mktemp /tmp/kc-setup-XXXXXX.json) || return 1
        TEMP_FILES="${TEMP_FILES:-} $proposed"
        observed=$(mktemp /tmp/kc-setup-XXXXXX.json) || return 1
        TEMP_FILES="${TEMP_FILES:-} $observed"
        if ! "$KCADM" get "client-policies/$collection" -r "$REALM" \
                -q "include-global-$collection=false" >"$snapshot" 2>/dev/null \
            || ! "$managed_java" -cp '/opt/keycloak/lib/lib/main/*:/opt/keycloak/providers/marty-openbao-provider.jar' \
                dev.marty.keycloak.flow.ManagedIssuerPolicyConfiguration \
                merge "$collection" "$snapshot" >"$proposed"; then
            log_error "Managed issuer $collection cannot be prepared; managed sign-in configuration stopped"
            return 1
        fi
        # Detect edits since the snapshot before replacing a collection. The
        # pinned Admin API has no collection CAS: run one configurator with no
        # concurrent operator policy edits, and confirm the full readback below.
        if ! "$KCADM" get "client-policies/$collection" -r "$REALM" \
                -q "include-global-$collection=false" >"$observed" 2>/dev/null \
            || ! "$managed_java" -cp '/opt/keycloak/lib/lib/main/*:/opt/keycloak/providers/marty-openbao-provider.jar' \
                dev.marty.keycloak.flow.ManagedIssuerPolicyConfiguration \
                unchanged "$collection" "$snapshot" "$observed"; then
            log_error "Realm client $collection changed during issuer-policy preparation"
            return 1
        fi
        if ! kcadm_secret_safe update "client-policies/$collection" -r "$REALM" -n -f "$proposed"; then
            log_error "Managed issuer $collection could not be installed"
            return 1
        fi
        policy_updates+=("$proposed")
        policy_readbacks+=("$observed")
    done
    # Read both collections after both writes, before selecting a login flow.
    # The verifier checks the exact enabled any-client gate and equality of all
    # unrelated entries, not merely the presence of the managed profile's name.
    for index in 0 1; do
        collection="${policy_collections[$index]}"
        observed="${policy_readbacks[$index]}"
        if ! "$KCADM" get "client-policies/$collection" -r "$REALM" \
                -q "include-global-$collection=false" >"$observed" 2>/dev/null \
            || ! "$managed_java" -cp '/opt/keycloak/lib/lib/main/*:/opt/keycloak/providers/marty-openbao-provider.jar' \
                dev.marty.keycloak.flow.ManagedIssuerPolicyConfiguration \
                verify "$collection" "${policy_updates[$index]}" "$observed"; then
            log_error "Managed issuer $collection readback differs; managed sign-in configuration stopped"
            return 1
        fi
    done
    log_success "Managed issuer policy installed and read back with existing realm policies preserved"
}

configure_managed_authentication() {
    local browser native wrapper client org application action
    if [ "$(normalize_bool "$KEYCLOAK_ORGANIZATION_IDENTITY_FIRST_ENABLED" false)" = true ]; then
        log_error "Organization identity-first selection is retired; select an organization provider in its managed Flow binding"
        return 1
    fi
    configure_managed_issuer_policy || return 1
    # Register the gate before changing any browser configuration. Missing SPI
    # deployment or interrupted migration must not leave another login path open.
    if ! "$KCADM" get authentication/required-actions/marty-flow-required -r "$REALM" >/dev/null 2>&1; then
        kcadm_safe create authentication/register-required-action -r "$REALM" \
            -s providerId=marty-flow-required -s 'name=Require completed organization Flow' >/dev/null || return 1
    fi
    kcadm_safe update authentication/required-actions/marty-flow-required -r "$REALM" \
        -s enabled=true -s defaultAction=false -s priority=2000000000 >/dev/null || return 1
    if ! passkey_field_matches authentication/required-actions/marty-flow-required enabled true \
        || ! passkey_field_matches authentication/required-actions/marty-flow-required defaultAction false \
        || ! passkey_field_matches authentication/required-actions/marty-flow-required priority 2000000000; then
        log_error "Managed Flow required-action gate is unavailable"
        return 1
    fi
    ensure_managed_leaf_flow marty-managed-first-broker deny-access-authenticator || return 1
    ensure_managed_leaf_flow marty-managed-post-broker marty-flow-completion || return 1
    browser=$(ensure_managed_browser_copy) || return 1
    native=$(ensure_managed_native_flow "$browser") || return 1
    wrapper=$(ensure_managed_method_wrapper "$native") || return 1
    [ -n "$wrapper" ] || { log_error "Managed browser v3 is unavailable"; return 1; }
    client=$(get_client_uuid marty-ui)
    [ -n "$client" ] || { log_error "Registered marty-ui client is missing"; return 1; }
    kcadm_safe update "clients/$client" -r "$REALM" -s directAccessGrantsEnabled=false \
        -s implicitFlowEnabled=false -s 'authenticationFlowBindingOverrides={}' \
        -s 'attributes."oauth2.device.authorization.grant.enabled"=false' \
        -s 'attributes."oidc.ciba.grant.enabled"=false' \
        -s 'attributes."oauth2.jwt.authorization.grant.enabled"=false' \
        -s 'attributes."standard.token.exchange.enabled"=false' >/dev/null || return 1
    org="${AUTH_ORGANIZATION_ID:-${MARTY_ORG_ID:-}}"
    application="${AUTH_APPLICATION_ID:-oidc-login}"
    if [ -n "$org" ]; then
        if [[ ! "$org" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] \
            || [[ ! "$application" =~ ^[a-z0-9][a-z0-9._-]{0,63}$ ]]; then
            log_error "Managed client registration requires an explicit lowercase organization UUID and application ID"
            return 1
        fi
        kcadm_safe update "clients/$client" -r "$REALM" \
            -s "attributes.\"marty.organization_id\"=$org" \
            -s "attributes.\"marty.application_id\"=$application" >/dev/null || return 1
    else
        log_warning "No organization selected: client sign-in remains unavailable until marty.organization_id and its approved Flow binding are configured"
    fi
    # The realm's imported deny flow remains selected until the issuer policy,
    # final required action, exact wrapper graph and client settings are ready.
    kcadm_safe update "realms/$REALM" -s browserFlow=marty-managed-browser-v3 \
        -s firstBrokerLoginFlow=marty-managed-first-broker -s directGrantFlow=marty-managed-first-broker >/dev/null || return 1
    log_success "Managed authentication and issuer gates configured; an active organization binding is required for sign-in"
}

# ─── Authentication ──────────────────────────────────────────────────────────
authenticate_keycloak() {
    log_info "Waiting for Keycloak to be ready..."
    
    local attempts=0
    while [ $attempts -lt $MAX_RETRIES ]; do
        if "$KCADM" config credentials \
                --server "$KC_URL" --realm master \
                --user "$ADMIN" --password "$PASS" > /dev/null 2>&1; then
            log_success "Keycloak authenticated after $((attempts * RETRY_DELAY))s"
            return 0
        fi
        
        attempts=$((attempts + 1))
        sleep $RETRY_DELAY
    done
    
    log_error "Keycloak did not become ready in time (tried for $((MAX_RETRIES * RETRY_DELAY))s)"
    exit 1
}

# ─── Realm Login & Email Settings ────────────────────────────────────────────
configure_realm_login_settings() {
    local registration_enabled verify_email reset_password_enabled
    registration_enabled="$(normalize_bool "$KEYCLOAK_USER_REGISTRATION_ENABLED" false)"
    if [ "$registration_enabled" = true ]; then
        log_error "Self-registration is retired for managed sign-in; provision an existing organization member before authentication"
        return 1
    fi
    verify_email="$(normalize_bool "$KEYCLOAK_VERIFY_EMAIL" false)"
    reset_password_enabled="$(normalize_bool "$KEYCLOAK_RESET_PASSWORD_ENABLED" true)"

    log_info "Patching realm login settings (registration=${registration_enabled}, verifyEmail=${verify_email}, resetPassword=${reset_password_enabled})"

    local update_succeeded=false
    if kcadm_safe update "realms/${REALM}" \
        -s "registrationAllowed=${registration_enabled}" \
        -s "verifyEmail=${verify_email}" \
        -s "resetPasswordAllowed=${reset_password_enabled}"; then
        update_succeeded=true
    fi

    # A successful update alone is not evidence that the requested policy is
    # effective. Read only the three public booleans; never the realm's secrets.
    local realm_config flattened current_registration current_verify_email current_reset_password
    if ! realm_config=$(kcadm_safe get "realms/${REALM}" --fields registrationAllowed,verifyEmail,resetPasswordAllowed 2>/dev/null); then
        log_error "Cannot verify the configured realm login settings"
        return 1
    fi
    flattened="$(printf '%s' "$realm_config" | tr -d '\n[:space:]')"
    local boolean_fields='^\{("[A-Za-z]+":(true|false),){2}"[A-Za-z]+":(true|false)\}$'
    if [[ ! "$flattened" =~ $boolean_fields ]]; then
        log_error "Realm login settings readback is incomplete or invalid"
        return 1
    fi
    current_registration="$(printf '%s' "$flattened" | sed -n 's/.*"registrationAllowed":\(true\|false\)[,}].*/\1/p')"
    current_verify_email="$(printf '%s' "$flattened" | sed -n 's/.*"verifyEmail":\(true\|false\)[,}].*/\1/p')"
    current_reset_password="$(printf '%s' "$flattened" | sed -n 's/.*"resetPasswordAllowed":\(true\|false\)[,}].*/\1/p')"

    if [ "$current_registration" != "$registration_enabled" ] \
        || [ "$current_verify_email" != "$verify_email" ] \
        || [ "$current_reset_password" != "$reset_password_enabled" ]; then
        log_error "Realm login settings do not match the requested configuration"
        return 1
    fi
    if [ "$update_succeeded" != true ]; then
        log_warning "Realm update failed; readback confirms the requested login settings are already effective"
    fi
    log_success "Realm login settings configured and verified"
}

# Read a single public JSON field. Never fetch or log the entire realm.
passkey_field_matches() {
    local resource="$1" field="$2" expected="$3" current
    current=$("$KCADM" get "$resource" -r "$REALM" --fields "$field" 2>/dev/null) || return 1
    # Normalize formatting for these closed scalar/algorithm-array responses,
    # preserving spaces inside values such as the "not specified" sentinel.
    current=$(printf '%s' "$current" | sed -E 's/^[[:space:]]*//;s/[[:space:]]*$//;s/"[[:space:]]*:[[:space:]]*/":/g;s/,[[:space:]]*/,/g;s/\[[[:space:]]*/[/g;s/[[:space:]]*\]/]/g;s/\{[[:space:]]*/{/g;s/[[:space:]]*\}/}/g' | tr -d '\n\r')
    [ "$current" = "{\"${field}\":${expected}}" ]
}

configure_passkey_login() {
    local enabled="$KEYCLOAK_PASSKEYS_ENABLED" rp="$KEYCLOAK_PASSKEY_RP_ID" label current server_info
    [ -n "$enabled" ] || return 0
    if [[ "$enabled" != true && "$enabled" != false ]]; then
        log_error "KEYCLOAK_PASSKEYS_ENABLED must be true, false, or empty to preserve policy"
        return 1
    fi
    if [ "$enabled" = true ]; then
        if [[ -z "$rp" || ${#rp} -gt 253 ]]; then
            log_error "Passkeys require an explicit stable public RP hostname"
            return 1
        fi
        local -a labels
        IFS='.' read -r -a labels <<< "$rp"
        for label in "${labels[@]}"; do
            if [[ ${#label} -gt 63 || ! "$label" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]]; then
                log_error "Passkey RP ID must be a lowercase hostname without a scheme, port or path"
                return 1
            fi
        done
        if [[ "$rp" == *. ]]; then
            log_error "Passkey RP ID must not have a trailing dot"
            return 1
        fi
    fi
    # The integrated forms and native passkey policy are qualified
    # against the exact pinned version. Requalify before extending this boundary.
    # Fail closed for explicit management on a different version, rather than
    # claiming that an ignored representation field successfully enabled login.
    # kcadm's top-level field filter drops the nested version. Server info is
    # public admin metadata, not a realm credential representation; keep it local
    # and extract only the system version without logging the response.
    server_info=$("$KCADM" get serverinfo 2>/dev/null) || return 1
    server_info=$(printf '%s' "$server_info" | tr -d '\n\r\t ')
    current=$(printf '%s' "$server_info" | sed -n 's/.*"systemInfo":{[^}]*"version":"\([^"]*\)".*/\1/p')
    if [ "$current" != "26.8.0" ] && [ "$current" != "26.8.3" ]; then
        log_error "Managed passkey login requires qualified Keycloak 26.8.0 or 26.8.3"
        return 1
    fi
    if [ "$enabled" = true ]; then
        # A configured RP ID is a credential boundary, not a replaceable setting.
        if ! passkey_field_matches "realms/$REALM" webAuthnPolicyPasswordlessRpId '""' \
            && ! passkey_field_matches "realms/$REALM" webAuthnPolicyPasswordlessRpId "\"$rp\""; then
            log_error "Existing passkey RP ID differs or cannot be verified; preserve credentials and plan migration"
            return 1
        fi
        kcadm_secret_safe update "realms/$REALM" \
            -s "webAuthnPolicyPasswordlessRpId=$rp" \
            -s 'webAuthnPolicyPasswordlessRpEntityName=ElevenID' \
            -s 'webAuthnPolicyPasswordlessSignatureAlgorithms=["ES256","RS256"]' \
            -s webAuthnPolicyPasswordlessUserVerificationRequirement=required \
            -s webAuthnPolicyPasswordlessResidentKey=required \
            -s webAuthnPolicyPasswordlessAttestationConveyancePreference=none \
            -s 'webAuthnPolicyPasswordlessAuthenticatorAttachment=not specified' \
            -s webAuthnPolicyPasswordlessMediation=conditional || return 1
        local field expected
        for field in RpId RpEntityName SignatureAlgorithms UserVerificationRequirement ResidentKey AttestationConveyancePreference AuthenticatorAttachment Mediation; do
            case "$field" in
                RpId) expected="\"$rp\"" ;;
                RpEntityName) expected='"ElevenID"' ;;
                SignatureAlgorithms) expected='["ES256","RS256"]' ;;
                UserVerificationRequirement|ResidentKey) expected='"required"' ;;
                AttestationConveyancePreference) expected='"none"' ;;
                AuthenticatorAttachment) expected='"not specified"' ;;
                Mediation) expected='"conditional"' ;;
            esac
            if ! passkey_field_matches "realms/$REALM" "webAuthnPolicyPasswordless$field" "$expected"; then
                log_error "Passwordless policy readback failed for $field"
                return 1
            fi
        done
        kcadm_secret_safe update authentication/required-actions/webauthn-register-passwordless \
            -r "$REALM" -s enabled=true -s defaultAction=false || return 1
        if ! passkey_field_matches authentication/required-actions/webauthn-register-passwordless enabled true \
            || ! passkey_field_matches authentication/required-actions/webauthn-register-passwordless defaultAction false; then
            log_error "Optional passkey enrollment could not be verified"
            return 1
        fi
    fi
    # Disable only login on rollback: do not delete credentials, alter provider
    # links or rewrite the remaining passwordless policy and required actions.
    kcadm_secret_safe update "realms/$REALM" -s "webAuthnPolicyPasswordlessPasskeysEnabled=$enabled" || return 1
    if ! passkey_field_matches "realms/$REALM" webAuthnPolicyPasswordlessPasskeysEnabled "$enabled"; then
        log_error "Passkey login setting did not persist"
        return 1
    fi
    log_success "Passkey login configured and verified; existing login methods retained"
}

configure_realm_smtp_settings() {
    if [ -z "$KEYCLOAK_SMTP_HOST" ]; then
        if [ "$(normalize_bool "$KEYCLOAK_VERIFY_EMAIL" false)" = "true" ]; then
            log_warning "KEYCLOAK_VERIFY_EMAIL=true but no KEYCLOAK_SMTP_HOST/SMTP_HOST configured"
        else
            log_info "No Keycloak SMTP host configured — preserving imported realm SMTP settings"
        fi
        return 0
    fi

    local smtp_auth smtp_ssl smtp_starttls
    smtp_auth="false"
    if [ -n "$KEYCLOAK_SMTP_USERNAME" ] || [ -n "$KEYCLOAK_SMTP_PASSWORD" ]; then
        smtp_auth="true"
    fi
    smtp_ssl="$(normalize_bool "$KEYCLOAK_SMTP_SSL" false)"
    smtp_starttls="$(normalize_bool "$KEYCLOAK_SMTP_STARTTLS" false)"

    log_info "Patching realm SMTP settings (host=${KEYCLOAK_SMTP_HOST}, port=${KEYCLOAK_SMTP_PORT}, auth=${smtp_auth}, ssl=${smtp_ssl}, starttls=${smtp_starttls})"

    # Keep credentials out of process arguments as well as command output.
    local payload
    payload=$(create_temp_file)
    TEMP_FILES="${TEMP_FILES:-} $payload"
    cat > "$payload" <<EOF
{"smtpServer":{
  "host":"$(json_escape "$KEYCLOAK_SMTP_HOST")",
  "port":"$(json_escape "$KEYCLOAK_SMTP_PORT")",
  "from":"$(json_escape "$KEYCLOAK_SMTP_FROM")",
  "fromDisplayName":"$(json_escape "$KEYCLOAK_SMTP_FROM_DISPLAY_NAME")",
  "auth":"$smtp_auth","ssl":"$smtp_ssl","starttls":"$smtp_starttls",
  "user":"$(json_escape "$KEYCLOAK_SMTP_USERNAME")",
  "password":"$(json_escape "$KEYCLOAK_SMTP_PASSWORD")"
}}
EOF
    # --file disables kcadm's default merge; retain unrelated realm settings.
    if ! kcadm_secret_safe update "realms/${REALM}" --merge -f "$payload"; then
        rm -f -- "$payload"
        log_error "Failed to configure realm SMTP settings"
        return 1
    fi
    rm -f -- "$payload"
    log_success "Realm SMTP settings configured"
}

# Global social-provider selection is retired. External OIDC is an org-scoped
# Keycloak broker referenced by the admitted Flow, never a process-wide switch.
configure_google_idp() {
    if [ "$(normalize_bool "$KEYCLOAK_SOCIAL_LOGIN_ENABLED" false)" = true ] \
        || [ -n "$GOOGLE_CID" ] || [ -n "$GOOGLE_SEC" ]; then
        log_error "Global social login is retired; migrate the provider to an organization-scoped OIDC broker and managed Flow binding"
        return 1
    fi
    # Preserve existing links for an explicit migration; never re-enable this
    # legacy shared provider or infer organization ownership from its users.
    if "$KCADM" get identity-provider/instances/google -r "$REALM" --fields enabled >/dev/null 2>&1; then
        kcadm_secret_safe update identity-provider/instances/google -r "$REALM" -s enabled=false || return 1
    fi
}

# ─── Profile Scope Picture Mapper ────────────────────────────────────────────
configure_profile_scope_picture_mapper() {
    log_info "Configuring profile scope picture protocol mapper..."
    
    local profile_scope_id
    profile_scope_id=$(kcadm_safe get client-scopes -r "$REALM" 2>/dev/null \
        | grep -B2 '"name" : "profile"' | grep '"id"' \
        | sed 's/.*"id" : "//;s/".*//' | head -1)
    
    if [ -z "$profile_scope_id" ]; then
        log_warning "Could not find profile scope — skipping picture protocol mapper"
        return 0
    fi
    
    local protocol_mappers
    protocol_mappers=$(kcadm_safe get "client-scopes/$profile_scope_id/protocol-mappers/models" \
        -r "$REALM" 2>/dev/null || echo "")
    
    if echo "$protocol_mappers" | grep -q '"name" : "picture"'; then
        log_success "Picture protocol mapper already exists on profile scope"
        return 0
    fi
    
    local proto_json
    read -r -d '' proto_json <<'PROTOEOF' || true
{
  "name": "picture",
  "protocol": "openid-connect",
  "protocolMapper": "oidc-usermodel-attribute-mapper",
  "consentRequired": false,
  "config": {
    "userinfo.token.claim": "true",
    "user.attribute": "picture",
    "id.token.claim": "true",
    "access.token.claim": "true",
    "claim.name": "picture",
    "jsonType.label": "String"
  }
}
PROTOEOF
    
    local temp_file
    temp_file=$(create_temp_file)
    echo "$proto_json" > "$temp_file"
    
    if kcadm_safe create "client-scopes/$profile_scope_id/protocol-mappers/models" \
        -r "$REALM" -f "$temp_file"; then
        log_success "Created picture protocol mapper on profile scope"
    else
        log_warning "Could not create picture protocol mapper (may already exist)"
    fi
}

# ─── Marty UI Client Configuration ───────────────────────────────────────────
configure_marty_ui_auth_time() {
    # Imported realms do not necessarily have Keycloak's built-in basic scope.
    # Auth requires this provider-owned session timestamp for max_age checks.
    local client_uuid mapper_id existing payload operation readback compact field
    mapper_id="77d88d3d-5860-44f1-9598-5b528566fd4a"
    client_uuid=$(get_client_uuid "marty-ui")
    if [ -z "$client_uuid" ] || ! existing=$(kcadm_safe get \
        "clients/$client_uuid/protocol-mappers/models" -r "$REALM" --fields id); then
        log_error "Cannot inspect Marty UI authentication timestamp mapper"
        return 1
    fi
    payload=$(create_temp_file)
    cat > "$payload" <<'AUTHTIME'
{
  "id": "77d88d3d-5860-44f1-9598-5b528566fd4a",
  "name": "marty-auth-time",
  "protocol": "openid-connect",
  "protocolMapper": "oidc-usersessionmodel-note-mapper",
  "consentRequired": false,
  "config": {
    "user.session.note": "AUTH_TIME",
    "claim.name": "auth_time",
    "jsonType.label": "long",
    "id.token.claim": "true",
    "access.token.claim": "false",
    "userinfo.token.claim": "false"
  }
}
AUTHTIME
    operation=create
    if printf '%s' "$existing" | grep -Fq "\"$mapper_id\""; then
        operation=update
    fi
    local resource="clients/$client_uuid/protocol-mappers/models"
    if [ "$operation" = update ]; then resource="$resource/$mapper_id"; fi
    if ! kcadm_safe "$operation" "$resource" -r "$REALM" -f "$payload" >/dev/null; then
        log_error "Cannot configure Marty UI authentication timestamp mapper"
        return 1
    fi
    if ! readback=$(kcadm_safe get "clients/$client_uuid/protocol-mappers/models/$mapper_id" \
        -r "$REALM"); then
        log_error "Cannot verify Marty UI authentication timestamp mapper"
        return 1
    fi
    # Normalize delimiter whitespace only; spaces inside a claim value matter.
    compact=$(printf '%s' "$readback" | sed -E 's/"[[:space:]]*:[[:space:]]*/":/g' | tr -d '\n\r')
    for field in '"id":"77d88d3d-5860-44f1-9598-5b528566fd4a"' \
        '"name":"marty-auth-time"' '"protocol":"openid-connect"' \
        '"protocolMapper":"oidc-usersessionmodel-note-mapper"' \
        '"user.session.note":"AUTH_TIME"' '"claim.name":"auth_time"' \
        '"jsonType.label":"long"' '"id.token.claim":"true"' \
        '"access.token.claim":"false"' '"userinfo.token.claim":"false"'; do
        if ! printf '%s' "$compact" | grep -Fq "$field"; then
            log_error "Marty UI authentication timestamp mapper readback differs"
            return 1
        fi
    done
    log_success "Marty UI authentication timestamp mapper configured and verified"
}

configure_marty_ui_redirect_uris() {
    if [ -z "$PUBLIC_DOMAIN" ] && [ -z "$UI_BASE_URL" ]; then
        log_warning "PUBLIC_DOMAIN and UI_BASE_URL are not set — skipping marty-ui client redirect URI configuration"
        return 0
    fi
    
    log_info "Configuring marty-ui client for public domain: $PUBLIC_DOMAIN"
    
    local client_uuid
    client_uuid=$(get_client_uuid "marty-ui")
    
    if [ -z "$client_uuid" ]; then
        log_error "Required marty-ui client not found in realm $REALM"
        return 1
    fi

    local origins_csv
    if [ -n "$UI_BASE_URL" ]; then
        origins_csv="${UI_BASE_URL%/}"
    else
        origins_csv="https://${PUBLIC_DOMAIN}"
    fi
    if [ -n "$UI_ADDITIONAL_BASE_URLS" ]; then
        origins_csv="${origins_csv},${UI_ADDITIONAL_BASE_URLS}"
    fi

    local replace_origins
    replace_origins="$(normalize_bool "$KEYCLOAK_REPLACE_UI_ORIGINS" false)"
    if [ "$replace_origins" = "true" ]; then
        local desired_redirects_csv desired_web_origins_csv desired_logout_csv
        desired_redirects_csv=""
        desired_web_origins_csv=""
        desired_logout_csv=""

        IFS=',' read -r -a ui_origins <<< "$origins_csv"
        for ui_origin in "${ui_origins[@]}"; do
            ui_origin="$(echo "$ui_origin" | xargs)"
            if [ -z "$ui_origin" ]; then
                continue
            fi

            ui_origin="${ui_origin%/}"
            if [ -z "$desired_redirects_csv" ]; then
                desired_redirects_csv="${ui_origin}/*"
                desired_web_origins_csv="${ui_origin}"
                desired_logout_csv="${ui_origin}/*"
            else
                desired_redirects_csv="${desired_redirects_csv},${ui_origin}/*"
                desired_web_origins_csv="${desired_web_origins_csv},${ui_origin}"
                desired_logout_csv="${desired_logout_csv},${ui_origin}/*"
            fi
        done

        if [ -z "$desired_redirects_csv" ]; then
            log_error "No UI origins available to configure marty-ui client"
            return 1
        fi

        local desired_redirects desired_web_origins desired_logout
        desired_redirects="$(json_array_from_csv "$desired_redirects_csv")"
        desired_web_origins="$(json_array_from_csv "$desired_web_origins_csv")"
        desired_logout="$(post_logout_from_csv "$desired_logout_csv")"

        if kcadm_safe update "clients/$client_uuid" -r "$REALM" \
            -s "redirectUris=${desired_redirects}" \
            -s "webOrigins=${desired_web_origins}" \
            -s "attributes.\"post.logout.redirect.uris\"=${desired_logout}" > /dev/null; then
            log_success "Replaced marty-ui redirect/web/post-logout origins with configured UI origins: ${desired_web_origins_csv}"
        else
            log_error "Failed to replace marty-ui redirect/web/post-logout origins"
            return 1
        fi
        return 0
    fi

    IFS=',' read -r -a ui_origins <<< "$origins_csv"
    for ui_origin in "${ui_origins[@]}"; do
        ui_origin="$(echo "$ui_origin" | xargs)"
        if [ -z "$ui_origin" ]; then
            continue
        fi

        ui_origin="${ui_origin%/}"
        local origin_redirect="${ui_origin}/*"
        local origin_post_logout="${ui_origin}/*"

        # Refresh config after each update so multiple origins append cleanly.
        local current_config
        current_config=$(kcadm_safe get "clients/$client_uuid" -r "$REALM" \
            --fields redirectUris,webOrigins,attributes 2>/dev/null)
        local flattened_config
        flattened_config=$(echo "$current_config" | tr -d '\n')

        # Update redirect URIs
        if ! array_contains "$origin_redirect" "$current_config"; then
            local current_redirects
            current_redirects=$(echo "$flattened_config" \
                | sed -n 's/.*"redirectUris"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p')
            local new_redirects
            if [ -n "$current_redirects" ]; then
                new_redirects="${current_redirects}, \"${origin_redirect}\""
            else
                new_redirects="\"${origin_redirect}\""
            fi
            if kcadm_safe update "clients/$client_uuid" -r "$REALM" \
                -s "redirectUris=[${new_redirects}]"; then
                log_success "Added redirect URI: $origin_redirect"
            else
                log_error "Failed to add redirect URI: $origin_redirect"
                return 1
            fi
        else
            log_success "Redirect URI already present: $origin_redirect"
        fi

        current_config=$(kcadm_safe get "clients/$client_uuid" -r "$REALM" \
            --fields redirectUris,webOrigins,attributes 2>/dev/null)
        flattened_config=$(echo "$current_config" | tr -d '\n')

        # Update web origins
        if ! array_contains "\"$ui_origin\"" "$current_config"; then
            local current_origins
            current_origins=$(echo "$flattened_config" \
                | sed -n 's/.*"webOrigins"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p')
            local new_origins
            if [ -n "$current_origins" ]; then
                new_origins="${current_origins}, \"${ui_origin}\""
            else
                new_origins="\"${ui_origin}\""
            fi
            if kcadm_safe update "clients/$client_uuid" -r "$REALM" \
                -s "webOrigins=[${new_origins}]"; then
                log_success "Added web origin: $ui_origin"
            else
                log_error "Failed to add web origin: $ui_origin"
                return 1
            fi
        else
            log_success "Web origin already present: $ui_origin"
        fi

        current_config=$(kcadm_safe get "clients/$client_uuid" -r "$REALM" \
            --fields redirectUris,webOrigins,attributes 2>/dev/null)

        # Update post-logout redirect URIs
        if ! array_contains "$origin_post_logout" "$current_config"; then
            local current_logout
            current_logout=$(echo "$current_config" \
                | grep -o '"post\.logout\.redirect\.uris" : "[^"]*"' \
                | sed 's/"post\.logout\.redirect\.uris" : "//;s/"$//' || echo "")

            local new_logout
            if [ -n "$current_logout" ]; then
                new_logout="${current_logout}##${origin_post_logout}"
            else
                new_logout="$origin_post_logout"
            fi

            if kcadm_safe update "clients/$client_uuid" -r "$REALM" \
                -s "attributes.\"post.logout.redirect.uris\"=${new_logout}"; then
                log_success "Added post-logout redirect URI: $origin_post_logout"
            else
                log_error "Failed to add post-logout redirect URI: $origin_post_logout"
                return 1
            fi
        else
            log_success "Post-logout URI already present: $origin_post_logout"
        fi
    done
}

# ─── Marty API Client Secret ─────────────────────────────────────────────────
configure_marty_api_secret() {
    if [ -z "$MARTY_API_SECRET" ] || [ "$MARTY_API_SECRET" = "marty-api-secret-change-in-production" ]; then
        log_warning "MARTY_API_CLIENT_SECRET not set or using default — skipping"
        return 0
    fi
    
    log_info "Patching marty-api client secret..."
    
    local client_uuid
    client_uuid=$(get_client_uuid "marty-api")
    
    if [ -z "$client_uuid" ]; then
        log_error "Required marty-api client not found in realm $REALM"
        return 1
    fi
    
    local payload
    payload=$(create_temp_file)
    TEMP_FILES="${TEMP_FILES:-} $payload"
    printf '{"secret":"%s"}\n' "$(json_escape "$MARTY_API_SECRET")" > "$payload"
    if ! kcadm_secret_safe update "clients/$client_uuid" -r "$REALM" --merge -f "$payload"; then
        rm -f -- "$payload"
        log_error "Failed to configure marty-api client secret"
        return 1
    fi
    rm -f -- "$payload"
    log_success "marty-api client secret configured"
}

# ─── Execute ─────────────────────────────────────────────────────────────────
main "$@"
