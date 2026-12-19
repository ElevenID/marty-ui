{{- define "marty.authProvider" -}}
{{- $auth := .Values.auth | default dict -}}
{{- $provider := "keycloak" -}}
{{- if hasKey $auth "provider" -}}
{{- $provider = $auth.provider -}}
{{- end -}}
{{- if not (has $provider (list "keycloak" "external")) -}}
{{- fail "auth.provider must be keycloak or external" -}}
{{- end -}}
{{- $provider -}}
{{- end -}}

{{- define "marty.externalHttpsUrl" -}}
{{- $value := .value -}}
{{- if or (gt (len $value) 2048) (not (hasPrefix "https://" $value)) (regexMatch "[[:space:]\\\\]" $value) (and (not .displayLink) (regexMatch "[?#]" $value)) -}}
{{- fail (printf "%s must be an HTTPS URL of at most 2048 UTF-8 bytes without whitespace, a query or fragment" .name) -}}
{{- end -}}
{{- $url := urlParse $value -}}
{{- if or (ne $url.scheme "https") (empty $url.host) (not (empty $url.userinfo)) (regexMatch "[%*@]" $url.host) -}}
{{- fail (printf "%s must have an explicit HTTPS host without credentials or wildcards" .name) -}}
{{- end -}}
{{- /* Bracketed IPv6 and non-DNS hosts are deliberately outside this chart. */ -}}
{{- $authority := splitList ":" $url.host -}}
{{- $canonicalOrigin := printf "https://%s" (lower (index $authority 0)) -}}
{{- if gt (len $authority) 2 -}}
{{- fail (printf "%s must use a DNS host or IPv4 address" .name) -}}
{{- end -}}
{{- $_ := include "marty.endpointHost" (dict "name" .name "host" (index $authority 0) "allowIp" true "allowWildcard" false) -}}
{{- if eq (len $authority) 2 -}}
{{- $port := index $authority 1 -}}
{{- if or (not (regexMatch "^[0-9]{1,5}$" $port)) (lt (atoi $port) 1) (gt (atoi $port) 65535) -}}
{{- fail (printf "%s port must be between 1 and 65535" .name) -}}
{{- end -}}
{{- if ne (atoi $port) 443 -}}
{{- $canonicalOrigin = printf "%s:%d" $canonicalOrigin (atoi $port) -}}
{{- end -}}
{{- end -}}
{{- if and .originOnly (ne $value $canonicalOrigin) -}}
{{- fail (printf "%s must use canonical HTTPS origins: lowercase host, no path or trailing slash, and no default or padded port" .name) -}}
{{- end -}}
{{- end -}}

{{- define "marty.authSelection" -}}
{{- $provider := include "marty.authProvider" . -}}
{{- $auth := .Values.auth | default dict -}}
{{- $selection := dict "schema" "marty.kubernetes-auth-selection/v1" "provider" $provider -}}
{{- if eq $provider "external" -}}
{{- $external := deepCopy ($auth.external | default dict) -}}
{{- $issuer := required "auth.external.issuerUrl is required" $external.issuerUrl -}}
{{- include "marty.externalHttpsUrl" (dict "name" "auth.external.issuerUrl" "value" $issuer "originOnly" false) -}}
{{- if not (hasSuffix "/auth/v1" $issuer) -}}
{{- fail "managed external authentication currently requires an exact Supabase /auth/v1 issuer" -}}
{{- end -}}
{{- if not (regexMatch "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$" ($external.clientId | default "")) -}}
{{- fail "auth.external.clientId must be the registered UUID client ID" -}}
{{- end -}}
{{- if ne (join "," ($external.allowedAlgorithms | default list)) "ES256" -}}
{{- fail "managed Supabase authentication requires ES256 only" -}}
{{- end -}}
{{- if and (hasKey $external "maxAge") (ne (toString $external.maxAge) "0") -}}
{{- fail "managed Supabase authentication requires maxAge zero" -}}
{{- end -}}
{{- $_ := set $external "maxAge" 0 -}}
{{- $native := required "auth.external.nativeSupabaseTotp must configure the signed MFA proof adapter" $external.nativeSupabaseTotp -}}
{{- include "marty.externalHttpsUrl" (dict "name" "auth.external.nativeSupabaseTotp.authorizationOrigin" "value" (required "native authorizationOrigin is required" $native.authorizationOrigin) "originOnly" true) -}}
{{- if not (regexMatch "^sb_publishable_[A-Za-z0-9_-]{16,256}$" ($native.publishableKey | default "")) -}}
{{- fail "nativeSupabaseTotp.publishableKey must be a public Supabase publishable key" -}}
{{- end -}}
{{- $secret := $external.clientSecret | default dict -}}
{{- $method := required "auth.external.clientAuthMethod must be explicit" $external.clientAuthMethod -}}
{{- if or (not (has $method (list "none" "client_secret_basic" "client_secret_post"))) (and (eq $method "none") (not (empty $secret))) (and (ne $method "none") (empty $secret)) -}}
{{- fail "public clients cannot mount a secret; confidential clients require a dedicated clientSecret" -}}
{{- end -}}
{{- if $secret -}}
{{- range $logical, $name := .Values.existingSecrets -}}
{{- if or (eq $secret.name $logical) (eq $secret.name $name) -}}
{{- fail "auth.external.clientSecret must reference a dedicated OIDC client Secret" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $_ := set $external "clientSecret" $secret -}}
{{- $scopes := $external.scopes | default (list "openid" "profile" "email") -}}
{{- if or (not (has "openid" $scopes)) (not (has "email" $scopes)) -}}
{{- fail "managed Supabase sign-in requires openid and email scopes" -}}
{{- end -}}
{{- $_ := set $external "scopes" $scopes -}}
{{- $prompt := $external.prompt | default (list "login") -}}
{{- if not (has "login" $prompt) -}}
{{- fail "managed Supabase sign-in requires the login prompt" -}}
{{- end -}}
{{- $_ := set $external "prompt" $prompt -}}
{{- $_ := set $selection "external" $external -}}
{{- $_ := set $selection "organizationId" .Values.organization.id -}}
{{- $_ := set $selection "applicationId" (get .Values.config "AUTH_APPLICATION_ID" | default "oidc-login") -}}
{{- $_ := set $selection "adminEmail" (required "organization.adminEmail is required" .Values.organization.adminEmail) -}}
{{- $_ := set $selection "redirectUri" (printf "%s/v1/auth/callback" (include "marty.publicOrigin" .)) -}}
{{- $_ := set $selection "postLogoutRedirectUri" (include "marty.publicOrigin" .) -}}
{{- else if not (empty $auth.external) -}}
{{- fail "auth.external requires auth.provider=external" -}}
{{- end -}}
{{- $encoded := $selection | toJson -}}
{{- if gt (len $encoded) 16384 -}}
{{- fail "authentication selection exceeds the retained selection limit" -}}
{{- end -}}
{{- $encoded -}}
{{- end -}}

{{- define "marty.externalAuthConfig" -}}
{{- $selection := include "marty.authSelection" . | fromJson -}}
{{- $external := $selection.external -}}
OIDC_PROVIDER_MODE: managed_external
OIDC_NATIVE_PROOF_MODE: supabase_totp
SUPABASE_AUTH_UI_ORIGIN: {{ $external.nativeSupabaseTotp.authorizationOrigin | quote }}
SUPABASE_PUBLISHABLE_KEY: {{ $external.nativeSupabaseTotp.publishableKey | quote }}
OIDC_CLIENT_ID: {{ $external.clientId | quote }}
OIDC_ISSUER_URL: {{ $external.issuerUrl | quote }}
OIDC_ISSUER_URL_INTERNAL: {{ $external.issuerUrl | quote }}
OIDC_ISSUER_URL_EXTERNAL: {{ $external.issuerUrl | quote }}
OIDC_EXTERNAL_ISSUER_URL: {{ $external.issuerUrl | quote }}
OIDC_ALLOWED_ALGORITHMS: "ES256"
OIDC_SCOPES: {{ join "," $external.scopes | quote }}
OIDC_TOKEN_ENDPOINT_AUTH_METHOD: {{ $external.clientAuthMethod | quote }}
OIDC_PROMPT: {{ join " " $external.prompt | quote }}
OIDC_MAX_AGE_SECONDS: "0"
OIDC_REDIRECT_URI: {{ $selection.redirectUri | quote }}
OIDC_POST_LOGOUT_REDIRECT_URI: {{ $selection.postLogoutRedirectUri | quote }}
AUTH_PUBLIC_API_ORIGIN: {{ include "marty.publicOrigin" . | quote }}
AUTH_ORGANIZATION_ID: {{ $selection.organizationId | quote }}
AUTH_APPLICATION_ID: {{ $selection.applicationId | quote }}
KEYCLOAK_TOKEN_EXCHANGE_ENABLED: "false"
KEYCLOAK_PASSKEYS_ENABLED: "false"
{{- end -}}

{{- define "marty.validateAuthOverrides" -}}
{{- range $key := list "CREDENTIAL_LOGIN_MODE" "CREDENTIAL_LOGIN_POLICY_ID" "CREDENTIAL_LOGIN_TRUST_PROFILE_ID" "CREDENTIAL_LOGIN_TRUST_FRAMEWORK_ID" "CREDENTIAL_LOGIN_ISSUER_DID" "CREDENTIAL_LOGIN_REQUIRE_EXISTING_KEYCLOAK_USER" "CREDENTIAL_LOGIN_CREATE_USERS" "KEYCLOAK_ADMIN_URL" "OIDC_TRUSTED_ENDPOINT_ORIGINS" "OIDC_PROVIDER_NAME" "OIDC_ACCOUNT_URL" "OIDC_RECOVERY_URL" -}}
{{- if hasKey $.Values.config $key -}}
{{- fail (printf "config.%s is retired; authentication requires an enabled organization application Flow binding" $key) -}}
{{- end -}}
{{- end -}}
{{- if eq (include "marty.authProvider" .) "external" -}}
{{- range $key, $_ := .Values.config -}}
{{- if or (hasPrefix "OIDC_" $key) (hasPrefix "SUPABASE_" $key) (hasPrefix "KEYCLOAK_" $key) (hasPrefix "GATEWAY_KEYCLOAK_" $key) (hasPrefix "KC_" $key) (hasPrefix "MARTY_API_CLIENT_" $key) (hasPrefix "MARTY_ORG_ADMIN_" $key) (eq $key "MARTY_INITIALIZE_KEYCLOAK_DATABASE") (eq $key "AUTH_PUBLIC_API_ORIGIN") -}}
{{- fail (printf "config.%s conflicts with managed external authentication; use the typed auth selection" $key) -}}
{{- end -}}
{{- end -}}
{{- else -}}
{{- if and (hasKey .Values.config "OIDC_PROVIDER_MODE") (ne .Values.config.OIDC_PROVIDER_MODE "keycloak") -}}
{{- fail "direct external OIDC is retired; use the typed managed external provider selection" -}}
{{- end -}}
{{- range $key := list "OIDC_NATIVE_PROOF_MODE" "SUPABASE_AUTH_UI_ORIGIN" "SUPABASE_PUBLISHABLE_KEY" -}}
{{- if hasKey $.Values.config $key -}}
{{- fail (printf "config.%s requires typed managed external authentication" $key) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
