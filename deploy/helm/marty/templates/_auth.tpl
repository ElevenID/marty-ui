{{- define "marty.authProvider" -}}
{{- $auth := .Values.auth | default dict -}}
{{- if or (ne ($auth.provider | default "keycloak") "keycloak") (not (empty $auth.external)) -}}
{{- fail "installation-wide external login is retired; configure an organization-scoped Keycloak OIDC broker and an approved application Flow binding" -}}
{{- end -}}
keycloak
{{- end -}}

{{- define "marty.authSelection" -}}
{{- dict "schema" "marty.kubernetes-auth-selection/v1" "provider" (include "marty.authProvider" .) | toJson -}}
{{- end -}}

{{- define "marty.validateAuthOverrides" -}}
{{- range $key := list "CREDENTIAL_LOGIN_MODE" "CREDENTIAL_LOGIN_POLICY_ID" "CREDENTIAL_LOGIN_TRUST_PROFILE_ID" "CREDENTIAL_LOGIN_TRUST_FRAMEWORK_ID" "CREDENTIAL_LOGIN_ISSUER_DID" "CREDENTIAL_LOGIN_REQUIRE_EXISTING_KEYCLOAK_USER" "CREDENTIAL_LOGIN_CREATE_USERS" "KEYCLOAK_ADMIN_URL" "OIDC_TRUSTED_ENDPOINT_ORIGINS" "OIDC_PROVIDER_NAME" "OIDC_ACCOUNT_URL" "OIDC_RECOVERY_URL" -}}
{{- if hasKey $.Values.config $key -}}
{{- fail (printf "config.%s is retired; authentication requires an enabled organization application Flow binding" $key) -}}
{{- end -}}
{{- end -}}
{{- if and (hasKey .Values.config "OIDC_PROVIDER_MODE") (ne .Values.config.OIDC_PROVIDER_MODE "keycloak") -}}
{{- fail "direct external OIDC is retired; configure the upstream provider in the organization's managed Flow" -}}
{{- end -}}
{{- end -}}
