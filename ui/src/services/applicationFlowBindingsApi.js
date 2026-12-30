import { get, put, getErrorCode, withApiErrorHandling } from './api';
import { listFlows } from './flowsApi';
import { buildDefinedQueryString, requireOrganizationId, withQuery } from './queryUtils';

export const CREDENTIAL_LOGIN_APPLICATION = 'credential-login';
export const OIDC_LOGIN_APPLICATION = 'oidc-login';
export const OIDC_AUTHENTICATION_EXTENSION = 'urn:marty:flow:oidc-authentication:v1';
export const OIDC_AUTHENTICATION_COMPOSITION_EXTENSION = 'urn:marty:flow:oidc-authentication-composition:v1';
export const EXISTING_PRINCIPAL_SUBJECT = 'existing_principal_subject';
const BASE_PATH = '/v1/flows/application-bindings';
const PAGE_SIZE = 500;

const isVersion = (value) => Number.isInteger(value) && value > 0 && value <= 0xffffffff;
const isRevision = (value) => Number.isSafeInteger(value) && value >= 0;
const emptyObject = (value) => value != null && typeof value === 'object' && !Array.isArray(value)
  && Object.keys(value).length === 0;
const onlyKeys = (value, keys) => value != null && typeof value === 'object' && !Array.isArray(value)
  && Object.keys(value).every((key) => keys.includes(key));
export const isAuthenticationCompositionReference = (value) => onlyKeys(value, ['flow_definition_id', 'flow_definition_version'])
  && isAuthenticationApproverPrincipal(value.flow_definition_id) && isVersion(value.flow_definition_version);
const compositionKey = (value) => value == null ? '' : `${value.flow_definition_id}:${value.flow_definition_version}`;
const credentialMethodKey = (value) => value == null ? '' : `${value.application_id}:${value.binding_revision}`;
export const isAuthenticationApproverPrincipal = (value) => typeof value === 'string'
  && /^[!-~]{1,255}$/.test(value) && !value.startsWith('api_key:');
export const isAuthenticationApprovalConfiguration = (value) => onlyKeys(value, ['schema_version', 'approver_principal_ids', 'expires_after_seconds'])
  && value.schema_version === 1 && Array.isArray(value.approver_principal_ids)
  && value.approver_principal_ids.length >= 1 && value.approver_principal_ids.length <= 32
  && value.approver_principal_ids.every((id, index) => isAuthenticationApproverPrincipal(id)
    && (index === 0 || value.approver_principal_ids[index - 1] < id))
  && Number.isInteger(value.expires_after_seconds) && value.expires_after_seconds >= 30 && value.expires_after_seconds <= 900;
export const isAuthenticationCredentialConfiguration = (value) => onlyKeys(value, ['application_id', 'binding_revision'])
  && isApplicationId(value.application_id) && isRevision(value.binding_revision) && value.binding_revision > 0;
export const isProviderRegistration = (value) => value != null && typeof value === 'object'
  && !Array.isArray(value) && isApplicationId(value.id) && isRevision(value.revision) && value.revision > 0
  && typeof value.configuration_digest === 'string' && /^sha256:[0-9a-f]{64}$/.test(value.configuration_digest);
export const providerRegistrationKey = (value) => isProviderRegistration(value)
  ? `${value.id}:${value.revision}:${value.configuration_digest}` : '';
export const isAuthenticationAssurance = (value) => value != null && typeof value === 'object'
  && !Array.isArray(value) && value.schema_version === 1 && value.fresh_authentication === true
  && typeof value.native_password_totp === 'boolean'
  && Number.isInteger(value.maximum_clock_skew_seconds)
  && value.maximum_clock_skew_seconds >= 0 && value.maximum_clock_skew_seconds <= 30
  && Object.keys(value).every((key) => ['schema_version', 'fresh_authentication', 'native_password_totp', 'maximum_clock_skew_seconds'].includes(key));
const assuranceKey = (value) => value == null ? null
  : JSON.stringify([value.schema_version, value.fresh_authentication, value.native_password_totp, value.maximum_clock_skew_seconds]);
export const isVerifierDid = (value) => typeof value === 'string'
  && value.startsWith('did:') && value.length > 4 && value.length <= 2048 && !/\s/.test(value);

export const isApplicationId = (value) => typeof value === 'string' && /^[a-z0-9][a-z0-9._-]{0,63}$/.test(value);

function requireApplicationId(value) {
  if (!isApplicationId(value)) {
    throw new Error('Select a valid application ID.');
  }
  return value;
}

export function isExternalOidcIssuer(value) {
  if (typeof value !== 'string' || !/^[!-~]{1,2048}$/.test(value)
    || !value.startsWith('https://') || /[?#]/.test(value)) return false;
  try {
    const issuer = new URL(value);
    return issuer.protocol === 'https:' && Boolean(issuer.hostname)
      && !issuer.hostname.includes('*') && !issuer.username && !issuer.password;
  } catch {
    return false;
  }
}

export function isOidcBinding(value, organizationId) {
  const providerPrefix = `org-${organizationId}-`;
  return value != null && typeof value === 'object' && !Array.isArray(value)
    && typeof value.client_id === 'string' && /^[!-~]{1,128}$/.test(value.client_id)
    && (value.provider_registration == null || isProviderRegistration(value.provider_registration))
    && (value.assurance == null || (isProviderRegistration(value.provider_registration) && isAuthenticationAssurance(value.assurance)))
    && (value.composition == null || (isProviderRegistration(value.provider_registration) && isAuthenticationCompositionReference(value.composition)))
    && (value.credential_method == null || (isProviderRegistration(value.provider_registration)
      && isAuthenticationCredentialConfiguration(value.credential_method)
      && value.identity_provider == null && value.external_issuer == null
      && value.assurance?.native_password_totp !== true))
    && (value.external_issuer == null || (value.identity_provider == null && isExternalOidcIssuer(value.external_issuer)))
    && (value.identity_provider == null || (typeof value.identity_provider === 'string'
      && value.identity_provider.startsWith(providerPrefix)
      && isApplicationId(value.identity_provider.slice(providerPrefix.length))));
}

export async function listRegisteredOidcProviders(applicationId, organizationId, options = {}) {
  const application = requireApplicationId(applicationId);
  const organization = requireOrganizationId(organizationId, 'loading registered sign-in providers');
  assertCurrent(options);
  const catalog = await withApiErrorHandling(() => get(withQuery(`${BASE_PATH}/${application}/oidc-providers`,
    buildDefinedQueryString({ organization_id: organization }))));
  assertCurrent(options);
  const capabilities = new Set(['authorization_code_pkce', 'signed_id_token', 'fresh_authentication',
    'existing_member_login', 'native_password_totp', 'provider_logout', 'keycloak_passkey_enrollment']);
  const seen = new Set();
  if (catalog?.schema_version !== 1 || catalog.organization_id !== organization
    || catalog.application_id !== application || typeof catalog.registry_configured !== 'boolean'
    || !Array.isArray(catalog.providers) || catalog.providers.length > 128
    || (!catalog.registry_configured && catalog.providers.length !== 0)
    || catalog.providers.some((provider) => {
      const key = providerRegistrationKey(provider?.provider_registration);
      const invalid = !key || seen.has(key) || typeof provider.display_name !== 'string'
        || !provider.display_name.trim() || provider.display_name.length > 128
        || !['keycloak', 'supabase_totp'].includes(provider.adapter)
        || !isExternalOidcIssuer(provider.issuer)
        || typeof provider.client_id !== 'string' || !/^[!-~]{1,128}$/.test(provider.client_id)
        || (provider.adapter === 'supabase_totp' ? provider.external_issuer !== provider.issuer : provider.external_issuer != null)
        || !Array.isArray(provider.qualified_capabilities)
        || new Set(provider.qualified_capabilities).size !== provider.qualified_capabilities.length
        || provider.qualified_capabilities.some((capability) => !capabilities.has(capability));
      seen.add(key);
      return invalid;
    })) {
    invalidResponse('The provider catalog did not match this organization and application. Reload before selecting a provider.');
  }
  return catalog;
}

function assertCurrent(options) {
  if (options.isCurrent && !options.isCurrent()) {
    const error = new Error('The organization or application view changed.');
    error.name = 'AbortError';
    throw error;
  }
}

function invalidResponse(message) {
  const error = new Error(message);
  error.code = 'MALFORMED_RESPONSE';
  throw error;
}

export function applicationBindingErrorCode(error) {
  return getErrorCode(error) || error?.response?.error || error?.code;
}

function validateBinding(binding, organizationId, applicationId) {
  if (binding?.organization_id !== organizationId || binding?.application_id !== applicationId
    || binding?.definition?.organization_id !== organizationId
    || typeof binding.definition.definition_id !== 'string' || !binding.definition.definition_id.trim()
    || !isVersion(binding.definition.version) || !isRevision(binding.revision) || binding.revision === 0
    || binding.account_policy !== EXISTING_PRINCIPAL_SUBJECT || typeof binding.enabled !== 'boolean'
    || (binding.oidc != null ? (!isOidcBinding(binding.oidc, organizationId) || Boolean(binding.issuer_did)) : !isVerifierDid(binding.issuer_did))
    || binding.oidc?.credential_method?.application_id === applicationId
    || !/^sha256:[0-9a-f]{64}$/.test(binding.policy_configuration_digest)
    || typeof binding.updated_at !== 'string' || !Number.isFinite(Date.parse(binding.updated_at))) {
    invalidResponse('The application binding response did not match this organization and application. Reload before making changes.');
  }
  return binding;
}

export async function getApplicationFlowBinding(applicationId, organizationId, options = {}) {
  const application = requireApplicationId(applicationId);
  const organization = requireOrganizationId(organizationId, 'loading a sign-in binding');
  assertCurrent(options);
  try {
    const binding = await withApiErrorHandling(() => get(withQuery(`${BASE_PATH}/${application}`,
      buildDefinedQueryString({ organization_id: organization }))));
    assertCurrent(options);
    return validateBinding(binding, organization, application);
  } catch (error) {
    assertCurrent(options);
    // A missing endpoint, denied request, or unavailable service is not an empty binding.
    if (error?.status === 404 && applicationBindingErrorCode(error) === 'FLOW.APPLICATION_BINDING_NOT_FOUND') return null;
    throw error;
  }
}

export async function updateApplicationFlowBinding(applicationId, input, options = {}) {
  const application = requireApplicationId(applicationId);
  const organization = requireOrganizationId(input?.organization_id, 'saving a sign-in binding');
  if (typeof input?.flow_definition_id !== 'string' || !input.flow_definition_id.trim()
    || !isVersion(input.flow_definition_version)
    || (input.oidc != null ? (!isOidcBinding(input.oidc, organization) || Boolean(input.issuer_did)) : !isVerifierDid(input.issuer_did))
    || input.oidc?.credential_method?.application_id === application
    || input.account_policy !== EXISTING_PRINCIPAL_SUBJECT || typeof input.enabled !== 'boolean'
    || !isRevision(input.expected_revision) || input.expected_revision >= Number.MAX_SAFE_INTEGER) {
    throw new Error('Select a versioned Flow and its verifier DID or organization OIDC configuration before saving the binding.');
  }
  const payload = {
    organization_id: organization,
    flow_definition_id: input.flow_definition_id,
    flow_definition_version: input.flow_definition_version,
    issuer_did: input.oidc != null ? '' : input.issuer_did,
    ...(input.oidc != null ? { oidc: {
      client_id: input.oidc.client_id,
      identity_provider: input.oidc.identity_provider || null,
      ...(input.oidc.external_issuer != null ? { external_issuer: input.oidc.external_issuer } : {}),
      ...(input.oidc.provider_registration != null ? { provider_registration: {
        id: input.oidc.provider_registration.id,
        revision: input.oidc.provider_registration.revision,
        configuration_digest: input.oidc.provider_registration.configuration_digest,
      } } : {}),
      ...(input.oidc.assurance != null ? { assurance: {
        schema_version: 1, fresh_authentication: true,
        native_password_totp: input.oidc.assurance.native_password_totp,
        maximum_clock_skew_seconds: input.oidc.assurance.maximum_clock_skew_seconds,
      } } : {}),
      ...(input.oidc.composition != null ? { composition: {
        flow_definition_id: input.oidc.composition.flow_definition_id,
        flow_definition_version: input.oidc.composition.flow_definition_version,
      } } : {}),
      ...(input.oidc.credential_method != null ? { credential_method: {
        application_id: input.oidc.credential_method.application_id,
        binding_revision: input.oidc.credential_method.binding_revision,
      } } : {}),
    } } : {}),
    account_policy: EXISTING_PRINCIPAL_SUBJECT,
    enabled: input.enabled,
    expected_revision: input.expected_revision,
  };
  assertCurrent(options);
  const binding = await withApiErrorHandling(() => put(`${BASE_PATH}/${application}`, payload));
  assertCurrent(options);
  validateBinding(binding, organization, application);
  if (binding.definition.definition_id !== payload.flow_definition_id
    || binding.definition.version !== payload.flow_definition_version
    || (binding.issuer_did || '') !== payload.issuer_did || binding.enabled !== payload.enabled
    || (binding.oidc?.client_id || null) !== (payload.oidc?.client_id || null)
    || (binding.oidc?.identity_provider || null) !== (payload.oidc?.identity_provider || null)
    || (binding.oidc?.external_issuer || null) !== (payload.oidc?.external_issuer || null)
    || providerRegistrationKey(binding.oidc?.provider_registration) !== providerRegistrationKey(payload.oidc?.provider_registration)
    || assuranceKey(binding.oidc?.assurance) !== assuranceKey(payload.oidc?.assurance)
    || compositionKey(binding.oidc?.composition) !== compositionKey(payload.oidc?.composition)
    || credentialMethodKey(binding.oidc?.credential_method) !== credentialMethodKey(payload.oidc?.credential_method)
    || binding.revision !== payload.expected_revision + 1) {
    invalidResponse('The saved binding could not be confirmed. Reload to check its current state.');
  }
  return binding;
}

/** Load the complete org catalog so pagination cannot make a saved pin appear missing. */
export async function listApplicationBindingFlows(organizationId, options = {}) {
  const organization = requireOrganizationId(organizationId, 'loading sign-in Flows');
  const definitions = [];
  const seen = new Set();
  for (let offset = 0; ; offset += PAGE_SIZE) {
    assertCurrent(options);
    const page = await listFlows({ organization_id: organization, limit: PAGE_SIZE, offset });
    assertCurrent(options);
    for (const definition of page) {
      if (definition?.organization_id !== organization || typeof definition.id !== 'string'
        || !definition.id.trim() || !isVersion(definition.version) || seen.has(definition.id)) {
        invalidResponse('The Flow catalog contains invalid or ambiguous organization data. Reload before choosing a Flow.');
      }
      seen.add(definition.id);
      definitions.push(definition);
    }
    if (page.length < PAGE_SIZE) return definitions;
  }
}

/** A UI eligibility hint; server admission also checks the graph and live dependencies. */
export function isApplicationBindingFlow(definition) {
  if (isOidcAuthenticationFlow(definition)) return true;
  const steps = ['create_request', 'wallet_selection', 'presentation_submission', 'verify_presentation'];
  return definition?.status === 'ACTIVE' && definition.flow_type === 'oid4vp_presentation'
    && isVersion(definition.version) && definition.approval_strategy === 'AUTO'
    && definition.extension == null && definition.credential_template_id == null
    && definition.application_template_id == null && definition.delivery_destination_profile_id == null
    && definition.deployment_profile_id == null
    && Array.isArray(definition.deployment_profile_ids) && definition.deployment_profile_ids.length === 0
    && typeof definition.presentation_policy_id === 'string' && Boolean(definition.presentation_policy_id.trim())
    && definition.hooks != null && typeof definition.hooks === 'object' && !Array.isArray(definition.hooks)
    && Object.keys(definition.hooks).length === 0
    && Array.isArray(definition.resolved_steps) && definition.resolved_steps.length === steps.length
    && definition.resolved_steps.every((step, index) => step === steps[index]);
}

export function oidcAuthenticationDefinition(organizationId) {
  return {
    organization_id: requireOrganizationId(organizationId, 'creating an OIDC Flow'),
    name: 'Organization OIDC sign-in',
    flow_type: 'custom',
    approval_strategy: 'AUTO',
    extension: {
      extension_uri: OIDC_AUTHENTICATION_EXTENSION,
      extension_version: '1',
      extends_flow_type: 'custom',
      entry_step_id: 'authenticate',
      steps: [
        { step_id: 'authenticate', action: 'oidc_authenticate' },
        { step_id: 'verify_membership', action: 'verify_existing_membership' },
      ],
      transitions: [{ from_step_id: 'authenticate', to_step_id: 'verify_membership', outcome: 'SUCCESS' }],
    },
  };
}

/** Additional checks have their own approved definition; the OIDC bridge stays unchanged. */
export function oidcAuthenticationCompositionDefinition(organizationId, { credential = null, approval = null } = {}) {
  if ((!credential && !approval) || (credential && !isAuthenticationCredentialConfiguration(credential))
    || (approval && !isAuthenticationApprovalConfiguration(approval))) {
    throw new Error('Select a current credential binding or existing organization approvers before creating a composition.');
  }
  const definition = oidcAuthenticationDefinition(organizationId);
  const steps = [...definition.extension.steps];
  if (credential) steps.push({ step_id: 'verify_credential', action: 'verify_authentication_credential', config: {
    application_id: credential.application_id, binding_revision: credential.binding_revision,
  } });
  if (approval) steps.push({ step_id: 'approve_authentication', action: 'approve_authentication', config: {
    schema_version: 1, approver_principal_ids: [...approval.approver_principal_ids],
    expires_after_seconds: approval.expires_after_seconds,
  } });
  return {
    ...definition,
    name: 'Organization sign-in additional checks',
    extension: {
      ...definition.extension,
      extension_uri: OIDC_AUTHENTICATION_COMPOSITION_EXTENSION,
      config: {},
      steps,
      transitions: steps.slice(1).map((step, index) => ({
        from_step_id: steps[index].step_id, to_step_id: step.step_id, outcome: 'SUCCESS',
      })),
    },
  };
}

/** UI hint only; activation and binding admission validate live canonical dependencies. */
export function isOidcAuthenticationCompositionFlow(definition) {
  const extension = definition?.extension;
  if (definition?.status !== 'ACTIVE' || definition.flow_type !== 'custom' || !isVersion(definition.version)
    || definition.approval_strategy !== 'AUTO' || definition.trigger != null
    || (definition.preconditions != null && (!Array.isArray(definition.preconditions) || definition.preconditions.length !== 0))
    || ['credential_template_id', 'application_template_id', 'presentation_policy_id', 'trust_profile_id',
      'delivery_destination_profile_id', 'deployment_profile_id'].some((key) => definition[key] != null)
    || !Array.isArray(definition.deployment_profile_ids) || definition.deployment_profile_ids.length !== 0
    || !emptyObject(definition.hooks) || extension?.extension_uri !== OIDC_AUTHENTICATION_COMPOSITION_EXTENSION
    || extension.extension_version !== '1' || extension.extends_flow_type !== 'custom' || extension.entry_step_id !== 'authenticate'
    || !emptyObject(extension.config ?? {}) || !Array.isArray(extension.steps)
    || extension.steps.length < 3 || extension.steps.length > 4
    || extension.steps.some((step) => !step || step.timeout_seconds != null)) return false;
  const [authenticate, membership, ...additional] = extension.steps;
  if (authenticate.step_id !== 'authenticate' || authenticate.action !== 'oidc_authenticate' || !emptyObject(authenticate.config ?? {})
    || membership.step_id !== 'verify_membership' || membership.action !== 'verify_existing_membership' || !emptyObject(membership.config ?? {})) return false;
  let credential = false;
  let approval = false;
  for (const step of additional) {
    if (step.step_id === 'verify_credential' && step.action === 'verify_authentication_credential'
      && !credential && !approval && isAuthenticationCredentialConfiguration(step.config)) credential = true;
    else if (step.step_id === 'approve_authentication' && step.action === 'approve_authentication'
      && !approval && isAuthenticationApprovalConfiguration(step.config)) approval = true;
    else return false;
  }
  return (credential || approval) && Array.isArray(extension.transitions)
    && extension.transitions.length === extension.steps.length - 1
    && extension.transitions.every((transition, index) => transition?.from_step_id === extension.steps[index].step_id
      && transition.to_step_id === extension.steps[index + 1].step_id && transition.outcome === 'SUCCESS' && transition.condition == null)
    && Array.isArray(definition.resolved_steps) && definition.resolved_steps.length === extension.steps.length
    && definition.resolved_steps.every((step, index) => step === extension.steps[index].step_id);
}

/** The registered adapter executes this complete graph; arbitrary custom Flows remain ineligible. */
export function isOidcAuthenticationFlow(definition) {
  const extension = definition?.extension;
  return definition?.status === 'ACTIVE' && definition.flow_type === 'custom'
    && isVersion(definition.version) && definition.approval_strategy === 'AUTO'
    && definition.credential_template_id == null && definition.application_template_id == null
    && definition.presentation_policy_id == null && definition.trust_profile_id == null
    && definition.delivery_destination_profile_id == null && definition.deployment_profile_id == null
    && Array.isArray(definition.deployment_profile_ids) && definition.deployment_profile_ids.length === 0
    && definition.hooks != null && typeof definition.hooks === 'object' && !Array.isArray(definition.hooks)
    && Object.keys(definition.hooks).length === 0
    && extension?.extension_uri === OIDC_AUTHENTICATION_EXTENSION && extension.extension_version === '1'
    && extension.extends_flow_type === 'custom' && extension.entry_step_id === 'authenticate'
    && Array.isArray(extension.steps) && extension.steps.length === 2
    && extension.steps[0].step_id === 'authenticate' && extension.steps[0].action === 'oidc_authenticate'
    && extension.steps[1].step_id === 'verify_membership' && extension.steps[1].action === 'verify_existing_membership'
    && Array.isArray(extension.transitions) && extension.transitions.length === 1
    && extension.transitions[0].from_step_id === 'authenticate'
    && extension.transitions[0].to_step_id === 'verify_membership' && extension.transitions[0].outcome === 'SUCCESS';
}
