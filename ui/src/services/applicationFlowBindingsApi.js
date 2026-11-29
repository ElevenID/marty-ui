import { get, put, getErrorCode, withApiErrorHandling } from './api';
import { listFlows } from './flowsApi';
import { buildDefinedQueryString, requireOrganizationId, withQuery } from './queryUtils';

export const CREDENTIAL_LOGIN_APPLICATION = 'credential-login';
export const EXISTING_PRINCIPAL_SUBJECT = 'existing_principal_subject';
const BASE_PATH = '/v1/flows/application-bindings';
const PAGE_SIZE = 500;

const isVersion = (value) => Number.isInteger(value) && value > 0 && value <= 0xffffffff;
const isRevision = (value) => Number.isSafeInteger(value) && value >= 0;
export const isVerifierDid = (value) => typeof value === 'string'
  && value.startsWith('did:') && value.length > 4 && value.length <= 2048 && !/\s/.test(value);

function requireApplicationId(value) {
  if (typeof value !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(value)) {
    throw new Error('Select a valid application ID.');
  }
  return value;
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
    || !isVerifierDid(binding.issuer_did) || !/^sha256:[0-9a-f]{64}$/.test(binding.policy_configuration_digest)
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
    || !isVersion(input.flow_definition_version) || !isVerifierDid(input.issuer_did)
    || input.account_policy !== EXISTING_PRINCIPAL_SUBJECT || typeof input.enabled !== 'boolean'
    || !isRevision(input.expected_revision) || input.expected_revision >= Number.MAX_SAFE_INTEGER) {
    throw new Error('Select a versioned Flow and verifier DID before saving the binding.');
  }
  const payload = {
    organization_id: organization,
    flow_definition_id: input.flow_definition_id,
    flow_definition_version: input.flow_definition_version,
    issuer_did: input.issuer_did,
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
    || binding.issuer_did !== payload.issuer_did || binding.enabled !== payload.enabled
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
