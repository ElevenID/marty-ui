'use strict';

const { browserJson } = require('./beta-demo-resource-helpers');

const DEFAULT_APPLICATION_ID = 'credential-login';
const isApplicationId = value => typeof value === 'string'
  && value.trim() === value && /^[a-z0-9][a-z0-9._-]{0,63}$/.test(value);
const isIdentifier = value => typeof value === 'string' && value.length > 0
  && value.length <= 255 && value.trim() === value && !/[\x00-\x1f\x7f]/.test(value);
const isVersion = value => Number.isInteger(value) && value > 0 && value <= 0xffffffff;

function credentialLoginSelection(environment, defaultOrganizationId) {
  const rawOrganization = Object.hasOwn(environment, 'BETA_AUDIT_ORG_ID')
    ? environment.BETA_AUDIT_ORG_ID : defaultOrganizationId;
  const organizationId = typeof rawOrganization === 'string' ? rawOrganization.trim() : '';
  if (!isIdentifier(organizationId)) throw new Error('BETA_AUDIT_ORG_ID must identify the credential sign-in organization');
  const applicationId = Object.hasOwn(environment, 'CREDENTIAL_LOGIN_APPLICATION_ID')
    ? environment.CREDENTIAL_LOGIN_APPLICATION_ID : DEFAULT_APPLICATION_ID;
  if (!isApplicationId(applicationId)) {
    throw new Error('CREDENTIAL_LOGIN_APPLICATION_ID must be 1–64 lowercase letters, digits, dots, underscores or hyphens, starting with a letter or digit');
  }
  const organizationKey = Object.hasOwn(environment, 'CREDENTIAL_LOGIN_ORGANIZATION_ID')
    ? 'CREDENTIAL_LOGIN_ORGANIZATION_ID' : (Object.hasOwn(environment, 'MARTY_ORG_ID') ? 'MARTY_ORG_ID' : null);
  if (organizationKey && (typeof environment[organizationKey] !== 'string'
    || environment[organizationKey].trim() !== organizationId)) {
    throw new Error('The configured credential sign-in organization must match BETA_AUDIT_ORG_ID; an explicit blank organization is invalid');
  }
  return { organizationId, applicationId };
}

function prerequisiteFailure(detail) {
  return new Error(`Managed credential sign-in prerequisite failed: ${detail}. Configure and enable a qualified organization/application Flow binding before running this badge gate. Its policy must require cryptographic holder proof and a directly disclosed issuer-signed sub matching an existing active organization principal; this gate does not create bindings or rewrite policies.`);
}

function validateManagedLoginBinding(binding, selection) {
  const organizationId = selection?.organizationId;
  const applicationId = selection?.applicationId;
  if (!isIdentifier(organizationId) || !isApplicationId(applicationId)
    || binding?.organization_id !== organizationId || binding?.application_id !== applicationId
    || binding?.definition?.organization_id !== organizationId
    || !isIdentifier(binding?.definition?.definition_id) || !isVersion(binding?.definition?.version)
    || !Number.isSafeInteger(binding?.revision) || binding.revision <= 0
    || binding.account_policy !== 'existing_principal_subject' || binding.enabled !== true
    || typeof binding.issuer_did !== 'string' || !binding.issuer_did.startsWith('did:')
    || binding.issuer_did.length <= 4 || binding.issuer_did.length > 2048 || /\s/.test(binding.issuer_did)
    || typeof binding.policy_configuration_digest !== 'string' || binding.policy_configuration_digest.length !== 71
    || !/^sha256:[0-9a-f]{64}$/.test(binding.policy_configuration_digest)
    || typeof binding.updated_at !== 'string' || !Number.isFinite(Date.parse(binding.updated_at))) {
    throw prerequisiteFailure('the enabled binding, organization/application scope or pinned definition/revision is invalid');
  }
  return binding;
}

function managedLoginBindingReady(binding, selection) {
  try {
    validateManagedLoginBinding(binding, selection);
    return binding.authenticatedRead === true && binding.definitionCurrent === true;
  } catch { return false; }
}

async function requireManagedLoginBindingReady(page, selection, origin) {
  if (!isIdentifier(selection?.organizationId) || !isApplicationId(selection?.applicationId)) {
    throw prerequisiteFailure('the configured organization/application selection is invalid');
  }
  if (new URL(page.url()).origin !== new URL(origin).origin) {
    throw prerequisiteFailure('the authenticated page is not on the configured gateway origin');
  }
  const read = async path => {
    try {
      return await browserJson(page, path, { method: 'GET', redirect: 'error', cache: 'no-store' });
    } catch {
      throw prerequisiteFailure('the authenticated readiness GET did not complete on the gateway');
    }
  };
  const auth = await read('/v1/auth/me');
  if (!auth.ok || auth.status !== 200 || auth.body?.authenticated !== true) {
    throw prerequisiteFailure('an authenticated organization operator session is required');
  }
  const { organizationId, applicationId } = selection;
  const result = await read(`/v1/flows/application-bindings/${encodeURIComponent(applicationId)}?organization_id=${encodeURIComponent(organizationId)}`);
  if (!result.ok || result.status !== 200) {
    const missing = result.status === 404
      && [result.body?.code, result.body?.error].includes('FLOW.APPLICATION_BINDING_NOT_FOUND');
    throw prerequisiteFailure(missing ? 'no binding is configured' : `binding readiness GET returned HTTP ${result.status}`);
  }
  const binding = validateManagedLoginBinding(result.body, selection);
  const current = await read(`/v1/flows/definitions/${encodeURIComponent(binding.definition.definition_id)}?organization_id=${encodeURIComponent(organizationId)}`);
  if (!current.ok || current.status !== 200 || current.body?.id !== binding.definition.definition_id
    || current.body.organization_id !== organizationId || current.body.version !== binding.definition.version
    || current.body.status !== 'ACTIVE' || current.body.flow_type !== 'oid4vp_presentation') {
    throw prerequisiteFailure('the pinned definition is missing, stale or not an active OID4VP Flow');
  }
  // This is the observed configuration prerequisite. Actual start/presentation
  // still revalidates live policy, holder proof, subject and signer dependencies.
  return {
    organization_id: binding.organization_id, application_id: binding.application_id,
    definition: { ...binding.definition }, issuer_did: binding.issuer_did,
    policy_configuration_digest: binding.policy_configuration_digest,
    account_policy: binding.account_policy, enabled: binding.enabled,
    revision: binding.revision, updated_at: binding.updated_at,
    authenticatedRead: true, definitionCurrent: true,
  };
}

module.exports = { credentialLoginSelection, validateManagedLoginBinding,
  managedLoginBindingReady, requireManagedLoginBindingReady };
