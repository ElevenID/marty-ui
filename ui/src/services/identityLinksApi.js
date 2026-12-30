import { get, post, withApiErrorHandling } from './api';
import { buildDefinedQueryString, requireOrganizationId, withQuery } from './queryUtils';
import {
  isExternalOidcIssuer, OIDC_LOGIN_APPLICATION, providerRegistrationKey,
} from './applicationFlowBindingsApi';
import { resolveAuthBaseUrl } from './authApiOrigin';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const DIGEST = /^[0-9a-f]{64}$/;
const PURPOSES = new Set(['register', 'migrate', 'recover']);
const principal = (value) => typeof value === 'string' && /^[!-~]{1,255}$/.test(value)
  && !value.startsWith('api_key:');
const timestamp = (value) => typeof value === 'string' && Number.isFinite(Date.parse(value));

async function proofRequest(path, payload) {
  // Match the existing Auth cookie transport. Proof requests do not inherit
  // generic API retries, bearer headers, or redirect following.
  const response = await fetch(`${resolveAuthBaseUrl(import.meta.env.VITE_API_URL)}${path}`, {
    method: payload === undefined ? 'GET' : 'POST',
    credentials: 'include',
    cache: 'no-store',
    redirect: 'error',
    headers: { Accept: 'application/json', ...(payload === undefined ? {} : { 'Content-Type': 'application/json' }) },
    ...(payload === undefined ? {} : { body: JSON.stringify(payload) }),
  });
  const result = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = [result?.detail, result?.error_description, result?.error]
      .find((value) => typeof value === 'string' && value.trim() && value.length <= 512);
    const error = new Error(detail || 'Account ownership verification is unavailable. Sign in again if your session has ended.');
    error.status = response.status;
    throw error;
  }
  if (!result || typeof result !== 'object' || Array.isArray(result)) {
    invalid('Account verification returned an invalid response.');
  }
  return result;
}

function invalid(message) {
  const error = new Error(message);
  error.code = 'MALFORMED_RESPONSE';
  throw error;
}

function assertCurrent(options) {
  if (options.isCurrent && !options.isCurrent()) {
    const error = new Error('The organization, member, or identity operation changed.');
    error.name = 'AbortError';
    throw error;
  }
}

export function isIdentityMember(member, organizationId) {
  return Boolean(member && UUID.test(member.id) && member.organization_id === organizationId
    && principal(member.user_id));
}

export async function getIdentityMember(organizationId, memberId) {
  if (!UUID.test(organizationId) || !UUID.test(memberId)) invalid('Enter a valid Marty membership ID.');
  const members = await withApiErrorHandling(() =>
    get(`/v1/organizations/${organizationId}/members?member_id=${memberId}`));
  const member = Array.isArray(members) && members.length === 1 ? members[0] : null;
  if (!isIdentityMember(member, organizationId) || member.id !== memberId || typeof member.is_owner !== 'boolean') {
    invalid('This membership is unavailable in the selected organization.');
  }
  return member;
}

export function isIdentityVerificationId(value) {
  return typeof value === 'string' && UUID_V4.test(value);
}

function requireScope(scope) {
  const organization = requireOrganizationId(scope?.organization_id, 'managing member identities');
  if (!UUID.test(organization) || !UUID.test(scope?.member_id) || !principal(scope?.principal_id)
    || scope?.application_id !== OIDC_LOGIN_APPLICATION) {
    throw new Error('Select an existing member in the current organization before managing sign-in identities.');
  }
  return { ...scope, organization_id: organization };
}

function pathFor(scope) {
  return `/v1/organizations/${encodeURIComponent(scope.organization_id)}/members/${encodeURIComponent(scope.member_id)}/identity-links`;
}

function matchesScope(value, scope) {
  return value?.organization_id === scope.organization_id && value?.member_id === scope.member_id
    && value?.principal_id === scope.principal_id;
}

function validateLink(value, scope) {
  if (!matchesScope(value, scope) || !DIGEST.test(value.identity_digest)
    || (value.issuer !== null && !isExternalOidcIssuer(value.issuer))
    || !timestamp(value.created_at)
    || (value.ownership_evidence_id !== null && !isIdentityVerificationId(value.ownership_evidence_id))
    || (value.status === 'active' ? value.revoked_at !== null
      : value.status !== 'revoked' || !timestamp(value.revoked_at) || Date.parse(value.revoked_at) < Date.parse(value.created_at))) {
    invalid('The identity link response did not match this member. Reload before making changes.');
  }
  return value;
}

export async function listIdentityLinks(input, { cursor = null, limit = 50 } = {}, options = {}) {
  const scope = requireScope(input);
  if (!Number.isInteger(limit) || limit < 1 || limit > 100 || (cursor !== null && !DIGEST.test(cursor))) {
    throw new Error('Invalid identity link page.');
  }
  assertCurrent(options);
  const page = await withApiErrorHandling(() => get(withQuery(pathFor(scope), buildDefinedQueryString({ limit, cursor }))));
  assertCurrent(options);
  if (!Array.isArray(page?.items) || page.items.length > limit
    || (page.next_cursor !== null && (!DIGEST.test(page.next_cursor) || page.items.length !== limit))) {
    invalid('The identity link page could not be confirmed. Reload this member.');
  }
  let previous = cursor;
  for (const item of page.items) {
    validateLink(item, scope);
    if (previous !== null && item.identity_digest <= previous) {
      invalid('Identity link pagination did not advance. Reload this member.');
    }
    previous = item.identity_digest;
  }
  if (page.next_cursor !== null && page.next_cursor !== previous) {
    invalid('The identity link continuation did not match the returned page.');
  }
  return page;
}

export async function getIdentityLink(input, digest, options = {}) {
  const scope = requireScope(input);
  if (!DIGEST.test(digest)) throw new Error('Select an existing identity link.');
  assertCurrent(options);
  const link = await withApiErrorHandling(() => get(`${pathFor(scope)}/${digest}`));
  assertCurrent(options);
  validateLink(link, scope);
  if (link.identity_digest !== digest) invalid('The requested identity link did not match the response.');
  return link;
}

function validatePurpose(purpose, expectedDigest) {
  if (!PURPOSES.has(purpose) || (purpose === 'migrate' ? !DIGEST.test(expectedDigest) : expectedDigest !== null)) {
    throw new Error('Select an enrollment, an existing identity to migrate, or an explicit recovery.');
  }
}

export function identityProviderEligible(provider) {
  return Boolean(providerRegistrationKey(provider?.provider_registration)
    && isExternalOidcIssuer(provider?.issuer) && Array.isArray(provider?.qualified_capabilities)
    && ['authorization_code_pkce', 'signed_id_token', 'fresh_authentication', 'existing_member_login']
      .every((capability) => provider.qualified_capabilities.includes(capability)));
}

export function identityAuthorizationDestination(value) {
  if (typeof value?.authorization_url !== 'string' || value.authorization_url.length > 8192
    || value.authorization_url.trim() !== value.authorization_url
    || /[\u0000-\u0020\u007f\\]/.test(value.authorization_url)
    || typeof value.authorization_origin !== 'string') {
    invalid('The provider authorization destination is unavailable.');
  }
  try {
    const destination = new URL(value.authorization_url);
    const origin = new URL(value.authorization_origin);
    if (destination.protocol !== 'https:' || origin.protocol !== 'https:'
      || !destination.hostname || destination.username || destination.password || destination.hash
      || origin.origin !== value.authorization_origin || destination.origin !== origin.origin) {
      invalid('The provider returned an invalid authorization destination.');
    }
    return destination.href;
  } catch {
    invalid('The provider returned an invalid authorization destination.');
  }
}

export async function startIdentityOwnership(input, { purpose, expectedIdentityDigest = null, provider }, options = {}) {
  const scope = requireScope(input);
  validatePurpose(purpose, expectedIdentityDigest);
  if (!identityProviderEligible(provider)) throw new Error('Select an approved provider with fresh account verification.');
  const registration = provider.provider_registration;
  const payload = {
    organization_id: scope.organization_id,
    application_id: scope.application_id,
    member_id: scope.member_id,
    principal_id: scope.principal_id,
    purpose,
    expected_identity_digest: expectedIdentityDigest,
    provider_registration: {
      id: registration.id, revision: registration.revision, configuration_digest: registration.configuration_digest,
    },
  };
  assertCurrent(options);
  const result = await proofRequest('/identity-ownership/start', payload);
  assertCurrent(options);
  if (!matchesScope(result, scope) || result.application_id !== scope.application_id
    || !isIdentityVerificationId(result.verification_id)
    || providerRegistrationKey(result.provider_registration) !== providerRegistrationKey(registration)) {
    invalid('The ownership verification response did not match this member and provider. Start again.');
  }
  identityAuthorizationDestination(result);
  return result;
}

function validateEvidence(result, scope, verificationId, providers) {
  if (!matchesScope(result, scope) || result.application_id !== scope.application_id
    || result.verification_id !== verificationId || !isIdentityVerificationId(result.ownership_evidence_id)
    || !DIGEST.test(result.identity_digest)
    || !isExternalOidcIssuer(result.issuer) || typeof result.subject !== 'string' || !/^[!-~]{1,255}$/.test(result.subject)
    || !Number.isSafeInteger(result.expires_at_unix_ms)
    || result.expires_at_unix_ms <= Date.now() || result.expires_at_unix_ms > Date.now() + 330000) {
    invalid('The account verification is expired or does not match this member. Verify the account again.');
  }
  validatePurpose(result.purpose, result.expected_identity_digest);
  const key = providerRegistrationKey(result.provider_registration);
  const provider = providers.find((candidate) => identityProviderEligible(candidate)
    && providerRegistrationKey(candidate.provider_registration) === key);
  if (!key || !provider || provider.issuer !== result.issuer) {
    invalid('The verified provider is no longer approved for this organization and application.');
  }
  return result;
}

export async function getIdentityOwnershipResult(input, verificationId, providers, options = {}) {
  const scope = requireScope(input);
  if (!isIdentityVerificationId(verificationId) || !Array.isArray(providers)) {
    throw new Error('The ownership verification return is invalid.');
  }
  assertCurrent(options);
  const result = await proofRequest(`/identity-ownership/results/${verificationId}`);
  assertCurrent(options);
  return validateEvidence(result, scope, verificationId, providers);
}

function reasonText(value) {
  return typeof value === 'string' && value.trim().length > 0
    && new TextEncoder().encode(value).length <= 512 && !/[\u0000-\u001f\u007f-\u009f]/.test(value);
}

export const isIdentityChangeReason = reasonText;

function validateMutation(result, scope) {
  validateLink(result?.link, scope);
  if (!Array.isArray(result.revoked_identity_digests) || result.revoked_identity_digests.some((digest) => !DIGEST.test(digest))
    || new Set(result.revoked_identity_digests).size !== result.revoked_identity_digests.length) {
    invalid('The identity change could not be confirmed. Reload the links before trying another change.');
  }
  return result;
}

export async function applyIdentityOwnership(input, evidence, providers, reason, options = {}) {
  const scope = requireScope(input);
  validateEvidence(evidence, scope, evidence?.verification_id, providers);
  if (!isIdentityVerificationId(evidence.verification_id)) throw new Error('Verify the account before applying this change.');
  if (evidence.purpose !== 'register' && !reasonText(reason)) throw new Error('Enter a reason of at most 512 bytes without control characters.');
  let path = pathFor(scope);
  if (evidence.purpose === 'migrate') path += `/${evidence.expected_identity_digest}/migrate`;
  if (evidence.purpose === 'recover') path += '/recover';
  const payload = {
    issuer: evidence.issuer, subject: evidence.subject, ownership_evidence_id: evidence.ownership_evidence_id,
    ...(evidence.purpose !== 'register' ? { reason } : {}),
  };
  assertCurrent(options);
  const result = await withApiErrorHandling(() => post(path, payload));
  assertCurrent(options);
  validateMutation(result, scope);
  if (result.link.status !== 'active' || result.link.issuer !== evidence.issuer
    || result.link.identity_digest !== evidence.identity_digest
    || result.link.ownership_evidence_id !== evidence.ownership_evidence_id
    || result.revoked_identity_digests.includes(result.link.identity_digest)
    || (evidence.purpose === 'register' && result.revoked_identity_digests.length !== 0)
    || (evidence.purpose === 'migrate' && (result.revoked_identity_digests.length !== 1
      || result.revoked_identity_digests[0] !== evidence.expected_identity_digest))) {
    invalid('The identity change response was unexpected. Reload the links before trying another change.');
  }
  return result;
}

export async function revokeIdentityLink(input, digest, reason, options = {}) {
  const scope = requireScope(input);
  if (!DIGEST.test(digest) || !reasonText(reason)) throw new Error('Select an identity and enter a reason of at most 512 bytes.');
  assertCurrent(options);
  const result = await withApiErrorHandling(() => post(`${pathFor(scope)}/${digest}/revoke`, { reason }));
  assertCurrent(options);
  validateMutation(result, scope);
  if (result.link.identity_digest !== digest || result.link.status !== 'revoked'
    || result.revoked_identity_digests.length !== 1 || result.revoked_identity_digests[0] !== digest) {
    invalid('The revocation could not be confirmed. Reload this identity before trying again.');
  }
  return result;
}
