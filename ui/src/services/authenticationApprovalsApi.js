import { get, post, withApiErrorHandling } from './api';
import { buildDefinedQueryString, requireOrganizationId, withQuery } from './queryUtils';
import { isApplicationId, isAuthenticationApproverPrincipal } from './applicationFlowBindingsApi';
import { hasAsciiControlCharacters } from '../utils/hasAsciiControlCharacters';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const STATUSES = new Set(['pending', 'approved', 'rejected', 'expired', 'cancelled', 'consumed']);
const timestamp = (value) => typeof value === 'string' && Number.isFinite(Date.parse(value));
export const isAuthenticationApprovalReason = (value) => typeof value === 'string' && Boolean(value.trim())
  && new TextEncoder().encode(value).length <= 512 && !hasAsciiControlCharacters(value)
  && ![...value].some((character) => character.charCodeAt(0) >= 0x80 && character.charCodeAt(0) <= 0x9f);

function assertCurrent(options) {
  if (options.isCurrent && !options.isCurrent()) {
    const error = new Error('The organization, session, or approval view changed.');
    error.name = 'AbortError';
    throw error;
  }
}

// Fetch candidates only when the operator enables an approval step.
export async function listAuthenticationApprovers(organizationId, options = {}) {
  const org = requireOrganizationId(organizationId, 'selecting sign-in approvers');
  const path = `/v1/organizations/${encodeURIComponent(org)}/members`;
  const limit = 500;
  const seen = new Set();
  const candidates = new Map();
  for (let offset = 0; ; offset += limit) {
    assertCurrent(options);
    const url = withQuery(path, buildDefinedQueryString({ status: 'active', limit, offset }));
    const page = await withApiErrorHandling(() => get(url));
    assertCurrent(options);
    if (!Array.isArray(page) || page.length > limit) throw new Error('Invalid sign-in approver response.');
    for (const member of page) {
      if (member?.organization_id !== org || !UUID.test(member.id) || member.status !== 'active'
        || seen.has(member.id) || candidates.has(member.user_id)) {
        throw new Error('Approver membership changed or is ambiguous. Reload before selecting approvers.');
      }
      seen.add(member.id);
      if (isAuthenticationApproverPrincipal(member.user_id)) candidates.set(member.user_id, member);
    }
    if (page.length < limit) return [...candidates.values()];
  }
}

function approvalPath(instanceId, organizationId, suffix = '') {
  if (!UUID.test(instanceId)) throw new Error('Select a valid sign-in Flow instance.');
  const organization = requireOrganizationId(organizationId, 'reviewing a sign-in approval');
  return withQuery(`/v1/flows/instances/${encodeURIComponent(instanceId)}/authentication-approval${suffix}`,
    buildDefinedQueryString({ organization_id: organization }));
}

function invalidResponse() {
  const error = new Error('The sign-in approval response did not match this instance. Reload before recording a decision.');
  error.code = 'MALFORMED_RESPONSE';
  throw error;
}

function approvalView(value, instanceId, organizationId) {
  if (!value || value.schema_version !== 1 || value.instance_id !== instanceId || value.organization_id !== organizationId
    || !isApplicationId(value.application_id) || !isAuthenticationApproverPrincipal(value.subject_principal_id)
    || !STATUSES.has(value.status) || !Number.isSafeInteger(value.revision) || value.revision <= 0
    || !Array.isArray(value.approver_principal_ids) || value.approver_principal_ids.length < 1 || value.approver_principal_ids.length > 32
    || !value.approver_principal_ids.every((principal, index) => isAuthenticationApproverPrincipal(principal)
      && (index === 0 || value.approver_principal_ids[index - 1] < principal))
    || !timestamp(value.created_at) || !timestamp(value.expires_at) || Date.parse(value.expires_at) <= Date.parse(value.created_at)
    || (value.decided_at !== null && !timestamp(value.decided_at))
    || (value.decided_by !== null && !isAuthenticationApproverPrincipal(value.decided_by))
    || (value.reason !== null && !isAuthenticationApprovalReason(value.reason))
    || (value.consumed_at !== null && !timestamp(value.consumed_at))
    || ((value.decided_at === null) !== (value.decided_by === null))
    || ((value.decided_at === null) !== (value.reason === null))
    || (['approved', 'rejected', 'consumed'].includes(value.status) && value.decided_at === null)
    || (value.status === 'pending' && (value.decided_at !== null || value.consumed_at !== null))
    || (value.status === 'consumed' && value.consumed_at === null)) invalidResponse();
  return {
    schema_version: 1, instance_id: value.instance_id, organization_id: value.organization_id,
    application_id: value.application_id, subject_principal_id: value.subject_principal_id,
    status: value.status, revision: value.revision, approver_principal_ids: [...value.approver_principal_ids],
    created_at: value.created_at, expires_at: value.expires_at, decided_at: value.decided_at,
    decided_by: value.decided_by, reason: value.reason, consumed_at: value.consumed_at,
  };
}

export async function getAuthenticationApproval(instanceId, organizationId, options = {}) {
  const path = approvalPath(instanceId, organizationId);
  assertCurrent(options);
  const result = await withApiErrorHandling(() => get(path));
  assertCurrent(options);
  return approvalView(result, instanceId, organizationId);
}

export async function decideAuthenticationApproval(instanceId, organizationId, input, options = {}) {
  const path = approvalPath(instanceId, organizationId, '/decision');
  if (!['approve', 'reject'].includes(input?.decision) || !Number.isSafeInteger(input.expected_revision)
    || input.expected_revision <= 0 || !isAuthenticationApprovalReason(input.reason)) throw new Error('Review the current approval and enter a decision reason.');
  assertCurrent(options);
  const result = await withApiErrorHandling(() => post(path, {
    decision: input.decision, expected_revision: input.expected_revision, reason: input.reason,
  }));
  assertCurrent(options);
  const approval = approvalView(result, instanceId, organizationId);
  if (approval.status !== (input.decision === 'approve' ? 'approved' : 'rejected')
    || approval.revision !== input.expected_revision + 1 || approval.reason !== input.reason) invalidResponse();
  return approval;
}
