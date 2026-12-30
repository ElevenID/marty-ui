import { get } from './api';
import { requireOrganizationId } from './queryUtils';

/**
 * Get the current user's permissions in an organization
 * @param {string} organizationId - Organization ID
 * @returns {Promise<{permissions: string[], roles: Array<{id: string, name: string, display_name: string}>}>}
 */
export async function getMyPermissions(organizationId) {
  const orgId = requireOrganizationId(organizationId, 'loading permissions');
  return get(`/v1/organizations/${encodeURIComponent(orgId)}/members/me/permissions`);
}
