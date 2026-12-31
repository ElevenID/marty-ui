/**
 * Organizations Service
 *
 * API client functions for organization management.
 * Uses the centralized api.js service for consistent error handling and retry logic.
 */
import { get, getWithRetryConfig, patch } from './api';
import { requireOrganizationId } from './queryUtils';

const BASE_PATH = '/v1/organizations';

/**
 * Get current user's organizations with membership details
 * @returns {Promise<Array>} - Array of organizations with membership info
 */
export async function getMyOrganizations({ retryConfig } = {}) {
  if (retryConfig) {
    return getWithRetryConfig(`${BASE_PATH}/mine`, {}, retryConfig);
  }
  return get(`${BASE_PATH}/mine`);
}

/**
 * Get organization defaults
 * @param {string} organizationId - Organization ID
 * @returns {Promise<Object>} - Organization defaults
 */
export async function getOrganizationDefaults(organizationId) {
  const orgId = requireOrganizationId(organizationId, 'loading organization defaults');
  return get(`${BASE_PATH}/${encodeURIComponent(orgId)}/defaults`);
}

/**
 * Update organization defaults
 * @param {string} organizationId - Organization ID
 * @param {Object} defaults - Default resource IDs
 * @param {string} defaults.default_trust_profile_id - Default trust profile
 * @param {string} defaults.default_policy_id - Default presentation policy
 * @param {string} defaults.default_template_id - Default credential template
 * @returns {Promise<Object>} - Updated defaults
 */
export async function updateOrganizationDefaults(organizationId, defaults) {
  const orgId = requireOrganizationId(organizationId, 'updating organization defaults');
  return patch(`${BASE_PATH}/${encodeURIComponent(orgId)}/defaults`, defaults);
}
