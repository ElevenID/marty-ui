/**
 * Pure console/session helpers.
 *
 * These helpers hold console mode and organization selection rules without router dependencies.
 */

const APPLICANT_MODE = 'applicant';
const ORG_MODE = 'org';

/**
 * Normalize preferences payloads from the backend.
 *
 * @param {Object|null|undefined} preferences
 * @returns {{last_view_mode: 'applicant' | 'org', last_active_org_id: string | null}}
 */
export function normalizeConsolePreferences(preferences) {
  return {
    last_view_mode: preferences?.last_view_mode === ORG_MODE ? ORG_MODE : APPLICANT_MODE,
    last_active_org_id: preferences?.last_active_org_id || null,
  };
}

// Use an explicit choice when it still exists. A withdrawn assignment
// must never silently route a deep link to the first of several tenants.
function selectedTenant(memberships, ...choices) {
  return choices.find(id => id && memberships.some(org => org.id === id)) || null;
}

export function resolveConsoleBootstrap({ preferences, memberships, localStoredOrgId }) {
  if (!memberships?.length) return { mode: APPLICANT_MODE, activeOrgId: null };
  const { last_view_mode: mode, last_active_org_id: saved } = normalizeConsolePreferences(preferences);
  const selected = selectedTenant(memberships, localStoredOrgId, saved);
  return {
    mode,
    activeOrgId: selected || (mode === ORG_MODE && memberships.length === 1 ? memberships[0].id : null),
  };
}

/**
 * Resolve the organization ID applicant-mode pages should use.
 *
 * @param {Object} params
 * @param {string|null|undefined} params.defaultOrganizationId
 * @param {string|null|undefined} params.currentOrganizationId
 * @param {Array<{id: string, name?: string|null}>|null|undefined} params.organizations
 * @returns {string | null}
 */
export function resolveApplicantOrganizationId({
  defaultOrganizationId,
  currentOrganizationId,
  organizations,
}) {
  const safeOrganizations = organizations || [];

  if (defaultOrganizationId) {
    return defaultOrganizationId;
  }

  if (currentOrganizationId && safeOrganizations.find((entry) => entry.id === currentOrganizationId)) {
    return currentOrganizationId;
  }

  if (safeOrganizations.length > 0) {
    return safeOrganizations[0].id;
  }

  return currentOrganizationId || null;
}

function selection(mode, activeOrgId, destination) {
  return {
    mode, activeOrgId, destination,
    persistence: { last_view_mode: mode, last_active_org_id: activeOrgId },
  };
}

export function resolveModeChange({ newMode, activeOrgId, memberships }) {
  if (newMode === APPLICANT_MODE) {
    return selection(APPLICANT_MODE, null, '/console/applicant/catalog');
  }
  const id = memberships?.length === 1 ? memberships[0].id : selectedTenant(memberships || [], activeOrgId);
  return selection(ORG_MODE, id, id ? '/console/org' : '/console/org/setup');
}

export function resolveActiveOrgSelection({ orgId, currentMode, memberships }) {
  if (orgId && !selectedTenant(memberships || [], orgId)) {
    return { valid: false, mode: currentMode, activeOrgId: orgId, destination: null, persistence: null };
  }
  return {
    valid: true,
    ...selection(orgId ? ORG_MODE : currentMode, orgId || null, orgId ? '/console/org' : null),
  };
}

/**
 * Whether org console should be blocked until org selection.
 *
 * @param {'applicant' | 'org'} mode
 * @param {string|null|undefined} activeOrgId
 * @returns {boolean}
 */
export function isOrgConsoleBlocked(mode, activeOrgId) {
  return mode === ORG_MODE && activeOrgId === null;
}

/**
 * Get post-login landing path from console context.
 *
 * @param {Object} context
 * @param {'applicant' | 'org'} context.mode
 * @param {string|null|undefined} context.activeOrgId
 * @param {Array<{id: string, name?: string|null}>|null|undefined} context.memberships
 * @param {string} [fallback='/console/applicant/catalog']
 * @returns {string}
 */
export function getDefaultLandingPath(context, fallback = '/console/applicant/catalog') {
  const { mode, activeOrgId, memberships } = context;
  const safeMemberships = memberships || [];

  if (safeMemberships.length === 0) {
    return '/console/applicant/catalog';
  }

  if (mode === ORG_MODE && activeOrgId && safeMemberships.find((entry) => entry.id === activeOrgId)) {
    return '/console/org';
  }

  if (mode === ORG_MODE && !activeOrgId) return '/console/org/setup';

  if (mode === APPLICANT_MODE || !activeOrgId) {
    return '/console/applicant/catalog';
  }

  return fallback;
}
