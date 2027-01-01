/**
 * Pure auth/session helpers.
 *
 * These helpers intentionally avoid React and browser framework dependencies.
 */

export const DEFAULT_LOGIN_REDIRECT = '/console';

/**
 * Resolve the destination for user-initiated login actions.
 *
 * Route guards and deep-link flows pass explicit strings and keep their target.
 * Plain marketing/header login clicks pass no string (or a click event), so they
 * should land in the authenticated console instead of returning to a marketing page.
 *
 * @param {string|unknown} redirectUri
 * @returns {string}
 */
export function resolveInteractiveLoginRedirect(redirectUri) {
  return typeof redirectUri === 'string' ? redirectUri : DEFAULT_LOGIN_REDIRECT;
}

function getOrganizationDisplayName(organization) {
  return organization?.display_name || organization?.displayName || organization?.name || null;
}

/**
 * Normalize capabilities into a capability map.
 *
 * @param {string[]|Object<string, boolean>|null|undefined} rawCapabilities
 * @returns {Record<string, boolean>}
 */
export function normalizeCapabilities(rawCapabilities) {
  if (!rawCapabilities) return {};

  if (Array.isArray(rawCapabilities)) {
    return rawCapabilities.reduce((acc, capability) => {
      if (typeof capability === 'string' && capability.trim()) {
        acc[capability] = true;
      }
      return acc;
    }, {});
  }

  if (typeof rawCapabilities === 'object') {
    return Object.entries(rawCapabilities).reduce((acc, [capability, enabled]) => {
      acc[capability] = Boolean(enabled);
      return acc;
    }, {});
  }

  return {};
}

// Only the authenticated membership projection can enable a tenant console.
// A provider claim or a role name cannot override a native withdrawal.
export function membershipHasOrgConsoleAccess(organization) {
  const membership = organization?.membership;
  return membership?.status === 'active'
    && (membership.has_org_console_access === true || membership.is_owner === true);
}

// A conflicting row must not turn an ambiguous tenant into a usable grant.
function activeOrganizations(organizations) {
  if (!Array.isArray(organizations)) return [];
  const byId = new Map();
  for (const org of organizations) {
    if (org?.id) byId.set(org.id, byId.has(org.id) ? null : org);
  }
  return [...byId.values()].filter(org => org?.membership?.status === 'active');
}

export function getConsoleEligibleOrganizations(organizations) {
  return activeOrganizations(organizations).filter(membershipHasOrgConsoleAccess);
}

function deriveCapabilities(rawUser, organizations, capabilities) {
  const roles = rawUser.roles || [];
  const eligible = organizations.some(membershipHasOrgConsoleAccess);
  return {
    apply: true,
    ...capabilities,
    'org:view': eligible,
    'org:manage': eligible && capabilities['org:manage'] === true,
    'org:issue': eligible && capabilities['org:issue'] === true,
    'admin:platform': Boolean(capabilities['admin:platform']) || roles.includes('admin') || roles.includes('administrator'),
  };
}

function resolveDefaultApplicantOrganization(rawUser, organizations) {
  const id = rawUser.default_organization_id;
  if (id) {
    return organizations.find(org => org.id === id)
      || { id, name: rawUser.default_organization_name };
  }
  return organizations.find(org => org.id === rawUser.organization_id) || organizations[0];
}

/**
 * Build the enriched auth user shape used by the context.
 *
 * @param {Object|null|undefined} rawUser
 * @param {Array<{id: string, name: string|null}>|null|undefined} fetchedOrganizations
 * @param {string|null|undefined} storedOrgId
 * @returns {Object|null}
 */
export function createEnrichedUser(rawUser, fetchedOrganizations, storedOrgId) {
  if (!rawUser) {
    return null;
  }

  const capabilities = normalizeCapabilities(rawUser.capabilities);
  const restricted = capabilities['org:view'] === false;
  const active = activeOrganizations(fetchedOrganizations);
  const organizations = restricted
    ? active.map(org => ({ ...org, membership: { status: 'active', has_org_console_access: false } }))
    : active;
  const activeOrganization = organizations.find(org => org.id === storedOrgId) || organizations[0];
  const defaultApplicantOrganization = resolveDefaultApplicantOrganization(rawUser, organizations);

  return {
    ...rawUser,
    organization_id: activeOrganization?.id || null,
    organization_name: getOrganizationDisplayName(activeOrganization),
    default_organization_id: defaultApplicantOrganization?.id || null,
    default_organization_name: getOrganizationDisplayName(defaultApplicantOrganization),
    organizations,
    capabilities: deriveCapabilities(rawUser, organizations, capabilities),
    // Keep raw authority provenance separate from computed current membership access.
    organization_access_restricted: restricted,
  };
}

/**
 * Derive auth flags for presentation/use in contexts.
 *
 * @param {Object|null|undefined} user
 * @returns {{isAdministrator: boolean, isVendor: boolean, isApplicant: boolean, capabilities: Record<string, boolean>}}
 */
export function getAuthFlags(user) {
  const roles = user?.roles || [];
  const capabilities = user?.capabilities || {};
  const hasCapability = (capability) => Boolean(capabilities[capability]);

  return {
    isAdministrator: hasCapability('admin:platform') || roles.includes('administrator') || roles.includes('admin'),
    isVendor: hasCapability('org:view') || hasCapability('org:manage'),
    isApplicant: Boolean(user),
    capabilities,
  };
}
