export function getJoinOrganizationMethodLabel(method) {
  const labels = {
    open: 'Open',
    code: 'Join code',
    invite: 'Invite only',
    domain: 'Domain',
  };

  return labels[method] || method || 'Invite only';
}

export function getJoinOrganizationReturnTo({ pathname = '', search = '' }) {
  return `${pathname}${search}`;
}

/**
 * @param {{ authLoading?: boolean, isAuthenticated?: boolean }} params
 */
export function shouldRequireJoinOrganizationLogin({ authLoading, isAuthenticated }) {
  return !authLoading && !isAuthenticated;
}

/**
 * @param {Array<{ id?: string, name?: string, display_name?: string, description?: string }>} organizations
 * @param {string} [searchQuery='']
 */
export function filterDiscoverableOrganizations(organizations = [], searchQuery = '') {
  const query = searchQuery.trim().toLowerCase();
  if (!query) {
    return organizations;
  }

  return organizations.filter((org) => {
    const name = (org.name || org.display_name || '').toLowerCase();
    const description = (org.description || '').toLowerCase();
    return name.includes(query) || description.includes(query);
  });
}

/**
 * @param {Array<{ id?: string }>} organizations
 * @param {string | null | undefined} orgIdFromQuery
 */
export function resolveJoinOrganizationPreviewSelection(organizations = [], orgIdFromQuery = null) {
  if (!orgIdFromQuery) {
    return null;
  }

  return organizations.find((org) => org.id === orgIdFromQuery) || null;
}

export function getJoinOrganizationErrorText(error, getErrorMessage, fallback) {
  const parsed = getErrorMessage(error);
  if (typeof parsed === 'string' && parsed.trim() && parsed !== '[object Object]') {
    return parsed;
  }

  const nestedUserMessage = error?.response?.error?.user_message || error?.response?.errors?.[0]?.user_message;
  if (typeof nestedUserMessage === 'string' && nestedUserMessage.trim()) {
    return nestedUserMessage;
  }

  const nestedMessage = error?.response?.error?.message;
  if (typeof nestedMessage === 'string' && nestedMessage.trim() && nestedMessage !== '[object Object]') {
    return nestedMessage;
  }

  return fallback;
}

/**
 * @param {{ organization?: { id?: string, name?: string, display_name?: string }, membership?: { status?: string } }} [result={}]
 */
export function resolveJoinByCodeSuccess(result = {}) {
  const organization = result?.organization;
  const membershipStatus = result?.membership?.status;

  if (!organization?.id) {
    throw new Error('Join succeeded but organization details were missing');
  }
  if (membershipStatus !== 'active' && membershipStatus !== 'pending') {
    throw new Error('Unable to confirm membership status');
  }

  return {
    organization,
    successOrgName: organization.name || organization.display_name || 'Organization',
    successState: membershipStatus === 'pending' ? 'pending' : 'joined',
  };
}

/**
 * @param {{ id?: string, name?: string, display_name?: string } | null | undefined} selectedOrg
 * @param {{ membership?: { status?: string } }} [result={}]
 */
export function resolveJoinSelectedOrganizationSuccess(selectedOrg, result = {}) {
  const membershipStatus = result?.membership?.status;
  return {
    successOrgName: selectedOrg?.name || selectedOrg?.display_name || 'Organization',
    successState: membershipStatus === 'pending' ? 'pending' : 'joined',
  };
}
