import {
  getJoinOrganizationErrorText,
  resolveJoinByCodeSuccess,
  resolveJoinOrganizationPreviewSelection,
  resolveJoinSelectedOrganizationSuccess,
} from './joinOrganizationFlow';

function shouldIgnoreJoinOrganizationSelectionError(error) {
  const status = error?.status || error?.response?.status;
  return [400, 401, 403, 404, 422].includes(status);
}

export async function loadJoinOrganizationDiscoverableOrganizations({ orgIdFromQuery, discoverOrganizations, getErrorMessage }) {
  try {
    const organizations = await discoverOrganizations({ limit: 100 });
    return {
      organizations: organizations || [],
      selectedOrg: resolveJoinOrganizationPreviewSelection(organizations || [], orgIdFromQuery),
      error: null,
    };
  } catch (error) {
    return {
      organizations: [],
      selectedOrg: null,
      error: getJoinOrganizationErrorText(error, getErrorMessage, 'Failed to load organizations'),
    };
  }
}

export async function loadJoinOrganizationSelection({ orgIdFromQuery, organizations, isAuthenticated, getOrganization, getErrorMessage }) {
  if (!orgIdFromQuery) {
    return {
      selectedOrg: null,
      error: null,
    };
  }

  const fromList = resolveJoinOrganizationPreviewSelection(organizations, orgIdFromQuery);
  if (fromList) {
    return {
      selectedOrg: fromList,
      error: null,
    };
  }

  if (!isAuthenticated) {
    return {
      selectedOrg: null,
      error: null,
    };
  }

  try {
    const organization = await getOrganization(orgIdFromQuery);
    return {
      selectedOrg: organization,
      error: null,
    };
  } catch (error) {
    if ((organizations?.length || 0) > 0) {
      return {
        selectedOrg: null,
        error: null,
      };
    }

    if (shouldIgnoreJoinOrganizationSelectionError(error)) {
      return {
        selectedOrg: null,
        error: null,
      };
    }

    return {
      selectedOrg: null,
      error: getJoinOrganizationErrorText(error, getErrorMessage, 'Failed to load organization details'),
    };
  }
}

export async function submitJoinOrganizationByCode({ joinCode, joinByCode, refreshMemberships, setActiveOrgId, expectedOrgId = null }) {
  const result = await joinByCode(joinCode.trim().toUpperCase());
  const resolved = resolveJoinByCodeSuccess(result);
  if (expectedOrgId && expectedOrgId !== resolved.organization.id) {
    throw new Error('The invitation no longer matches the organization');
  }

  if (resolved.successState === 'joined') {
    await refreshMemberships();
    await setActiveOrgId(resolved.organization.id);
  }

  return resolved;
}

export async function submitJoinSelectedOrganization({ selectedOrg, joinOrganization, refreshMemberships, setActiveOrgId }) {
  if (selectedOrg?.midpoint_managed) throw new Error('Request membership in midPoint.');
  if (selectedOrg?.join_mechanism !== 'open') {
    throw new Error('This organization is not open for direct join. Use a join code or invitation link.');
  }

  const result = await joinOrganization(selectedOrg.id);
  const resolved = resolveJoinSelectedOrganizationSuccess(selectedOrg, result);

  if (resolved.successState === 'joined') {
    await refreshMemberships();
    await setActiveOrgId(selectedOrg.id);
  }

  return resolved;
}
