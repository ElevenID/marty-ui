import { useNotifications } from '../../hooks/useNotifications';
import { useAsyncActionScope } from '../../hooks/useAsyncActionScope';

import OrganizationMembershipHub from '../organizations/OrganizationMembershipHub';
import { useConsole } from '../../contexts/ConsoleContext';

/**
 * My Organizations Page Component
 */
export function MyOrganizationsPage() {
  const beginAction = useAsyncActionScope();
  const {
    activeOrgId, setActiveOrgId, organizations, memberships, isLoading, membershipLoadError, refreshMemberships,
  } = useConsole();
  const { showError } = useNotifications();

  const handleSwitchToOrg = async (orgId) => {
    const action = beginAction();
    try {
      await action.run(setActiveOrgId, orgId);
    } catch (err) {
      if (!action.isCurrent() || err?.name === 'AbortError') return;
      console.error('Failed to switch organization:', err);
      showError('Failed to switch organization. Please try again.');
    }
  };

  return (
    <OrganizationMembershipHub
      organizations={organizations ?? memberships}
      loading={isLoading}
      error={membershipLoadError}
      onRefresh={refreshMemberships}
      activeOrgId={activeOrgId}
      onSwitchToOrg={handleSwitchToOrg}
    />
  );
}

export default MyOrganizationsPage;
