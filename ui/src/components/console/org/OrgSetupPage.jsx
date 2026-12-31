import { useAsyncActionScope } from '../../../hooks/useAsyncActionScope';
import { Container } from '@mui/material';
import OrganizationMembershipHub from '../../organizations/OrganizationMembershipHub';
import { useLocation, useNavigate, Navigate, useSearchParams } from 'react-router';
import { useTranslation } from 'react-i18next';

import { useConsole } from '../../../contexts/ConsoleContext';
import OrgConsoleUnavailable from '../OrgConsoleUnavailable';
import {
  getConsoleEligibleOrganizations,
} from '../../../application/session/authSession';
import { safeConsoleNavigationDestination } from '../../../application/routing/safeNavigation';

function logOrgSetupError(message, error) {
  if (import.meta.env?.DEV && import.meta.env?.MODE !== 'test') {
    console.error(message, error);
  }
}

/**
 * Organization Setup Page Component
 */
export function OrgSetupPage() {
  const beginAction = useAsyncActionScope();
  const { t } = useTranslation('console');
  const navigate = useNavigate();
  const location = useLocation();
  const [searchParams] = useSearchParams();
  const {
    mode,
    activeOrgId,
    setActiveOrgId,
    memberships = [],
    membershipsLoaded,
    isLoading,
    refreshMemberships,
    membershipLoadError,
    isOrgBootstrapRequired,
    reloadConsoleState,
  } = useConsole();
  const from = location.state?.from;
  const returnTo = safeConsoleNavigationDestination(searchParams.get('returnTo'))
    || safeConsoleNavigationDestination(from?.pathname ? `${from.pathname}${from.search || ''}${from.hash || ''}` : null);
  const resolvedOrganizations = getConsoleEligibleOrganizations(memberships);
  if (membershipLoadError && isOrgBootstrapRequired) {
    return <OrgConsoleUnavailable error={membershipLoadError} onRetry={reloadConsoleState} />;
  }

  if (mode === 'org' && membershipsLoaded && resolvedOrganizations.some(org => org.id === activeOrgId)) {
    return <Navigate to={returnTo || '/console/org'} replace />;
  }

  /**
   * Handle switching to an organization
   */
  const handleSelectOrganization = async (organizationId) => {
    const action = beginAction();
    try {
      await action.run(setActiveOrgId, organizationId, { navigate: false });
      if (!action.isCurrent()) return;
      navigate(returnTo || '/console/org');
    } catch (err) {
      if (!action.isCurrent() || err?.name === 'AbortError') return;
      logOrgSetupError('[OrgSetupPage] Failed to switch organization:', err);
    }
  };

  const hasMemberships = resolvedOrganizations.length > 0;

  return (
    <Container maxWidth="lg" sx={{ py: 4 }}>
      <OrganizationMembershipHub
        setupMode
        organizations={resolvedOrganizations}
        loading={isLoading}
        error={membershipLoadError}
        onRefresh={refreshMemberships}
        activeOrgId={mode === 'org' ? activeOrgId : null}
        onSwitchToOrg={handleSelectOrganization}
        title={hasMemberships
          ? t('org.setup.chooseTitle', 'Choose an Organization')
          : t('org.setup.accessTitle', 'Organization Console Access')}
        description={hasMemberships
          ? t('org.setup.chooseDescription', 'Select an organization to open its organization console.')
          : 'Access appears here after your approved membership is linked. Refresh access to check for changes.'}
      />
    </Container>
  );
}

export default OrgSetupPage;
