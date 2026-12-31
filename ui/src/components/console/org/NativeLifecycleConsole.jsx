import { Alert, CircularProgress } from '@mui/material';
import ResourcePage from '../../common/ResourcePage';
import ErrorState from '../../common/ErrorState';
import { useConsole } from '../../../contexts/ConsoleContext';
import { useAuth } from '../../../hooks/useAuth';
import { usePermissions } from '../../../hooks/usePermissions';
import MidpointAccess from '../../MidpointAccess';

/** Native administration only. No Marty lifecycle inventory or mutation calls. */
export default function NativeLifecycleConsole({ resource, title, children }) {
  const { activeOrgId } = useConsole();
  const { isAuthenticated } = useAuth();
  const { can, roles, isLoading, error, refresh } = usePermissions();

  if (!isAuthenticated || !activeOrgId) {
    return <Alert severity="warning">Select an organization to continue.</Alert>;
  }
  if (isLoading) return <CircularProgress aria-label="Checking organization permissions" />;
  if (error) return <ErrorState error={error} onRetry={refresh} variant="compact" />;
  if (!can(resource, 'view')) {
    return <ErrorState title="Access denied" message="You do not have permission to view this area in this organization." showSupport={false} />;
  }

  return (
    <ResourcePage title={title}>
      <MidpointAccess>
        Select your organization in midPoint to manage its profile, members, roles and access requests. Your midPoint permissions apply there.
      </MidpointAccess>
      {children?.({ can, roles })}
    </ResourcePage>
  );
}
