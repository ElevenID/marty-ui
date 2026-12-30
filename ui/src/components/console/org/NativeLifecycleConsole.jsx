import { Alert, Button, CircularProgress, Typography } from '@mui/material';
import ResourcePage from '../../common/ResourcePage';
import ErrorState from '../../common/ErrorState';
import { useConsole } from '../../../contexts/ConsoleContext';
import { useAuth } from '../../../hooks/useAuth';
import { usePermissions } from '../../../hooks/usePermissions';
import { getMidpointConsoleUrl } from '../../../utils/runtimeConfig';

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

  const url = getMidpointConsoleUrl();
  return (
    <ResourcePage title={title}>
      {url ? (
        <>
          <Typography sx={{ mb: 2 }}>
            Sign in to midPoint and select your organization. Your midPoint permissions determine which members, roles and requests you can access.
          </Typography>
          <Button href={url} target="_blank" rel="noopener noreferrer" variant="contained">
            Open midPoint
          </Button>
        </>
      ) : (
        <Alert severity="warning">
          Native organization management is not configured for this deployment.
        </Alert>
      )}
      {children?.({ can, roles })}
    </ResourcePage>
  );
}
