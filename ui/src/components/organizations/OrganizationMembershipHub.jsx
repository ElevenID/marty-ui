import { Alert, Button, CircularProgress, Paper, Stack, Typography } from '@mui/material';
import { membershipHasOrgConsoleAccess } from '../../application/session/authSession';
import { useAsyncActionScope } from '../../hooks/useAsyncActionScope';
import MidpointAccess from '../MidpointAccess';

export default function OrganizationMembershipHub({
  organizations, loading, error, activeOrgId, onSwitchToOrg, onRefresh, setupMode,
  title = 'My Organizations', description = 'Select an organization to open its console.',
}) {
  const beginAction = useAsyncActionScope();
  const items = Array.isArray(organizations) ? organizations : [];
  const run = async (operation, ...args) => {
    const action = beginAction();
    try {
      await action.run(operation, ...args);
    } catch (failure) {
      if (action.isCurrent() && failure?.name !== 'AbortError') {
        console.error('Could not update organization access', failure);
      }
    }
  };

  return (
    <Stack spacing={2}>
      <Typography variant="h4" component="h1">{title}</Typography>
      <Typography>{description}</Typography>
      {loading ? <CircularProgress aria-label="Loading memberships" /> : error ? (
        <Alert severity="error">Could not load organization memberships. Reload to retry.</Alert>
      ) : items.length === 0 ? (
        <Typography variant="h6">{setupMode ? 'No Console Memberships Yet' : 'No Organizations Yet'}</Typography>
      ) : items.map(org => {
        const eligible = membershipHasOrgConsoleAccess(org);
        const current = org.id === activeOrgId;
        return (
          <Paper key={org.id} sx={{ p: 2 }}>
            <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2} alignItems="center" justifyContent="space-between">
              <Typography variant="h6" sx={{ overflowWrap: 'anywhere' }}>{org.display_name || org.name || org.id}</Typography>
              <Button
                variant={current ? 'outlined' : 'contained'}
                disabled={!eligible || !org.id || org.membership?.status !== 'active' || !onSwitchToOrg}
                onClick={() => run(onSwitchToOrg, org.id)}
              >
                {!eligible ? 'Applicant Access Only' : current ? 'Current Organization' : 'Open Org Console'}
              </Button>
            </Stack>
          </Paper>
        );
      })}
      <MidpointAccess />
      {onRefresh && <Button disabled={loading} onClick={() => run(onRefresh)}>Refresh access</Button>}
    </Stack>
  );
}
