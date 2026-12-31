import { Alert, Button, CircularProgress, Paper, Stack, Typography } from '@mui/material';
import { useTranslation } from 'react-i18next';
import { Navigate, useNavigate } from 'react-router';
import { getConsoleEligibleOrganizations } from '../../application/session/authSession';
import { useConsole } from '../../contexts/ConsoleContext';
import { useAsyncActionScope } from '../../hooks/useAsyncActionScope';
import OrgConsoleUnavailable from '../console/OrgConsoleUnavailable';
import MidpointAccess from '../MidpointAccess';

export default function OrganizationMembershipHub({ setupDestination, onSwitchError }) {
  const { t } = useTranslation('onboarding');
  const navigate = useNavigate();
  const beginAction = useAsyncActionScope();
  const {
    mode, activeOrgId, setActiveOrgId, memberships, organizations, membershipsLoaded,
    membershipLoadError, isLoading, refreshMemberships, isOrgBootstrapRequired, reloadConsoleState,
  } = useConsole();
  const eligible = getConsoleEligibleOrganizations(memberships);
  const selectable = new Set(eligible.map(org => org.id));
  const items = setupDestination || !Array.isArray(organizations) ? eligible : organizations;
  const title = items.length ? 'chooseTitle' : 'accessTitle';
  if (setupDestination && membershipLoadError && isOrgBootstrapRequired) {
    return <OrgConsoleUnavailable error={membershipLoadError} onRetry={reloadConsoleState} />;
  }
  if (setupDestination && mode === 'org' && membershipsLoaded && selectable.has(activeOrgId)) {
    return <Navigate to={setupDestination} replace />;
  }

  async function run(id) {
    const action = beginAction();
    try {
      if (!id) await action.run(refreshMemberships);
      else if (setupDestination) {
        await action.run(setActiveOrgId, id, { navigate: false });
        if (action.isCurrent()) navigate(setupDestination);
      } else await action.run(setActiveOrgId, id);
    } catch (failure) {
      if (!action.isCurrent() || failure?.name === 'AbortError') return;
      console.error('Could not update organization access', failure);
      if (id) onSwitchError?.(t('switchError'));
    }
  }

  return (
    <Stack spacing={2}>
      <Typography variant="h4" component="h1">
        {t(setupDestination ? title : 'myOrganizations')}
      </Typography>
      <Typography>{t(setupDestination && !items.length ? 'accessDescription' : 'chooseDescription')}</Typography>
      {isLoading ? <CircularProgress aria-label={t('loading')} /> : membershipLoadError ? (
        <Alert severity="error">{t('loadError')}</Alert>
      ) : items.length === 0 ? (
        <Typography variant="h6">{t(setupDestination ? 'noMembershipsTitle' : 'empty')}</Typography>
      ) : items.map(org => {
        const allowed = selectable.has(org.id);
        const current = mode === 'org' && org.id === activeOrgId;
        return (
          <Paper key={org.id} sx={{ p: 2 }}>
            <Stack direction={{ xs: 'column', sm: 'row' }} spacing={2} sx={{ alignItems: 'center', justifyContent: 'space-between' }}>
              <Typography variant="h6" sx={{ overflowWrap: 'anywhere' }}>{org.display_name || org.name || org.id}</Typography>
              <Button variant={current ? 'outlined' : 'contained'} disabled={!allowed} onClick={() => run(org.id)}>
                {t(!allowed ? 'applicantOnly' : current ? 'current' : 'openConsole')}
              </Button>
            </Stack>
          </Paper>
        );
      })}
      <MidpointAccess />
      {refreshMemberships && <Button disabled={isLoading} onClick={() => run()}>{t('refresh')}</Button>}
    </Stack>
  );
}
