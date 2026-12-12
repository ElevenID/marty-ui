import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useLocation } from 'react-router';
import { Alert, Box, Button, Chip, CircularProgress, Dialog, DialogActions, DialogContent, DialogContentText, DialogTitle, Paper, Stack, TextField, Typography } from '@mui/material';
import { useAuth } from '../../../hooks/useAuth';
import { usePermissions } from '../../../hooks/usePermissions';
import { useAsyncActionScope } from '../../../hooks/useAsyncActionScope';
import { useAsyncData } from '../../../hooks/useAsyncData';
import { useBrowserEntry, useIsCurrentBrowserEntry } from '../../../hooks/useBrowserEntry';
import {
  decideAuthenticationApproval, getAuthenticationApproval, isAuthenticationApprovalReason,
} from '../../../services/authenticationApprovalsApi';

function ApprovalContent({ instanceId, organizationId, principalId, disabled, onChanged, browserEntry }) {
  const { can, isLoading: permissionsLoading, error: permissionsError } = usePermissions();
  const canView = !permissionsLoading && !permissionsError && can('flow-instance', 'view');
  const canAdvance = canView && can('flow-instance', 'advance');
  const [choice, setChoice] = useState(null);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [mustReload, setMustReload] = useState(false);
  const [now, setNow] = useState(Date.now);
  const busyRef = useRef(false);
  const startRead = useAsyncActionScope();
  const startWrite = useAsyncActionScope();
  const isCurrentBrowserEntry = useIsCurrentBrowserEntry(browserEntry);
  useLayoutEffect(() => {
    const invalidate = () => { startRead(); startWrite(); };
    window.addEventListener('popstate', invalidate, true);
    return () => window.removeEventListener('popstate', invalidate, true);
  }, [startRead, startWrite]);

  const { data: approval, loading, error: readError, reload } = useAsyncData(async () => {
    if (!canView) return null;
    const action = startRead();
    return action.run(getAuthenticationApproval, instanceId, organizationId, {
      isCurrent: () => action.isCurrent() && isCurrentBrowserEntry(),
    });
  }, [organizationId, instanceId, principalId, canView, isCurrentBrowserEntry]);

  useEffect(() => {
    if (!approval) return undefined;
    setNow(Date.now());
    const timer = setTimeout(() => setNow(Date.now()), Math.min(Math.max(0, Date.parse(approval.expires_at) - Date.now()), 2_147_483_647));
    return () => clearTimeout(timer);
  }, [approval]);

  const self = approval?.subject_principal_id === principalId;
  const listed = approval?.approver_principal_ids.includes(principalId);
  const eligible = canAdvance && listed && !self && approval?.status === 'pending'
    && Date.parse(approval.expires_at) > now;
  const locked = disabled || busy || loading || mustReload;

  async function refresh() {
    if (busyRef.current || !isCurrentBrowserEntry()) return;
    setChoice(null); setReason(''); setError(''); setMustReload(false);
    await reload();
  }

  async function confirm() {
    if (busyRef.current || locked || !eligible || !choice || !isAuthenticationApprovalReason(reason.trim())
      || !isCurrentBrowserEntry()) return;
    const action = startWrite();
    const isCurrent = () => action.isCurrent() && isCurrentBrowserEntry();
    busyRef.current = true;
    setBusy(true); setError('');
    try {
      await action.run(decideAuthenticationApproval, instanceId, organizationId, {
        decision: choice, expected_revision: approval.revision, reason: reason.trim(),
      }, { isCurrent });
      if (!isCurrent()) return;
      setChoice(null); setReason('');
      await action.run(reload);
      if (isCurrent()) await onChanged();
    } catch (failure) {
      if (!isCurrent() || failure?.name === 'AbortError') return;
      setChoice(null); setMustReload(true);
      setError(failure?.status === 409 ? 'The approval changed. Reload and review its current state before deciding.'
        : failure?.status === 403 ? 'Your session is not authorized to decide this sign-in approval.'
          : 'The decision could not be confirmed. Reload the approval before trying again.');
    } finally {
      busyRef.current = false;
      if (isCurrent()) setBusy(false);
    }
  }

  return <Paper variant="outlined" sx={{ p: 3 }}>
    <Stack spacing={2}>
      <Typography component="h2" variant="h6">Sign-in approval</Typography>
      {loading && <Box role="status"><CircularProgress size={22} aria-label="Loading sign-in approval" /></Box>}
      {!canView && !permissionsLoading && <Alert severity="info">Permission to view Flow instances is required to read this sign-in approval.</Alert>}
      {readError && <Alert severity="error">The approval could not be loaded. Reload before recording a decision.</Alert>}
      {error && <Alert severity="error">{error}</Alert>}
      {approval && !readError && <>
        <Box><Chip label={approval.status === 'consumed' ? 'Completed by sign-in' : approval.status.replaceAll('_', ' ')}
          color={['approved', 'consumed'].includes(approval.status) ? 'success' : approval.status === 'rejected' ? 'error' : 'default'} /></Box>
        <Box component="dl" sx={{ m: 0, '& dt': { fontWeight: 600, mt: 1 }, '& dd': { m: 0, overflowWrap: 'anywhere' } }}>
          <Typography component="dt">Application</Typography><Typography component="dd">{approval.application_id}</Typography>
          <Typography component="dt">Member signing in</Typography><Typography component="dd">{approval.subject_principal_id}</Typography>
          <Typography component="dt">Expires</Typography><Typography component="dd">{new Date(approval.expires_at).toLocaleString()}</Typography>
          {approval.decided_at && <>
            <Typography component="dt">Decision</Typography><Typography component="dd">{approval.decided_by} · {new Date(approval.decided_at).toLocaleString()}</Typography>
            <Typography component="dt">Reason</Typography><Typography component="dd">{approval.reason}</Typography>
          </>}
        </Box>
        <Typography variant="body2" color="text.secondary">Confirm this sign-in with the member through your organization's approved review process. A decision applies only to this sign-in attempt. The member must return to their sign-in page to continue.</Typography>
        {self && approval.status === 'pending' && <Alert severity="info">You cannot approve your own sign-in.</Alert>}
        {!self && !listed && approval.status === 'pending' && <Alert severity="info">This composition assigns approval to other organization members.</Alert>}
        {approval.status === 'pending' && Date.parse(approval.expires_at) <= now && <Alert severity="warning">The approval deadline has passed. Reload to view its final state.</Alert>}
        {eligible && <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
          <Button variant="contained" disabled={locked} onClick={() => setChoice('approve')}>Approve sign-in</Button>
          <Button variant="outlined" color="error" disabled={locked} onClick={() => setChoice('reject')}>Reject sign-in</Button>
        </Stack>}
      </>}
      {canView && <Box><Button disabled={disabled || busy || loading} onClick={refresh}>Reload approval</Button></Box>}
    </Stack>
    <Dialog open={Boolean(choice)} onClose={() => { if (!busy) setChoice(null); }}>
      <DialogTitle>{choice === 'approve' ? 'Approve this sign-in?' : 'Reject this sign-in?'}</DialogTitle>
      <DialogContent>
        <DialogContentText>Record your decision for {approval?.subject_principal_id} signing in to {approval?.application_id}. The current approval revision will be checked before saving.</DialogContentText>
        <TextField autoFocus fullWidth label="Decision reason" value={reason} onChange={(event) => setReason(event.target.value)}
          disabled={busy} error={Boolean(reason) && !isAuthenticationApprovalReason(reason.trim())}
          slotProps={{ htmlInput: { maxLength: 512 } }} sx={{ mt: 2 }}
          helperText="Required, up to 512 UTF-8 bytes. Do not include passwords, verification codes, or credential details." />
      </DialogContent>
      <DialogActions><Button disabled={busy} onClick={() => setChoice(null)}>Back</Button>
        <Button color={choice === 'reject' ? 'error' : 'primary'} disabled={locked || !eligible || !isAuthenticationApprovalReason(reason.trim())}
          onClick={confirm}>{busy ? 'Recording…' : 'Confirm decision'}</Button></DialogActions>
    </Dialog>
  </Paper>;
}

export default function AuthenticationApprovalPanel(props) {
  const { user } = useAuth();
  const principalId = user?.user_id || user?.sub || user?.id || null;
  const location = useLocation();
  const browserEntry = useBrowserEntry(location);
  return <ApprovalContent key={JSON.stringify([props.organizationId, props.instanceId, principalId, location.key, browserEntry.generation])}
    {...props} principalId={principalId} browserEntry={browserEntry} />;
}
