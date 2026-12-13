import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useLocation } from 'react-router';
import { Alert, Box, Button, CircularProgress, Paper, Stack, Typography } from '@mui/material';
import Oid4vpQrCode from './vendor/verification/Oid4vpQrCode';
import { useAsyncActionScope } from '../hooks/useAsyncActionScope';
import { useBrowserEntry, useIsCurrentBrowserEntry } from '../hooks/useBrowserEntry';
import { redirectBrowser } from '../application/routing/appHandoff';
import {
  advanceAuthContinuation, cancelAuthContinuation, finishAuthContinuation, getAuthContinuation,
} from '../services/authContinuationApi';

const MAX_STATUS_POLLS = 60;
const POLL_INTERVAL_MS = 5000;

function ContinuationContent({ browserEntry }) {
  const [continuation, setContinuation] = useState(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [cancelled, setCancelled] = useState(false);
  const [cancellationPending, setCancellationPending] = useState(false);
  const cancellationPendingRef = useRef(false);
  const requestRef = useRef(null);
  const polls = useRef(0);
  const startAction = useAsyncActionScope();
  const isCurrentBrowserEntry = useIsCurrentBrowserEntry(browserEntry);

  const perform = useCallback(async (operation) => {
    if (requestRef.current || !isCurrentBrowserEntry()
      || (cancellationPendingRef.current && !['cancel', 'status'].includes(operation))) return;
    const action = startAction();
    const controller = new AbortController();
    requestRef.current = controller;
    const isCurrent = () => action.isCurrent() && isCurrentBrowserEntry();
    setBusy(operation);
    setError('');
    if (operation !== 'poll') polls.current = 0;
    try {
      const options = { signal: controller.signal };
      if (operation === 'cancel') {
        cancellationPendingRef.current = true;
        setCancellationPending(true);
        await action.run(cancelAuthContinuation, options);
        if (!isCurrent()) return;
        setContinuation(null);
        cancellationPendingRef.current = false;
        setCancellationPending(false);
        setCancelled(true);
      } else if (operation === 'finish') {
        const result = await action.run(finishAuthContinuation, options);
        if (!isCurrent()) return;
        if (!redirectBrowser(result.redirect_uri)) throw new Error('Sign-in completed, but its destination could not be opened. Reload this page to check your session.');
      } else {
        const result = await action.run(operation === 'advance' ? advanceAuthContinuation : getAuthContinuation, options);
        if (!isCurrent()) return;
        setContinuation(result);
      }
    } catch (failure) {
      if (!isCurrent() || failure?.name === 'AbortError') return;
      // An uncertain mutation is never replayed. Progression and finish need
      // a fresh status read; cancellation remains available for explicit retry.
      setContinuation(null);
      setError(failure?.message || 'Sign-in is unavailable. Check its status before continuing.');
    } finally {
      if (requestRef.current === controller) requestRef.current = null;
      if (isCurrent()) setBusy('');
    }
  }, [isCurrentBrowserEntry, startAction]);

  useEffect(() => {
    perform('status');
    const invalidate = () => {
      startAction();
      requestRef.current?.abort();
      requestRef.current = null;
    };
    window.addEventListener('popstate', invalidate, true);
    return () => {
      window.removeEventListener('popstate', invalidate, true);
      invalidate();
    };
  }, [perform, startAction]);

  useEffect(() => {
    if (!continuation || busy || error || cancelled || cancellationPending || polls.current >= MAX_STATUS_POLLS
      || !['credential_required', 'awaiting_approval'].includes(continuation.status)
      || continuation.expires_at_unix_ms <= Date.now()) return undefined;
    let timer;
    const schedule = () => {
      clearTimeout(timer);
      if (document.visibilityState === 'hidden' || polls.current >= MAX_STATUS_POLLS
        || continuation.expires_at_unix_ms <= Date.now()) return;
      timer = setTimeout(() => {
        if (document.visibilityState === 'hidden' || polls.current >= MAX_STATUS_POLLS
          || continuation.expires_at_unix_ms <= Date.now()) return;
        polls.current += 1;
        perform('poll');
      }, POLL_INTERVAL_MS);
    };
    schedule();
    document.addEventListener('visibilitychange', schedule);
    return () => {
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', schedule);
    };
  }, [continuation, busy, error, cancelled, cancellationPending, perform]);

  useEffect(() => {
    if (!continuation || ['expired', 'denied'].includes(continuation.status)) return undefined;
    const timer = setTimeout(() => setContinuation((current) => current && ({
      ...current, status: 'expired', authorization_url: null,
    })), Math.min(Math.max(0, continuation.expires_at_unix_ms - Date.now()), 2_147_483_647));
    return () => clearTimeout(timer);
  }, [continuation]);

  const status = continuation?.status;
  const terminal = cancelled || status === 'expired' || status === 'denied';
  const active = continuation && !terminal && !cancellationPending;
  const walletUrl = !cancellationPending && status === 'credential_required' ? continuation.authorization_url : null;

  return <Box sx={{ maxWidth: 620, mx: 'auto', px: 2, py: { xs: 4, sm: 8 } }}>
    <Paper variant="outlined" sx={{ p: { xs: 3, sm: 4 } }}>
      <Stack spacing={3}>
        <Typography component="h1" variant="h4">Complete sign-in</Typography>
        <Typography color="text.secondary">Your organization requires an additional check before opening your session.</Typography>
        {error && <Alert severity="error">{error}</Alert>}
        <Box aria-live="polite">
          {cancelled ? <Alert severity="info">Sign-in was cancelled.</Alert>
            : cancellationPending ? <Alert severity="info">{busy === 'cancel'
              ? 'Cancelling sign-in…' : 'Cancellation is not yet confirmed. Choose Retry cancellation to finish cancelling this sign-in.'}</Alert>
            : status === 'denied' ? <Alert severity="error">This sign-in was not approved. Start a new sign-in or contact your organization administrator.</Alert>
              : status === 'expired' ? <Alert severity="warning">This sign-in has expired. Start again to request a new verification.</Alert>
                : status === 'ready' ? <Alert severity="success">The required checks are complete. Choose Finish sign-in to open your session.</Alert>
                  : status === 'awaiting_approval' ? <Alert severity="info">An authorized organization member must review this sign-in. After they respond, choose Continue.</Alert>
                    : status === 'credential_required' ? <Typography>{walletUrl
                      ? 'Scan this code with your credential wallet, or open the wallet on this device. Return here and choose Continue after presenting your credential.'
                      : 'Choose Start credential verification to request the credential required by your organization.'}</Typography>
                      : !error && <Stack direction="row" spacing={2} alignItems="center"><CircularProgress size={22} /><Typography>Checking sign-in status…</Typography></Stack>}
        </Box>
        {walletUrl && <Stack alignItems="center" spacing={2}>
          <Box sx={{ p: 1, bgcolor: '#fff', borderRadius: 1 }}><Oid4vpQrCode value={walletUrl} /></Box>
          <Button component="a" href={walletUrl} variant="outlined" rel="noreferrer" referrerPolicy="no-referrer" disabled={Boolean(busy)}>Open credential wallet</Button>
        </Stack>}
        {active && <Typography variant="body2" color="text.secondary">
          Expires {new Date(continuation.expires_at_unix_ms).toLocaleString()}. Keep this page open until sign-in is complete.
        </Typography>}
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5} useFlexGap flexWrap="wrap">
          {!cancellationPending && status === 'ready' && <Button variant="contained" disabled={Boolean(busy)} onClick={() => perform('finish')}>Finish sign-in</Button>}
          {!cancellationPending && ['credential_required', 'awaiting_approval'].includes(status) && <Button variant="contained" disabled={Boolean(busy)} onClick={() => perform('advance')}>
            {status === 'credential_required' && !walletUrl ? 'Start credential verification' : 'Continue'}
          </Button>}
          {!terminal && <Button variant="outlined" disabled={Boolean(busy)} onClick={() => perform('status')}>Check status</Button>}
          {(active || cancellationPending) && <Button color="inherit" disabled={Boolean(busy)} onClick={() => perform('cancel')}>
            {busy === 'cancel' ? 'Cancelling sign-in…' : cancellationPending ? 'Retry cancellation' : 'Cancel sign-in'}
          </Button>}
          {(terminal || error) && <Button component={Link} to="/login" disabled={Boolean(busy)}>Start sign-in again</Button>}
        </Stack>
        {busy && continuation && <Stack direction="row" spacing={1.5} alignItems="center" role="status"><CircularProgress size={18} /><Typography variant="body2">{busy === 'finish' ? 'Finishing sign-in…' : busy === 'cancel' ? 'Cancelling sign-in…' : 'Checking sign-in…'}</Typography></Stack>}
        {polls.current >= MAX_STATUS_POLLS && active && <Typography variant="body2" color="text.secondary">Automatic status checks have paused. Choose Check status when you are ready.</Typography>}
      </Stack>
    </Paper>
  </Box>;
}

export default function AuthContinuationPage() {
  const location = useLocation();
  const browserEntry = useBrowserEntry(location);
  return <ContinuationContent key={JSON.stringify([location.key, browserEntry.generation])} browserEntry={browserEntry} />;
}
