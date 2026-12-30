import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
  Alert, Box, Button, Chip, Dialog, DialogActions, DialogContent, DialogTitle, Divider,
  FormControl, InputLabel, LinearProgress, MenuItem, Select, Stack, Table, TableBody,
  TableCell, TableContainer, TableHead, TableRow, TextField, Typography,
} from '@mui/material';

import { useAsyncActionScope } from '../../../hooks/useAsyncActionScope';
import { useAsyncData } from '../../../hooks/useAsyncData';
import {
  listRegisteredOidcProviders, OIDC_LOGIN_APPLICATION, providerRegistrationKey,
} from '../../../services/applicationFlowBindingsApi';
import {
  applyIdentityOwnership, getIdentityLink, getIdentityOwnershipResult, identityAuthorizationDestination,
  identityProviderEligible, isIdentityChangeReason, listIdentityLinks, revokeIdentityLink,
  startIdentityOwnership,
} from '../../../services/identityLinksApi';

const operationLabel = (purpose) => ({
  register: 'Add sign-in identity', migrate: 'Migrate identity', recover: 'Recover sign-in access', revoke: 'Revoke identity',
}[purpose] || 'Sign-in identities');
const errorMessage = (error, fallback) => typeof error?.message === 'string' && error.message.trim()
  ? error.message : fallback;

function IdentityLinksDialogState({ organizationId, member, currentPrincipalId, canView, canManage, ownerProtected, verificationId, onClose, onChanged }) {
  const scope = useMemo(() => ({
    organization_id: organizationId, member_id: member.id, principal_id: member.user_id,
    application_id: OIDC_LOGIN_APPLICATION,
  }), [organizationId, member.id, member.user_id]);
  const canEnroll = canManage && member.status === 'active';
  const mounted = useRef(false);
  const access = useRef({ scope, canView, canManage, canEnroll });
  access.current = { scope, canView, canManage, canEnroll };
  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  const contextApplies = useCallback((grant = 'canView') => mounted.current
    && access.current.scope === scope && access.current[grant], [scope]);
  const beginRead = useAsyncActionScope();
  const beginProof = useAsyncActionScope();
  const beginMutation = useAsyncActionScope();
  const requestPending = useRef(false);
  const pagination = useRef({ nextCursor: null, items: [] });
  const [links, setLinks] = useState([]);
  const [nextCursor, setNextCursor] = useState(null);
  const [linksLoading, setLinksLoading] = useState(true);
  const [linksError, setLinksError] = useState('');
  const [operation, setOperation] = useState(null);
  const [providerKey, setProviderKey] = useState('');
  const [reason, setReason] = useState('');
  const [evidence, setEvidence] = useState(null);
  const [expired, setExpired] = useState(false);
  const [proofLoading, setProofLoading] = useState(false);
  const [proofError, setProofError] = useState('');
  const [returnDismissed, setReturnDismissed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState('');
  const [success, setSuccess] = useState('');
  const [sessionRefreshRequired, setSessionRefreshRequired] = useState(false);

  const loadLinks = useCallback(async (cursor = null) => {
    if (!contextApplies()) return;
    if (cursor !== null && cursor !== pagination.current.nextCursor) return;
    if (cursor === null) pagination.current.nextCursor = null;
    const action = beginRead();
    const isCurrent = () => action.isCurrent() && contextApplies();
    setLinksLoading(true);
    setLinksError('');
    try {
      const page = await action.run(listIdentityLinks, scope, { cursor, limit: 50 }, { isCurrent });
      if (!isCurrent()) return;
      const items = cursor === null ? page.items : [...pagination.current.items, ...page.items];
      if (new Set(items.map((item) => item.identity_digest)).size !== items.length) {
        throw new Error('The identity inventory changed while loading. Refresh this member before continuing.');
      }
      pagination.current = { items, nextCursor: page.next_cursor };
      setLinks(items);
      setNextCursor(page.next_cursor);
    } catch (error) {
      if (isCurrent() && error?.name !== 'AbortError') {
        setLinksError(errorMessage(error, 'Sign-in identities could not be loaded.'));
      }
    } finally {
      if (isCurrent()) setLinksLoading(false);
    }
  }, [beginRead, contextApplies, scope]);
  useEffect(() => { loadLinks(); }, [loadLinks]);

  const { data: catalog, loading: catalogLoading, error: catalogError, reload: reloadCatalog } = useAsyncData(async () => {
    if (!canEnroll || !contextApplies('canEnroll')) return null;
    return listRegisteredOidcProviders(OIDC_LOGIN_APPLICATION, organizationId, {
      isCurrent: () => contextApplies('canEnroll'),
    });
  }, [organizationId, canEnroll, contextApplies]);
  const providers = useMemo(() => catalog?.providers?.filter(identityProviderEligible) || [], [catalog]);
  const selectedProvider = providers.find((provider) => providerRegistrationKey(provider.provider_registration) === providerKey);

  useEffect(() => {
    if (!verificationId || returnDismissed || !canEnroll || !catalog || catalogLoading || catalogError) return undefined;
    const action = beginProof();
    let disposed = false;
    const isCurrent = () => !disposed && action.isCurrent() && contextApplies('canEnroll');
    setProofLoading(true);
    setProofError('');
    const loadProof = async () => {
      try {
        const verified = await action.run(getIdentityOwnershipResult, scope, verificationId, providers, { isCurrent });
        let source = null;
        if (verified.purpose === 'migrate') {
          source = await action.run(getIdentityLink, scope, verified.expected_identity_digest, { isCurrent });
          if (source.status !== 'active') throw new Error('The original identity is no longer active. Start a new verification for the intended change.');
        }
        if (!isCurrent()) return;
        setEvidence(verified);
        setOperation({ purpose: verified.purpose, source });
        setProviderKey(providerRegistrationKey(verified.provider_registration));
        setReason('');
      } catch (error) {
        if (isCurrent() && error?.name !== 'AbortError') {
          setProofError(errorMessage(error, 'This account verification could not be confirmed.'));
        }
      } finally {
        if (isCurrent()) setProofLoading(false);
      }
    };
    loadProof();
    return () => { disposed = true; };
  }, [beginProof, canEnroll, catalog, catalogError, catalogLoading, contextApplies, providers, returnDismissed, scope, verificationId]);

  useEffect(() => {
    if (!evidence) { setExpired(false); return undefined; }
    const remaining = evidence.expires_at_unix_ms - Date.now();
    setExpired(remaining <= 0);
    const timer = setTimeout(() => setExpired(true), Math.max(0, remaining));
    return () => clearTimeout(timer);
  }, [evidence]);

  const returnedProofPending = Boolean(verificationId && !returnDismissed && !evidence && !proofError);
  const controlsBlocked = busy || proofLoading || returnedProofPending || linksLoading || Boolean(linksError) || sessionRefreshRequired;
  const selectOperation = (purpose, source = null) => {
    if (!contextApplies('canManage') || controlsBlocked || (purpose !== 'revoke' && !canEnroll)) return;
    setReturnDismissed(true);
    setEvidence(null);
    setOperation({ purpose, source });
    setProviderKey('');
    setReason('');
    setActionError('');
    setProofError('');
    setSuccess('');
  };
  const cancelOperation = () => {
    if (busy || proofLoading) return;
    setReturnDismissed(true);
    setEvidence(null);
    setOperation(null);
    setProviderKey('');
    setReason('');
    setProofError('');
    setActionError('');
  };

  const startVerification = async () => {
    if (requestPending.current || controlsBlocked || !contextApplies('canEnroll')
      || !selectedProvider || !operation || operation.purpose === 'revoke' || evidence) return;
    requestPending.current = true;
    setBusy(true);
    setActionError('');
    const action = beginMutation();
    const isCurrent = () => action.isCurrent() && contextApplies('canEnroll');
    let navigating = false;
    try {
      const started = await action.run(startIdentityOwnership, scope, {
        purpose: operation.purpose,
        expectedIdentityDigest: operation.source?.identity_digest || null,
        provider: selectedProvider,
      }, { isCurrent });
      if (!isCurrent()) return;
      const destination = identityAuthorizationDestination(started);
      if (!isCurrent()) return;
      window.location.assign(destination);
      navigating = true;
    } catch (error) {
      if (isCurrent() && error?.name !== 'AbortError') {
        setActionError(errorMessage(error, 'Account verification could not be started.'));
      }
    } finally {
      if (!navigating) {
        requestPending.current = false;
        if (isCurrent()) setBusy(false);
      }
    }
  };

  const applyChange = async () => {
    if (requestPending.current || controlsBlocked || !operation || !contextApplies('canManage')) return;
    const revoking = operation.purpose === 'revoke';
    if (revoking ? !operation.source || !isIdentityChangeReason(reason)
      : !canEnroll || !evidence || expired || (evidence.purpose !== 'register' && !isIdentityChangeReason(reason))) return;
    requestPending.current = true;
    setBusy(true);
    setActionError('');
    setSuccess('');
    const action = beginMutation();
    const isCurrent = () => action.isCurrent() && contextApplies(revoking ? 'canManage' : 'canEnroll');
    try {
      const result = revoking
        ? await action.run(revokeIdentityLink, scope, operation.source.identity_digest, reason, { isCurrent })
        : await action.run(applyIdentityOwnership, scope, evidence, providers, reason, { isCurrent });
      if (!isCurrent()) return;
      const changedOwnAccess = currentPrincipalId === member.user_id && result.revoked_identity_digests.length > 0;
      setSuccess(`${revoking ? 'The sign-in identity is revoked.' : 'The verified identity change is saved.'}${changedOwnAccess
        ? ' Your current session may end if it used a retired identity. Sign in again with an active identity to refresh the full list.' : ''}`);
      setEvidence(null);
      setOperation(null);
      setReturnDismissed(true);
      setReason('');
      onChanged?.(result);
      if (changedOwnAccess) {
        // Show the confirmed transaction without turning a subsequent invalid
        // old-login session into an apparent failure of the successful change.
        setSessionRefreshRequired(true);
        setLinks((previous) => {
          const updated = previous.map((link) => result.revoked_identity_digests.includes(link.identity_digest)
            ? { ...link, status: 'revoked', revoked_at: result.link.revoked_at || result.link.created_at } : link);
          const other = updated.filter((link) => link.identity_digest !== result.link.identity_digest);
          return [...other, result.link].sort((a, b) => a.identity_digest.localeCompare(b.identity_digest));
        });
      } else {
        await loadLinks();
      }
    } catch (error) {
      if (!isCurrent() || error?.name === 'AbortError') return;
      // An uncertain response is not a confirmed failure to commit. Discard the
      // one-use proof locally and reconcile the current links before another change.
      setEvidence(null);
      setOperation(null);
      setReturnDismissed(true);
      setActionError(`${errorMessage(error, 'The identity change was not confirmed.')} Review the current links before starting another change.`);
      await loadLinks();
    } finally {
      requestPending.current = false;
      if (isCurrent()) setBusy(false);
    }
  };

  const needsReason = operation && operation.purpose !== 'register';
  const canApply = !controlsBlocked && Boolean(operation) && (operation.purpose === 'revoke'
    ? canManage && Boolean(operation.source) && isIdentityChangeReason(reason)
    : canEnroll && Boolean(evidence) && !expired && !catalogLoading && !catalogError && Boolean(selectedProvider)
      && (!needsReason || isIdentityChangeReason(reason)));
  return (
    <Dialog open onClose={busy ? undefined : onClose} maxWidth="md" fullWidth aria-labelledby="identity-links-title">
      <DialogTitle id="identity-links-title">Sign-in identities</DialogTitle>
      <DialogContent>
        <Stack spacing={2}>
          <Box>
            <Typography variant="subtitle1">{member.name || member.email || member.user_id}</Typography>
            <Typography variant="body2" color="text.secondary">Member principal: {member.user_id}</Typography>
            <Typography variant="body2" color="text.secondary">Identity changes keep this member, organization membership, and roles.</Typography>
          </Box>
          {ownerProtected && <Alert severity="info">Only an organization owner can change this owner&apos;s sign-in identities.</Alert>}
          {!canManage && !ownerProtected && <Alert severity="info">You can view these identities. Managing them requires team management permission.</Alert>}
          {member.status !== 'active' && <Alert severity="info">This member is {member.status}. Existing identities can be viewed or revoked; enrollment and recovery require an active membership.</Alert>}
          {success && <Alert severity="success">{success}</Alert>}
          {actionError && <Alert severity="error">{actionError}</Alert>}
          {linksError && <Alert severity="error" action={<Button color="inherit" disabled={busy} onClick={() => loadLinks()}>Reload</Button>}>{linksError}</Alert>}
          {(linksLoading || proofLoading) && <LinearProgress aria-label="Loading identity information" />}
          <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
            <Button onClick={() => loadLinks()} disabled={busy || linksLoading || proofLoading || sessionRefreshRequired}>Refresh links</Button>
            {canEnroll && <>
              <Button variant="outlined" disabled={controlsBlocked || Boolean(evidence)} onClick={() => selectOperation('register')}>Add identity</Button>
              <Button color="warning" disabled={controlsBlocked || Boolean(evidence)} onClick={() => selectOperation('recover')}>Recover sign-in access</Button>
            </>}
          </Box>
          {!linksLoading && !linksError && links.length === 0 && <Alert severity="info">This member has no external sign-in identities linked yet.</Alert>}
          {links.length > 0 && <TableContainer>
            <Table size="small" aria-label="Member sign-in identities">
              <TableHead><TableRow><TableCell>Identity</TableCell><TableCell>Status</TableCell><TableCell>Created</TableCell><TableCell align="right">Actions</TableCell></TableRow></TableHead>
              <TableBody>{links.map((link) => <TableRow key={link.identity_digest}>
                <TableCell sx={{ maxWidth: 360, overflowWrap: 'anywhere' }}>
                  <Typography variant="body2">{link.issuer || 'Earlier identity link; issuer details unavailable'}</Typography>
                  <Typography variant="caption" color="text.secondary" sx={{ fontFamily: 'monospace' }}>{link.identity_digest}</Typography>
                </TableCell>
                <TableCell><Chip size="small" color={link.status === 'active' ? 'success' : 'default'} label={link.status} />
                  {link.revoked_at && <Typography variant="caption" display="block">{new Date(link.revoked_at).toLocaleString()}</Typography>}
                </TableCell>
                <TableCell>{new Date(link.created_at).toLocaleString()}</TableCell>
                <TableCell align="right">{link.status === 'active' && canManage && <Stack direction="row" justifyContent="flex-end" spacing={1}>
                  {canEnroll && <Button size="small" disabled={controlsBlocked || Boolean(evidence)} onClick={() => selectOperation('migrate', link)}>Migrate</Button>}
                  <Button size="small" color="error" disabled={controlsBlocked || Boolean(evidence)} onClick={() => selectOperation('revoke', link)}>Revoke</Button>
                </Stack>}</TableCell>
              </TableRow>)}</TableBody>
            </Table>
          </TableContainer>}
          {nextCursor && <Button disabled={linksLoading || busy || proofLoading || sessionRefreshRequired} onClick={() => loadLinks(nextCursor)}>Load more identities</Button>}
          {canEnroll && catalogError && <Alert severity="error" action={<Button color="inherit" disabled={busy} onClick={reloadCatalog}>Retry</Button>}>
            {errorMessage(catalogError, 'Approved sign-in providers could not be loaded.')}
          </Alert>}
          {canEnroll && !catalogLoading && !catalogError && catalog && providers.length === 0 && <Alert severity="info">
            No provider with fresh account verification is approved for this organization&apos;s sign-in application.
          </Alert>}
          {verificationId && !returnDismissed && !canEnroll && <Alert severity="info">The returned verification cannot be applied with this member&apos;s current status or your current permissions.</Alert>}
          {returnedProofPending && canEnroll && !catalogError && <Alert severity="info">Loading the verified account for review. No identity change has been applied.</Alert>}
          {proofError && <Alert severity="error">{proofError}</Alert>}
          {(proofError || (verificationId && !returnDismissed && !evidence && !proofLoading)) && <Button disabled={busy || proofLoading} onClick={cancelOperation}>Dismiss verification return</Button>}
          {operation && <>
            <Divider />
            <Typography variant="h6">{operationLabel(operation.purpose)}</Typography>
            {operation.purpose === 'recover' && <Alert severity="warning">
              Recovery retires every active external identity linked to this member and adds the newly verified account. Existing identities remain revoked and cannot be restored or reassigned. The member&apos;s roles and principal stay the same.
            </Alert>}
            {operation.purpose === 'migrate' && <Alert severity="warning">Migration revokes the selected identity and links the newly verified account to the same member. The old identity remains reserved.</Alert>}
            {operation.purpose === 'revoke' && <Alert severity="warning">This account will no longer sign in through this identity link. The revoked identity cannot be linked again. Other active identities for this member remain available.</Alert>}
            {operation.source && <Box sx={{ overflowWrap: 'anywhere' }}><Typography variant="body2">Selected identity: {operation.source.issuer || 'Earlier identity link'}</Typography><Typography variant="caption">{operation.source.identity_digest}</Typography></Box>}
            {operation.purpose !== 'revoke' && !evidence && <>
              <FormControl fullWidth disabled={busy || catalogLoading || Boolean(catalogError)}>
                <InputLabel id="identity-provider-label">Approved sign-in provider</InputLabel>
                <Select labelId="identity-provider-label" label="Approved sign-in provider" value={providerKey} onChange={(event) => setProviderKey(event.target.value)}>
                  {providers.map((provider) => <MenuItem key={providerRegistrationKey(provider.provider_registration)} value={providerRegistrationKey(provider.provider_registration)}>{provider.display_name} — {provider.issuer}</MenuItem>)}
                </Select>
              </FormControl>
              <Typography variant="body2">Continue to the selected provider to verify control of the account. You will return here to review the verified account before applying any change.</Typography>
              <Button variant="contained" disabled={controlsBlocked || !selectedProvider || catalogLoading || Boolean(catalogError)} onClick={startVerification}>Verify account with provider</Button>
            </>}
            {evidence && <>
              <Alert severity={expired ? 'warning' : 'info'}>{expired ? 'This verification has expired. Cancel and verify the account again.' : 'Account ownership is verified. Review the account and confirm the intended change.'}</Alert>
              <TextField label="Verified issuer" value={evidence.issuer} fullWidth slotProps={{ input: { readOnly: true } }} />
              <TextField label="Verified account subject" value={evidence.subject} fullWidth slotProps={{ input: { readOnly: true } }} />
              <Typography variant="caption">Verification expires {new Date(evidence.expires_at_unix_ms).toLocaleString()}.</Typography>
            </>}
            {needsReason && (operation.purpose === 'revoke' || evidence) && <TextField
              label="Reason for this change" required fullWidth value={reason} disabled={busy}
              onChange={(event) => setReason(event.target.value)} helperText="One line, up to 512 bytes. This reason is recorded in the organization audit history."
              slotProps={{ htmlInput: { maxLength: 512 } }}
            />}
            <Box sx={{ display: 'flex', gap: 1, justifyContent: 'flex-end' }}>
              <Button disabled={busy || proofLoading} onClick={cancelOperation}>Cancel change</Button>
              {(operation.purpose === 'revoke' || evidence) && <Button variant="contained" color={operation.purpose === 'register' ? 'primary' : 'warning'} disabled={!canApply} onClick={applyChange}>
                {busy ? 'Saving…' : `Confirm ${operationLabel(operation.purpose).toLowerCase()}`}
              </Button>}
            </Box>
          </>}
        </Stack>
      </DialogContent>
      <DialogActions><Button disabled={busy} onClick={onClose}>Close</Button></DialogActions>
    </Dialog>
  );
}

export default function IdentityLinksDialog(props) {
  if (!props.open || !props.canView || !props.member) return null;
  const key = JSON.stringify([props.organizationId, props.member.id, props.member.user_id,
    props.currentPrincipalId, props.member.status, props.canView, props.canManage, props.ownerProtected, props.verificationId || null]);
  return <IdentityLinksDialogState key={key} {...props} />;
}
