import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router';
import { Alert, Button, Stack, TextField, Typography } from '@mui/material';
import { useConsole } from '../../../contexts/ConsoleContext';
import { useAuth } from '../../../hooks/useAuth';
import { getIdentityMember, isIdentityVerificationId } from '../../../services/identityLinksApi';
import IdentityLinksDialog from './IdentityLinksDialog';
import NativeLifecycleConsole from './NativeLifecycleConsole';

function IdentityReview({ organizationId, principalId, can, roles, returned, clearReturn }) {
  const [input, setInput] = useState('');
  const [request, setRequest] = useState(null);
  const [result, setResult] = useState(null);
  const selection = returned || request;
  const current = result?.selection === selection ? result : null;
  const member = current?.member;
  const ownerProtected = member?.is_owner && !roles?.some(role => role.name === 'owner');

  useEffect(() => {
    if (!selection || selection.invalid) return undefined;
    let active = true;
    getIdentityMember(organizationId, selection.memberId).then(
      value => { if (active) setResult({ selection, member: value }); },
      () => { if (active) setResult({ selection, error: 'Check the membership ID and selected organization, then try again.' }); },
    );
    return () => { active = false; };
  }, [organizationId, selection]);

  function reset() {
    clearReturn();
    setRequest(null);
    setResult(null);
  }

  return (
    <Stack spacing={2} sx={{ mt: 4, maxWidth: 520 }}>
      <Typography variant="h6" component="h2">Marty sign-in identities</Typography>
      <Typography>Review provider links for an existing membership. Manage membership and roles in midPoint.</Typography>
      <Stack component="form" spacing={1} onSubmit={event => {
        event.preventDefault();
        reset();
        setRequest({ memberId: input.trim() });
      }}>
        <TextField label="Marty membership ID" required value={input} onChange={event => setInput(event.target.value)} />
        <Button type="submit" disabled={!input.trim()}>Review sign-in identities</Button>
      </Stack>
      {selection?.invalid && <Alert severity="warning">The identity verification return is incomplete or ambiguous.</Alert>}
      {selection && !selection.invalid && !current && <Typography role="status">Checking membership…</Typography>}
      {current?.error && <Alert severity="warning">{current.error}</Alert>}
      {member && <IdentityLinksDialog open canView organizationId={organizationId} member={member}
        currentPrincipalId={principalId} canManage={can('team', 'manage') && !ownerProtected}
        ownerProtected={ownerProtected} verificationId={selection.verificationId || null} onClose={reset} />}
    </Stack>
  );
}

function TeamConsole({ organizationId, principalId }) {
  const [params, setParams] = useSearchParams();
  const [returned, setReturned] = useState(null);
  useEffect(() => {
    const ids = params.getAll('identity_member_id');
    const proofs = params.getAll('identity_verification');
    if (!ids.length && !proofs.length) return;
    const clean = new URLSearchParams(params);
    clean.delete('identity_member_id');
    clean.delete('identity_verification');
    setParams(clean, { replace: true });
    if (!organizationId || !principalId) return;
    setReturned(ids.length === 1 && proofs.length === 1 && isIdentityVerificationId(proofs[0])
      ? { memberId: ids[0], verificationId: proofs[0] } : { invalid: true });
  }, [organizationId, principalId, params, setParams]);

  return (
    <NativeLifecycleConsole resource="team" title="Team">
      {permissions => principalId && <IdentityReview {...permissions} organizationId={organizationId}
        principalId={principalId} returned={returned} clearReturn={() => setReturned(null)} />}
    </NativeLifecycleConsole>
  );
}

export default function TeamPage() {
  const { activeOrgId } = useConsole();
  const { user, isAuthenticated } = useAuth();
  const principal = isAuthenticated && (user?.user_id || user?.sub || user?.id);
  return <TeamConsole key={JSON.stringify([activeOrgId, principal])} organizationId={activeOrgId} principalId={principal} />;
}
