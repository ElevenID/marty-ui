import { useState } from 'react';
import { Alert, Button, CircularProgress, Container, List, Stack, Typography } from '@mui/material';
import { useAuth } from '../hooks/useAuth';
import { startPasskeyEnrollment } from '../services/authApi';
import { pickOfficialReference } from '../utils/officialReferences';
import IdentityProviderDetails from './IdentityProviderDetails';
import MidpointAccess from './MidpointAccess';

function PasskeyEnrollment() {
  const [opening, setOpening] = useState(false);
  const [error, setError] = useState(null);
  async function enroll() {
    setOpening(true);
    setError(null);
    try {
      await startPasskeyEnrollment(window.location.pathname);
    } catch (failure) {
      setError(failure.message);
      setOpening(false);
    }
  }
  return (
    <Stack spacing={1} alignItems="flex-start">
      <Typography>Your sign-in provider will confirm your account before enrollment.</Typography>
      <Button variant="outlined" onClick={enroll} disabled={opening}>
        {opening ? 'Opening passkey setup…' : 'Create a passkey'}
      </Button>
      {error && <Alert severity="error">{error}</Alert>}
    </Stack>
  );
}

export default function ProfilePage() {
  const { user } = useAuth();
  if (!user) return <CircularProgress aria-label="Loading account" />;
  const id = user.user_id || user.sub || user.id || user.subject;
  const name = user.name?.trim() || [user.given_name, user.family_name].map(part => part?.trim()).filter(Boolean).join(' ');
  return (
    <Container maxWidth="md" sx={{ py: 4 }}>
      <Stack spacing={2} key={id || user.email}>
        <Typography variant="h4" component="h1">{name || user.username || user.preferred_username || user.email || 'My account'}</Typography>
        <MidpointAccess>Manage your profile, request access and review assignments in midPoint.</MidpointAccess>
        <Typography variant="h6" component="h2">Marty sign-in</Typography>
        {id && <Typography>Account reference: {pickOfficialReference({ rawId: id, kind: 'account' })}</Typography>}
        {user.applicant_id && <Typography>Applicant reference: {pickOfficialReference({ rawId: user.applicant_id, kind: 'applicant' })}</Typography>}
        <List><IdentityProviderDetails /></List>
        {user.passkey_enrollment_available && <PasskeyEnrollment />}
      </Stack>
    </Container>
  );
}
