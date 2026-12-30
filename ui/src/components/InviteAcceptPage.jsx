import { Alert, Button, Container } from '@mui/material';
import { Navigate, useSearchParams } from 'react-router';
import { getInviteAcceptJoinUrl } from '../application/onboarding';
import { useSurfaceNavigate } from '../application/routing/useSurfaceNavigate';

// Older email links enter the same preview and approval flow as new links.
export default function InviteAcceptPage() {
  const [params] = useSearchParams();
  const navigate = useSurfaceNavigate();
  const joinUrl = getInviteAcceptJoinUrl(params);

  if (joinUrl) return <Navigate replace to={joinUrl} />;

  return (
    <Container maxWidth="sm" sx={{ py: 6 }}>
      <Alert severity="error">This invitation link is incomplete. Ask your organization for a new link.</Alert>
      <Button onClick={() => navigate('/')}>Go home</Button>
    </Container>
  );
}
