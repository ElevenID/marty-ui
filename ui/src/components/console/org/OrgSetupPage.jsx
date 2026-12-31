import { Container } from '@mui/material';
import { useLocation, useSearchParams } from 'react-router';
import { safeConsoleNavigationDestination } from '../../../application/routing/safeNavigation';
import OrganizationMembershipHub from '../../organizations/OrganizationMembershipHub';

export function OrgSetupPage() {
  const location = useLocation();
  const [searchParams] = useSearchParams();
  const from = location.state?.from;
  const returnTo = safeConsoleNavigationDestination(searchParams.get('returnTo'))
    || safeConsoleNavigationDestination(from?.pathname ? `${from.pathname}${from.search || ''}${from.hash || ''}` : null);
  return (
    <Container maxWidth="lg" sx={{ py: 4 }}>
      <OrganizationMembershipHub setupDestination={returnTo || '/console/org'} />
    </Container>
  );
}

export default OrgSetupPage;
