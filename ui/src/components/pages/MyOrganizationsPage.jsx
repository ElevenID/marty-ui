import { useNotifications } from '../../hooks/useNotifications';
import OrganizationMembershipHub from '../organizations/OrganizationMembershipHub';

export function MyOrganizationsPage() {
  const { showError } = useNotifications();
  return <OrganizationMembershipHub onSwitchError={showError} />;
}

export default MyOrganizationsPage;
