import { Navigate } from 'react-router';

/** A legacy invitation is never evidence for a native assignment. */
export default function InviteAcceptPage() {
  return <Navigate replace to="/organizations/discover" />;
}
