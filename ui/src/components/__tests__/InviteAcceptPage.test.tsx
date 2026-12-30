import { describe, expect, it, vi } from 'vitest';
import { Route, Routes, useLocation, useNavigationType } from 'react-router';
import { renderWithRouter, screen } from '@test/utils';
import { redirectBrowser } from '../../application/routing/appHandoff';
import InviteAcceptPage from '../InviteAcceptPage';

vi.mock('../../application/routing/appHandoff', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../application/routing/appHandoff')>(),
  redirectBrowser: vi.fn(() => true),
}));

function Destination() {
  const { search } = useLocation();
  const navigation = useNavigationType();
  return <div>{navigation}{search}</div>;
}

function openLink(search = '') {
  return renderWithRouter(
    <Routes>
      <Route path="/invite/accept" element={<InviteAcceptPage />} />
      <Route path="/organizations/join" element={<Destination />} />
    </Routes>,
    { initialEntries: [`/invite/accept${search}`] },
  );
}

describe('InviteAcceptPage', () => {
  it('replaces the old link with a preview on the shared join route', async () => {
    openLink('?token=ABCD1234');
    expect(await screen.findByText('REPLACE?inviteToken=ABCD1234')).toBeVisible();
  });

  it('does not pass unrelated destinations or organization keys through', async () => {
    openLink('?token=ABCD1234&orgId=other&returnTo=/console');
    expect(await screen.findByText('REPLACE?inviteToken=ABCD1234')).toBeVisible();
  });

  it('does not choose between conflicting invitation codes', () => {
    openLink('?token=first&token=second');
    expect(screen.getByRole('alert')).toHaveTextContent('incomplete');
  });

  it('offers the website home when the invitation is missing', async () => {
    const { user } = openLink();
    await user.click(screen.getByRole('button', { name: 'Go home' }));
    expect(redirectBrowser).toHaveBeenCalledWith('/', { replace: false });
  });
});
