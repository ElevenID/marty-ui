import { afterEach, describe, expect, it } from 'vitest';
import { Route, Routes, useLocation, useNavigationType } from 'react-router';
import { renderWithRouter, screen } from '@test/utils';
import InviteAcceptPage from '../InviteAcceptPage';
import MidpointAccess from '../MidpointAccess';

function Destination() {
  const { pathname, search, hash } = useLocation();
  const navigation = useNavigationType();
  return <><output>{navigation}{pathname}{search}{hash}</output><MidpointAccess /></>;
}

function openLink(origin?: string) {
  (window as any).__MARTY_RUNTIME_CONFIG__ = { midpointConsoleOrigin: origin };
  renderWithRouter(
    <Routes>
      <Route path="/invite/accept" element={<InviteAcceptPage />} />
      <Route path="/organizations/discover" element={<Destination />} />
    </Routes>,
    { initialEntries: ['/invite/accept?token=old&token=other&orgId=private&returnTo=https://invalid.test#fragment'] },
  );
}

afterEach(() => { delete (window as any).__MARTY_RUNTIME_CONFIG__; });

describe('legacy invitations', () => {
  it('replaces the entire bookmark without redeeming the token or disclosing the referrer', async () => {
    openLink('https://governance.test');
    expect(await screen.findByRole('status')).toHaveTextContent(/^REPLACE\/organizations\/discover$/);
    const link = screen.getByRole('link', { name: 'Open midPoint' });
    expect(link).toHaveAttribute('href', 'https://governance.test/midpoint/');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it.each([undefined, window.location.origin, 'https://governance.test/?token=x'])(
    'does not fall back to local admission with origin %s', async origin => {
      openLink(origin);
      expect(await screen.findByRole('alert')).toBeVisible();
      expect(screen.queryByRole('link')).toBeNull();
      expect(screen.queryByRole('textbox')).toBeNull();
    },
  );
});
