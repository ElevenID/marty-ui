import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderWithRouter, screen } from '@test/utils';
import { startPasskeyEnrollment } from '../../services/authApi';
import ProfilePage from '../ProfilePage';

const { account } = vi.hoisted(() => ({
  account: { user_id: 'local-account', name: 'Signed in', passkey_enrollment_available: false },
}));
vi.mock('../../hooks/useAuth', () => ({ useAuth: () => ({ user: account }) }));
vi.mock('../../services/authApi', () => ({ startPasskeyEnrollment: vi.fn() }));
vi.mock('../IdentityProviderDetails', () => ({ default: () => <li>Configured provider</li> }));

afterEach(() => {
  vi.resetAllMocks();
  account.passkey_enrollment_available = false;
  delete (window as any).__MARTY_RUNTIME_CONFIG__;
});

describe('ProfilePage', () => {
  it('offers native self-service independently from provider-backed enrollment', () => {
    (window as any).__MARTY_RUNTIME_CONFIG__ = { midpointConsoleOrigin: 'https://governance.test' };
    renderWithRouter(<ProfilePage />);
    expect(screen.getByRole('link')).toHaveAttribute('href', 'https://governance.test/midpoint/');
    expect(screen.getByText('Configured provider')).toBeVisible();
    expect(screen.queryByRole('button', { name: /passkey/ })).toBeNull();
  });
  it('starts managed enrollment only once and never includes the query string', async () => {
    account.passkey_enrollment_available = true;
    vi.mocked(startPasskeyEnrollment).mockImplementation(() => new Promise(() => {}));
    const { user } = renderWithRouter(<ProfilePage />);
    await user.click(screen.getByRole('button', { name: 'Create a passkey' }));
    expect(screen.getByRole('button', { name: 'Opening passkey setup…' })).toBeDisabled();
    expect(startPasskeyEnrollment).toHaveBeenCalledExactlyOnceWith(window.location.pathname);
  });
  it('allows a retry if enrollment cannot be opened', async () => {
    account.passkey_enrollment_available = true;
    vi.mocked(startPasskeyEnrollment).mockRejectedValueOnce(new Error('Please sign in again'));
    const { user } = renderWithRouter(<ProfilePage />);
    await user.click(screen.getByRole('button', { name: 'Create a passkey' }));
    expect(await screen.findByText('Please sign in again')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Create a passkey' })).toBeEnabled();
  });
});
