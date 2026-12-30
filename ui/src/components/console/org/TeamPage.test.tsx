import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderWithRouter, screen, waitFor } from '@test/utils';
import { useLocation } from 'react-router';
import TeamPage from './TeamPage';

const { scope, getMyPermissions, lookup } = vi.hoisted(() => ({
  scope: { organizationId: 'org-a', principalId: 'user-a', authenticated: true },
  getMyPermissions: vi.fn(), lookup: vi.fn(),
}));
vi.mock('../../../contexts/ConsoleContext', () => ({
  useConsole: () => ({
    activeOrgId: scope.organizationId, memberships: scope.organizationId ? [{ id: scope.organizationId }] : [],
    membershipsLoaded: true, mode: 'org',
  }),
}));
vi.mock('../../../hooks/useAuth', () => ({
  useAuth: () => ({ user: { user_id: scope.principalId }, isAuthenticated: scope.authenticated }),
}));
vi.mock('../../../services/rbacApi', () => ({ getMyPermissions }));

vi.mock('../../../services/identityLinksApi', async importOriginal => ({
  ...await importOriginal<typeof import('../../../services/identityLinksApi')>(), getIdentityMember: lookup,
}));
vi.mock('./IdentityLinksDialog', () => ({
  default: ({ verificationId }: { verificationId: string }) => <output>{verificationId}</output>,
}));

function Location() {
  return <span data-testid="search">{useLocation().search}</span>;
}

const link = () => screen.queryByRole('link', { name: 'Open midPoint' });
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}

describe('shared native lifecycle console', () => {
  beforeEach(() => {
    lookup.mockReset();
    getMyPermissions.mockReset().mockResolvedValue({ permissions: ['team:view'], roles: [] });
    Object.assign(scope, { organizationId: 'org-a', principalId: 'user-a', authenticated: true });
    (window as any).__MARTY_RUNTIME_CONFIG__ = { midpointConsoleOrigin: 'https://identity.example.test' };
  });
  afterEach(() => { delete (window as any).__MARTY_RUNTIME_CONFIG__; });

  it('withholds the destination when the deployment is unconfigured', async () => {
    delete (window as any).__MARTY_RUNTIME_CONFIG__;
    renderWithRouter(<TeamPage />);
    expect(await screen.findByText(/Native organization management is not configured/)).toBeInTheDocument();
    expect(link()).not.toBeInTheDocument();
  });

  it.each(['organization', 'account'])('withdraws the link immediately during an %s change', async changed => {
    const view = renderWithRouter(<TeamPage />);
    await screen.findByRole('link', { name: 'Open midPoint' });
    const permissions = deferred<{ permissions: string[]; roles: unknown[] }>();
    getMyPermissions.mockReturnValueOnce(permissions.promise);
    if (changed === 'organization') scope.organizationId = 'org-b';
    else scope.principalId = 'user-b';
    view.rerender(<TeamPage />);
    expect(link()).not.toBeInTheDocument();
    await waitFor(() => expect(getMyPermissions).toHaveBeenCalledTimes(2));
    await act(async () => permissions.resolve({ permissions: [], roles: [] }));
    expect(await screen.findByText(/You do not have permission to view/)).toBeInTheDocument();
    expect(link()).not.toBeInTheDocument();
  });

  it('strips the verification return and discards a late lookup after an organization switch', async () => {
    const member = '44051cdc-0a86-4eae-a28a-52da05c5fed5';
    const proof = '140c8d81-8f35-4324-924f-bb7754b6fdec';
    const pending = deferred<{ id: string }>();
    lookup.mockReturnValueOnce(pending.promise);
    const page = <><TeamPage /><Location /></>;
    const view = renderWithRouter(page, {
      initialEntries: [`/console/org/team?keep=1&identity_member_id=${member}&identity_verification=${proof}`],
    });
    await waitFor(() => expect(lookup).toHaveBeenCalledWith('org-a', member));
    expect(screen.getByTestId('search').textContent).toBe('?keep=1');
    expect(link()).toHaveAttribute('href', 'https://identity.example.test/midpoint/');
    scope.organizationId = 'org-b';
    view.rerender(<><TeamPage /><Location /></>);
    await screen.findByRole('link', { name: 'Open midPoint' });
    await act(async () => pending.resolve({ id: member }));
    expect(screen.queryByText(proof)).not.toBeInTheDocument();
    expect(lookup).toHaveBeenCalledTimes(1);
  });

  it.each(['signed-out', 'no-organization'])('offers no native destination for %s', state => {
    if (state === 'signed-out') scope.authenticated = false;
    else scope.organizationId = '';
    renderWithRouter(<TeamPage />);
    expect(link()).not.toBeInTheDocument();
    expect(getMyPermissions).not.toHaveBeenCalled();
  });
});
