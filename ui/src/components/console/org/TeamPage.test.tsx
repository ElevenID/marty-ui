import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderWithRouter, screen, waitFor } from '@test/utils';
import TeamPage from './TeamPage';

const { scope, getMyPermissions } = vi.hoisted(() => ({
  scope: { organizationId: 'org-a', principalId: 'user-a', authenticated: true },
  getMyPermissions: vi.fn(),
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

const link = () => screen.queryByRole('link', { name: 'Open midPoint' });
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}

describe('shared native lifecycle console', () => {
  beforeEach(() => {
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

  it.each(['signed-out', 'no-organization'])('offers no native destination for %s', state => {
    if (state === 'signed-out') scope.authenticated = false;
    else scope.organizationId = '';
    renderWithRouter(<TeamPage />);
    expect(link()).not.toBeInTheDocument();
    expect(getMyPermissions).not.toHaveBeenCalled();
  });
});
