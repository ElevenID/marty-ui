import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderWithRouter, screen, waitFor } from '@test/utils';
import { http, HttpResponse } from 'msw';
import { server } from '@test/mocks/server';
import MembershipRequestsPage from './MembershipRequestsPage';
import RoleEscalationRequestsPage from './RoleEscalationRequestsPage';

const { scope, getMyPermissions, legacyRequest } = vi.hoisted(() => ({
  scope: { organizationId: 'org-a', principalId: 'user-a', authenticated: true },
  getMyPermissions: vi.fn(),
  legacyRequest: vi.fn(),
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

const nativeUrl = 'https://identity.example.test/midpoint/';
const link = () => screen.queryByRole('link', { name: 'Open midPoint' });
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}

describe.each([
  { Page: MembershipRequestsPage, resource: 'team', other: 'role', path: 'membership-requests' },
  { Page: RoleEscalationRequestsPage, resource: 'role', other: 'team', path: 'role-requests' },
])('$path native review handoff', ({ Page, resource, other, path }) => {
  beforeEach(() => {
    vi.clearAllMocks();
    Object.assign(scope, { organizationId: 'org-a', principalId: 'user-a', authenticated: true });
    getMyPermissions.mockResolvedValue({ permissions: [resource + ':view'], roles: [] });
    (window as any).__MARTY_RUNTIME_CONFIG__ = { midpointConsoleOrigin: 'https://identity.example.test' };
    server.use(
      http.all('*/v1/organizations/:org/members/*', ({ request }) => {
        legacyRequest(request.method, request.url);
        return HttpResponse.json({}, { status: 500 });
      }),
      http.all('*/v1/organizations/:org/members', ({ request }) => {
        legacyRequest(request.method, request.url);
        return HttpResponse.json([], { status: 500 });
      }),
      http.all(/\/api\/roles(?:\/|$)/, ({ request }) => {
        legacyRequest(request.method, request.url);
        return HttpResponse.json({}, { status: 500 });
      }),
    );
  });
  afterEach(() => {
    expect(legacyRequest).not.toHaveBeenCalled();
    delete (window as any).__MARTY_RUNTIME_CONFIG__;
  });

  it('preserves the old bookmark without forwarding parameters or invoking a legacy request', async () => {
    renderWithRouter(<Page />, { initialEntries: ['/console/org/' + path + '?request=private&returnTo=https://evil.example#secret'] });
    expect(await screen.findByRole('link', { name: 'Open midPoint' })).toHaveAttribute('href', nativeUrl);
    expect(getMyPermissions).toHaveBeenCalledWith('org-a');
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /approve|reject/i })).not.toBeInTheDocument();
  });

  it('does not accept the other resource view grant', async () => {
    getMyPermissions.mockResolvedValue({ permissions: [other + ':view'], roles: [] });
    renderWithRouter(<Page />);
    expect(await screen.findByText(/You do not have permission to view/)).toBeInTheDocument();
    expect(link()).not.toBeInTheDocument();
  });

  it.each(['organization', 'account'])('withdraws the link immediately during an %s change', async changed => {
    const view = renderWithRouter(<Page />);
    await screen.findByRole('link', { name: 'Open midPoint' });
    const permissions = deferred<{ permissions: string[]; roles: unknown[] }>();
    getMyPermissions.mockReturnValueOnce(permissions.promise);
    if (changed === 'organization') scope.organizationId = 'org-b';
    else scope.principalId = 'user-b';
    view.rerender(<Page />);
    expect(link()).not.toBeInTheDocument();
    await waitFor(() => expect(getMyPermissions).toHaveBeenCalledTimes(2));
    await act(async () => permissions.resolve({ permissions: [], roles: [] }));
    expect(await screen.findByText(/You do not have permission to view/)).toBeInTheDocument();
    expect(link()).not.toBeInTheDocument();
  });

  it.each(['signed-out', 'no-organization'])('offers no native destination for %s', state => {
    if (state === 'signed-out') scope.authenticated = false;
    else scope.organizationId = '';
    renderWithRouter(<Page />);
    expect(link()).not.toBeInTheDocument();
    expect(getMyPermissions).not.toHaveBeenCalled();
  });
});
