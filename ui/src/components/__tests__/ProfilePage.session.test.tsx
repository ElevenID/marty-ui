import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { http, HttpResponse } from 'msw';
import { Outlet, Route, Routes, useLocation } from 'react-router';
import { act, renderWithRouter, screen, waitFor } from '@test/utils';

import { server } from '../../test/mocks/server';
import { AuthProvider } from '../../contexts/AuthContext';
import { ConsoleProvider, useConsole } from '../../contexts/ConsoleContext';
import { useAuth } from '../../hooks/useAuth';
import { usePermissions } from '../../hooks/usePermissions';
import ProfilePage from '../ProfilePage';
import { ApplicantConsoleRoute } from '../ProtectedRoute';

const principal = {
  user_id: 'profile-owner',
  name: 'Profile Owner',
  email: 'owner@example.com',
  roles: ['applicant'],
  capabilities: {},
};

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>(finish => { resolve = finish; });
  return { promise, resolve };
}

function SessionProbe() {
  const auth = useAuth();
  const consoleState = useConsole();
  const permissions = usePermissions();
  const location = useLocation();
  return <>
    <output data-testid="principal">{auth.user?.user_id || 'signed-out'}</output>
    <output data-testid="auth-loading">{String(auth.isLoading)}</output>
    <output data-testid="memberships">{consoleState.memberships.map(org => org.id).join(',')}</output>
    <output data-testid="team-grant">{String(permissions.can('team', 'manage'))}</output>
    <output data-testid="path">{location.pathname}</output>
    <button onClick={() => auth.refreshUser({ background: true }).catch(() => {})}>Read account</button>
    <button onClick={() => auth.refreshUser()}>Refresh identity</button>
    <button onClick={() => auth.logout()}>Sign out</button>
  </>;
}

function ProfileApplication() {
  return <AuthProvider>
    <ConsoleProvider>
      <SessionProbe />
      <Routes>
        <Route path="/console/applicant" element={<ApplicantConsoleRoute redirectTo="/console/login"><Outlet /></ApplicantConsoleRoute>}>
          <Route path="profile" element={<ProfilePage />} />
        </Route>
        <Route path="/console/login" element={<h1>Sign in</h1>} />
      </Routes>
    </ConsoleProvider>
  </AuthProvider>;
}

describe('account readback with the real session providers', () => {
  beforeEach(() => {
    vi.stubEnv('VITE_API_URL', '');
    window.localStorage.clear();
    server.use(
      http.get('*/v1/organizations/mine', () => HttpResponse.json([])),
      http.get('*/v1/me/preferences', () => HttpResponse.json({ last_view_mode: 'applicant', last_active_org_id: null })),
    );
  });
  afterEach(() => { vi.restoreAllMocks(); vi.unstubAllEnvs(); });

  it.each(['401', 'signed-out response'])('clears a known account when session readback confirms %s', async response => {
    let changed = false;
    server.use(
      http.get('*/v1/auth/me', () => {
        if (!changed) return HttpResponse.json({ authenticated: true, user: principal });
        return response === '401'
          ? HttpResponse.json({ detail: 'Session expired' }, { status: 401 })
          : HttpResponse.json({ authenticated: false, user: null });
      }),
    );
    const { user } = renderWithRouter(<ProfileApplication />, { initialEntries: ['/console/applicant/profile'] });
    await screen.findByRole('heading', { name: 'Profile Owner' });
    changed = true;
    await user.click(screen.getByRole('button', { name: 'Read account' }));
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeVisible();
    expect(screen.getByTestId('principal')).toHaveTextContent('signed-out');
    expect(screen.getByTestId('path')).toHaveTextContent('/console/login');
    expect(screen.queryByRole('heading', { name: 'Profile Owner' })).not.toBeInTheDocument();
  });

  it('discards the previous account and console before loading a replacement discovered by background readback', async () => {
    const memberships = deferred();
    const replacement = { ...principal, user_id: 'replacement-owner', name: 'Replacement Owner' };
    const oldOrganization = { id: 'private-old-org', name: 'Old Organization', membership: { status: 'active', roles: [{ name: 'owner' }], has_org_console_access: true } };
    let changed = false;
    let replacementOrganizationsStarted = false;
    server.use(
      http.get('*/v1/auth/me', () => HttpResponse.json({ authenticated: true, user: changed ? replacement : principal })),
      http.get('*/v1/organizations/mine', async () => {
        if (!changed) return HttpResponse.json([oldOrganization]);
        replacementOrganizationsStarted = true;
        await memberships.promise;
        return HttpResponse.json([]);
      }),
    );
    const { user } = renderWithRouter(<ProfileApplication />, { initialEntries: ['/console/applicant/profile'] });
    await waitFor(() => expect(screen.getByTestId('memberships')).toHaveTextContent('private-old-org'));
    await screen.findByRole('heading', { name: 'Profile Owner' });
    changed = true;
    await user.click(screen.getByRole('button', { name: 'Read account' }));
    await waitFor(() => expect(replacementOrganizationsStarted).toBe(true));
    expect(screen.getByTestId('auth-loading')).toHaveTextContent('true');
    expect(screen.getByTestId('memberships')).toBeEmptyDOMElement();
    expect(screen.getByTestId('principal')).not.toHaveTextContent('profile-owner');
    expect(screen.queryByRole('heading', { name: 'Profile Owner' })).not.toBeInTheDocument();
    await act(async () => memberships.resolve());

    expect(await screen.findByRole('heading', { name: 'Replacement Owner' })).toBeVisible();
    expect(screen.getByTestId('principal')).toHaveTextContent('replacement-owner');
    expect(screen.getByTestId('memberships')).toBeEmptyDOMElement();
  });

  it.each(['response', 'network failure'])('ignores an older background %s after a replacement identity wins', async outcome => {
    const oldRead = deferred();
    let reads = 0;
    server.use(
      http.get('*/v1/auth/me', async () => {
        reads += 1;
        if (reads === 1) return HttpResponse.json({ authenticated: true, user: principal });
        if (reads === 2) {
          await oldRead.promise;
          return outcome === 'response' ? HttpResponse.json({ authenticated: true, user: principal }) : HttpResponse.error();
        }
        return HttpResponse.json({ authenticated: true, user: { ...principal, user_id: 'replacement-owner', name: 'Replacement Owner' } });
      }),
    );
    const { user } = renderWithRouter(<ProfileApplication />, { initialEntries: ['/console/applicant/profile'] });
    await screen.findByRole('heading', { name: 'Profile Owner' });
    await user.click(screen.getByRole('button', { name: 'Read account' }));
    await waitFor(() => expect(reads).toBe(2));
    await user.click(screen.getByRole('button', { name: 'Refresh identity' }));
    expect(await screen.findByRole('heading', { name: 'Replacement Owner' })).toBeVisible();
    await act(async () => oldRead.resolve());

    expect(screen.getByTestId('principal')).toHaveTextContent('replacement-owner');
    expect(screen.getByRole('heading', { name: 'Replacement Owner' })).toBeVisible();
    expect(screen.queryByRole('heading', { name: 'Profile Owner' })).not.toBeInTheDocument();
    expect(reads).toBe(3);
  });

  it.each(['roles', 'capabilities', 'impersonation'])('invalidates existing grants before deferred enrichment when same-account %s change', async field => {
    const enrichment = deferred();
    const organization = { id: 'private-org', name: 'Private Organization', membership: { status: 'active', roles: [{ name: 'owner' }], has_org_console_access: true } };
    const previous = { ...principal, roles: ['owner'], capabilities: { 'org:manage': true }, impersonation: null };
    const replacement = {
      ...previous,
      ...(field === 'roles' ? { roles: ['applicant'] } : {}),
      ...(field === 'capabilities' ? { capabilities: { 'org:manage': false } } : {}),
      ...(field === 'impersonation' ? { impersonation: { active: true, admin_user_id: 'another-actor' } } : {}),
    };
    let changed = false;
    let enrichmentStarted = false;
    server.use(
      http.get('*/v1/auth/me', () => HttpResponse.json({ authenticated: true, user: changed ? replacement : previous })),
      http.get('*/v1/organizations/mine', async () => {
        if (changed) {
          enrichmentStarted = true;
          await enrichment.promise;
        }
        return HttpResponse.json([organization]);
      }),
      http.get('*/v1/me/preferences', () => HttpResponse.json({ last_view_mode: 'org', last_active_org_id: organization.id })),
      http.get('*/v1/organizations/private-org/members/me/permissions', () => HttpResponse.json({ permissions: changed ? [] : ['team:manage'], roles: [] })),
    );
    const { user } = renderWithRouter(<ProfileApplication />, { initialEntries: ['/console/applicant/profile'] });
    await waitFor(() => expect(screen.getByTestId('team-grant')).toHaveTextContent('true'));
    await screen.findByRole('heading', { name: 'Profile Owner' });
    changed = true;
    await user.click(screen.getByRole('button', { name: 'Read account' }));
    await waitFor(() => expect(enrichmentStarted).toBe(true));
    expect(screen.getByTestId('auth-loading')).toHaveTextContent('true');
    expect(screen.getByTestId('team-grant')).toHaveTextContent('false');
    expect(screen.getByTestId('memberships')).toBeEmptyDOMElement();
    await act(async () => enrichment.resolve());

    expect(await screen.findByRole('heading', { name: 'Profile Owner' })).toBeVisible();
    expect(screen.getByTestId('principal')).toHaveTextContent('profile-owner');
    expect(screen.getByTestId('team-grant')).toHaveTextContent('false');
  });

  it.each(['changed role', 'removed membership'])('uses one strict identity refresh when readback confirms %s', async change => {
    const strictRead = deferred();
    const organization = { id: 'private-org', name: 'Private Organization', membership: { status: 'active', roles: [{ name: 'owner' }], has_org_console_access: true } };
    const replacementOrganization = { ...organization, membership: { status: 'active', roles: [{ name: 'viewer' }], has_org_console_access: true } };
    let changed = false;
    let reads = 0;
    server.use(
      http.get('*/v1/auth/me', async () => {
        reads += 1;
        if (reads === 3) await strictRead.promise;
        return HttpResponse.json({ authenticated: true, user: principal });
      }),
      http.get('*/v1/organizations/mine', () => HttpResponse.json(!changed
        ? [organization]
        : change === 'removed membership' ? [] : [replacementOrganization])),
      http.get('*/v1/me/preferences', () => HttpResponse.json({ last_view_mode: 'org', last_active_org_id: organization.id })),
      http.get('*/v1/organizations/private-org/members/me/permissions', () => HttpResponse.json({ permissions: changed ? [] : ['team:manage'], roles: [] })),
    );
    const { user } = renderWithRouter(<ProfileApplication />, { initialEntries: ['/console/applicant/profile'] });
    await waitFor(() => expect(screen.getByTestId('team-grant')).toHaveTextContent('true'));
    await screen.findByRole('heading', { name: 'Profile Owner' });
    changed = true;
    await user.click(screen.getByRole('button', { name: 'Read account' }));
    await waitFor(() => expect(reads).toBe(3));
    expect(screen.getByTestId('auth-loading')).toHaveTextContent('true');
    expect(screen.getByTestId('team-grant')).toHaveTextContent('false');
    expect(screen.getByTestId('memberships')).toBeEmptyDOMElement();
    await act(async () => strictRead.resolve());

    expect(await screen.findByRole('heading', { name: 'Profile Owner' })).toBeVisible();
    expect(screen.getByTestId('team-grant')).toHaveTextContent('false');
    expect(reads).toBe(3);
  });

  it.each([
    { status: 401, claimed: false },
    { status: 403, claimed: false },
    { status: 401, claimed: true },
    { status: 403, claimed: true },
    { status: 403, claimed: true, vendor: true },
  ])('withholds old grants on denied enrichment ($status, claimed=$claimed, vendor=$vendor)', async ({ status, claimed, vendor = false }) => {
    const strictRead = deferred();
    const organization = { id: 'private-org', name: 'Private Organization', display_name: 'Private Organization', membership: { status: 'active', roles: [{ name: 'owner' }], has_org_console_access: true } };
    const currentPrincipal = {
      ...principal, roles: vendor ? ['vendor'] : principal.roles,
      organizations: claimed ? [organization] : [],
    };
    let changed = false;
    let reads = 0;
    server.use(
      http.get('*/v1/auth/me', async () => {
        reads += 1;
        if (reads === 3) await strictRead.promise;
        return HttpResponse.json({ authenticated: true, user: currentPrincipal });
      }),
      http.get('*/v1/organizations/mine', () => changed
        ? HttpResponse.json({ detail: 'Organization access denied' }, { status })
        : HttpResponse.json([organization])),
      http.get('*/v1/me/preferences', () => HttpResponse.json({ last_view_mode: 'org', last_active_org_id: organization.id })),
      http.get('*/v1/organizations/private-org/members/me/permissions', () => HttpResponse.json({ permissions: ['team:manage'], roles: [] })),
    );
    const { user, unmount } = renderWithRouter(<ProfileApplication />, { initialEntries: ['/console/applicant/profile'] });
    try {
      await waitFor(() => expect(screen.getByTestId('team-grant')).toHaveTextContent('true'));
      await screen.findByRole('heading', { name: 'Profile Owner' });
      changed = true;
      await user.click(screen.getByRole('button', { name: 'Read account' }));
      await waitFor(() => expect(reads).toBe(3));
      expect(screen.getByTestId('auth-loading')).toHaveTextContent('true');
      expect(screen.getByTestId('memberships')).toBeEmptyDOMElement();
      expect(screen.getByTestId('team-grant')).toHaveTextContent('false');
      expect(screen.queryByRole('heading', { name: 'Profile Owner' })).not.toBeInTheDocument();
      await act(async () => strictRead.resolve());
      if (vendor) {
        expect(await screen.findByText('Organization access denied')).toBeVisible();
        expect(screen.getByRole('button', { name: 'Retry', exact: true })).toBeVisible();
        expect(screen.queryByRole('heading', { name: 'Profile Owner' })).not.toBeInTheDocument();
      } else {
        expect(await screen.findByRole('heading', { name: 'Profile Owner' })).toBeVisible();
      }
      expect(screen.getByTestId('principal')).toHaveTextContent('profile-owner');
      expect(screen.getByTestId('auth-loading')).toHaveTextContent('false');
      expect(screen.getByTestId('memberships')).toBeEmptyDOMElement();
      expect(screen.getByTestId('team-grant')).toHaveTextContent('false');
      expect(reads).toBe(3);
    } finally {
      unmount();
      await act(async () => strictRead.resolve());
    }
  });

  it.each([401, 403])('ignores a late organization %s after a replacement account wins', async status => {
    const oldEnrichment = deferred();
    const organization = { id: 'private-old-org', name: 'Old Organization', membership: { status: 'active', roles: [{ name: 'owner' }], has_org_console_access: true } };
    const replacement = { ...principal, user_id: 'replacement-owner', name: 'Replacement Owner' };
    let changed = false;
    let replaced = false;
    let enrichmentStarted = false;
    let enrichmentResponded = false;
    let reads = 0;
    server.use(
      http.get('*/v1/auth/me', () => {
        reads += 1;
        if (reads >= 3) replaced = true;
        return HttpResponse.json({ authenticated: true, user: replaced ? replacement : principal });
      }),
      http.get('*/v1/organizations/mine', async () => {
        if (replaced) return HttpResponse.json([]);
        if (!changed) return HttpResponse.json([organization]);
        enrichmentStarted = true;
        await oldEnrichment.promise;
        enrichmentResponded = true;
        return HttpResponse.json({ detail: 'Old organization request denied' }, { status });
      }),
      http.get('*/v1/me/preferences', () => HttpResponse.json(replaced
        ? { last_view_mode: 'applicant', last_active_org_id: null }
        : { last_view_mode: 'org', last_active_org_id: organization.id })),
      http.get('*/v1/organizations/private-old-org/members/me/permissions', () => HttpResponse.json({ permissions: ['team:manage'], roles: [] })),
    );
    const { user, unmount } = renderWithRouter(<ProfileApplication />, { initialEntries: ['/console/applicant/profile'] });
    try {
      await waitFor(() => expect(screen.getByTestId('team-grant')).toHaveTextContent('true'));
      await screen.findByRole('heading', { name: 'Profile Owner' });
      changed = true;
      await user.click(screen.getByRole('button', { name: 'Read account' }));
      await waitFor(() => expect(enrichmentStarted).toBe(true));
      await user.click(screen.getByRole('button', { name: 'Refresh identity' }));
      expect(await screen.findByRole('heading', { name: 'Replacement Owner' })).toBeVisible();
      await act(async () => oldEnrichment.resolve());
      await waitFor(() => expect(enrichmentResponded).toBe(true));

      expect(screen.getByTestId('principal')).toHaveTextContent('replacement-owner');
      expect(screen.getByTestId('auth-loading')).toHaveTextContent('false');
      expect(screen.getByTestId('memberships')).toBeEmptyDOMElement();
      expect(screen.getByTestId('team-grant')).toHaveTextContent('false');
      expect(screen.getByRole('heading', { name: 'Replacement Owner' })).toBeVisible();
      expect(reads).toBe(3);
    } finally {
      unmount();
      await act(async () => oldEnrichment.resolve());
    }
  });

  it('ignores readback completed after logout starts without redirecting before the logout form is submitted', async () => {
    const oldRead = deferred();
    const submitted = vi.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(() => {});
    let reads = 0;
    server.use(
      http.get('*/v1/auth/me', async () => {
        reads += 1;
        if (reads === 1) return HttpResponse.json({ authenticated: true, user: principal });
        await oldRead.promise;
        return HttpResponse.json({ authenticated: true, user: { ...principal, user_id: 'late-owner', name: 'Late Owner' } });
      }),
    );
    const { user } = renderWithRouter(<ProfileApplication />, { initialEntries: ['/console/applicant/profile'] });
    await screen.findByRole('heading', { name: 'Profile Owner' });
    await user.click(screen.getByRole('button', { name: 'Read account' }));
    await waitFor(() => expect(reads).toBe(2));
    await user.click(screen.getByRole('button', { name: 'Sign out' }));
    expect(submitted).toHaveBeenCalledTimes(1);
    const form = submitted.mock.instances[0] as HTMLFormElement;
    expect(form.getAttribute('action')).toBe('/v1/auth/logout');
    expect(form.method).toBe('post');
    await act(async () => oldRead.resolve());
    // Navigation is intercepted at form.submit in this test. The provider must
    // not change accounts or trigger a login redirect while logout owns it.
    expect(screen.getByTestId('principal')).toHaveTextContent('profile-owner');
    expect(screen.getByTestId('path')).toHaveTextContent('/console/applicant/profile');
    expect(screen.queryByRole('heading', { name: 'Late Owner' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Refresh identity' }));
    expect(reads).toBe(2);
    form.remove();
  });
});
