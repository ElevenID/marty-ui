import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderWithRouter, screen } from '@test/utils';
import TeamPage from './TeamPage';
import { TeamSnapshotPanel } from '../dashboard/TeamSnapshotPanel';

const state = vi.hoisted(() => ({
  activeOrgId: 'org-a' as string | null,
  authenticated: true,
  can: vi.fn(),
  loading: false,
  error: null as Error | null,
  refresh: vi.fn(),
}));

vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ isAuthenticated: state.authenticated }) }));
vi.mock('../../../contexts/ConsoleContext', () => ({ useConsole: () => ({ activeOrgId: state.activeOrgId }) }));
vi.mock('../../../hooks/usePermissions', () => ({ usePermissions: () => ({
  can: state.can, isLoading: state.loading, error: state.error, refresh: state.refresh,
}) }));

describe('TeamPage native console handoff', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    state.activeOrgId = 'org-a';
    state.authenticated = true;
    state.loading = false;
    state.error = null;
    state.can.mockImplementation((resource, action) => resource === 'team' && action === 'view');
    (window as any).__MARTY_RUNTIME_CONFIG__ = { midpointConsoleOrigin: 'https://identity.example.test' };
  });
  afterEach(() => { delete (window as any).__MARTY_RUNTIME_CONFIG__; });

  it('links only to the configured native entrypoint and sends no identity or selected organization', () => {
    renderWithRouter(<TeamPage />, { initialEntries: ['/console/org/team?invite=1&returnTo=https://evil.example'] });
    const link = screen.getByRole('link', { name: 'Open midPoint' });
    expect(link).toHaveAttribute('href', 'https://identity.example.test/midpoint/');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    expect(state.can).toHaveBeenCalledWith('team', 'view');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });
  it.each([false, true])('hides dashboard invitation actions without resolved invite permission (loading=%s)', loading => {
    state.loading = loading;
    state.can.mockReturnValue(loading);
    renderWithRouter(<TeamSnapshotPanel teamData={{ members: [] }} />);
    expect(screen.queryByRole('link', { name: /Invite/i })).not.toBeInTheDocument();
  });
  it('denies missing view permission', () => {
    state.can.mockReturnValue(false);
    renderWithRouter(<TeamPage />);
    expect(screen.getByText(/You do not have permission to view/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Open midPoint' })).not.toBeInTheDocument();
  });
  it('withholds the link while permission transport is unresolved', () => {
    state.loading = true;
    renderWithRouter(<TeamPage />);
    expect(screen.getByRole('progressbar')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Open midPoint' })).not.toBeInTheDocument();
  });
  it.each([null, 'javascript:alert(1)', 'http://identity.example.test', 'https://user:pass@identity.example.test',
    'https://identity.example.test/other', 'https://identity.example.test/?redirect=other',
    'https://identity.example.test/#other'])('fails closed for unavailable or invalid origin %s', origin => {
    (window as any).__MARTY_RUNTIME_CONFIG__ = { midpointConsoleOrigin: origin };
    renderWithRouter(<TeamPage />);
    expect(screen.getByText(/Native organization management is not configured/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Open midPoint' })).not.toBeInTheDocument();
  });
  it('does not hand off a signed out user or someone without a selected organization', () => {
    state.authenticated = false;
    const { rerender } = renderWithRouter(<TeamPage />);
    expect(screen.queryByRole('link', { name: 'Open midPoint' })).not.toBeInTheDocument();
    state.authenticated = true;
    state.activeOrgId = null;
    rerender(<TeamPage />);
    expect(screen.queryByRole('link', { name: 'Open midPoint' })).not.toBeInTheDocument();
  });
});
