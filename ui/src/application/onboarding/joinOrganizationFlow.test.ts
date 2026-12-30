import { describe, expect, it, vi } from 'vitest';

import {
  filterDiscoverableOrganizations,
  getJoinOrganizationErrorText,
  getJoinOrganizationMethodLabel,
  getJoinOrganizationReturnTo,
  resolveJoinByCodeSuccess,
  resolveJoinOrganizationPreviewSelection,
  resolveJoinSelectedOrganizationSuccess,
  shouldRequireJoinOrganizationLogin,
} from './joinOrganizationFlow';

describe('joinOrganizationFlow helpers', () => {
  it('formats join labels, return paths, and login requirements', () => {
    expect(getJoinOrganizationMethodLabel('open')).toBe('Open');
    expect(getJoinOrganizationMethodLabel('')).toBe('Invite only');
    expect(getJoinOrganizationReturnTo({ pathname: '/organizations/join', search: '?orgId=org-1' })).toBe('/organizations/join?orgId=org-1');
    expect(shouldRequireJoinOrganizationLogin({ authLoading: false, isAuthenticated: false })).toBe(true);
    expect(shouldRequireJoinOrganizationLogin({ authLoading: true, isAuthenticated: false })).toBe(false);
  });

  it('filters organizations and resolves selected previews', () => {
    const organizations = [
      { id: 'org-1', name: 'Acme Health', description: 'Issuer' },
      { id: 'org-2', display_name: 'Beta Labs', description: 'Verifier' },
    ];

    expect(filterDiscoverableOrganizations(organizations, 'beta')).toEqual([organizations[1]]);
    expect(resolveJoinOrganizationPreviewSelection(organizations, 'org-1')).toEqual(organizations[0]);
    expect(resolveJoinOrganizationPreviewSelection(organizations, 'missing')).toBeNull();
  });

  it('extracts the API error when the client reports an object', () => {
    const error = { response: { errors: [{ user_message: 'Invite expired' }] } };
    expect(getJoinOrganizationErrorText(error, vi.fn().mockReturnValue('[object Object]'), 'Fallback')).toBe('Invite expired');
  });

  it('maps join success outcomes for code and open join', () => {
    expect(resolveJoinByCodeSuccess({
      organization: { id: 'org-1', name: 'Acme' },
      membership: { status: 'pending' },
    })).toEqual({
      organization: { id: 'org-1', name: 'Acme' },
      successOrgName: 'Acme',
      successState: 'pending',
    });

    expect(resolveJoinSelectedOrganizationSuccess(
      { id: 'org-1', display_name: 'Acme' },
      { membership: { status: 'active' } },
    )).toEqual({
      successOrgName: 'Acme',
      successState: 'joined',
    });

    expect(() => resolveJoinByCodeSuccess({
      organization: { id: 'org-1' }, membership: { status: 'invited' },
    })).toThrow('Unable to confirm membership status');
  });
});
