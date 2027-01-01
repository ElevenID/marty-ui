import { describe, expect, it } from 'vitest'
import organizationDomainContract from '../../../../contracts/organization-domain-behavior.json'
import {
  DEFAULT_LOGIN_REDIRECT,
  createEnrichedUser,
  getAuthFlags,
  getConsoleEligibleOrganizations,
  membershipHasOrgConsoleAccess,
  normalizeCapabilities,
  resolveInteractiveLoginRedirect,
} from './authSession'

describe('authSession helpers', () => {
  it('discards duplicate tenant IDs before filtering on membership status', () => {
    const active = { id: 'one', membership: { status: 'active', is_owner: true } }
    const other = { ...active, id: 'two' }
    const snapshot = [active, other, { id: 'one', membership: { status: 'inactive' } }]
    expect(getConsoleEligibleOrganizations(snapshot)).toEqual([other])
    expect(createEnrichedUser({ user_id: 'person' }, snapshot, 'one').organizations).toEqual([other])
  })

  it('sends plain login button clicks to the console by default', () => {
    expect(resolveInteractiveLoginRedirect(undefined)).toBe(DEFAULT_LOGIN_REDIRECT)
    expect(resolveInteractiveLoginRedirect({ type: 'click' })).toBe(DEFAULT_LOGIN_REDIRECT)
  })

  it('preserves explicit login redirects for protected and deep-link flows', () => {
    expect(resolveInteractiveLoginRedirect('/developers')).toBe('/developers')
    expect(resolveInteractiveLoginRedirect('/organizations/join?inviteToken=token-1')).toBe('/organizations/join?inviteToken=token-1')
  })

  it('normalizes capabilities from arrays and maps', () => {
    expect(normalizeCapabilities(['apply', 'org:view'])).toEqual({ apply: true, 'org:view': true })
    expect(normalizeCapabilities({ apply: true, 'org:view': false })).toEqual({ apply: true, 'org:view': false })
  })

  const reader = {
    id: 'org-1', name: 'Acme',
    membership: { status: 'active', has_org_console_access: true, permissions: ['compliance-profile:view'] },
  }

  it.each([
    { memberships: null }, { memberships: [] },
    { memberships: [{ ...reader, membership: { ...reader.membership, status: 'deactivated' } }] },
  ])(
    'never restores withdrawn membership from a stored selection, provider claims or a role %#',
    ({ memberships }) => {
      const user = createEnrichedUser({
        user_id: 'owner', roles: ['admin', 'vendor'], organization: { 'org-1': { name: 'Old' } },
        organization_id: 'org-1', organizations: [reader], capabilities: ['org:view', 'org:manage', 'org:issue'],
      }, memberships, 'org-1')
      expect(user.organizations).toEqual([])
      expect(user.organization_id).toBeNull()
      expect(getAuthFlags(user)).toMatchObject({ isVendor: false, isAdministrator: true })
      expect(user.capabilities).toMatchObject({ 'org:view': false, 'org:manage': false, 'org:issue': false })
    },
  )

  it.each([{ organization: { 'org-1': { name: 'Legacy' } } }, { sub: 'direct-subject' }])(
    'selects only live memberships for a narrow reader regardless of provider claims', claims => {
      const user = createEnrichedUser({ ...claims, roles: ['vendor'] }, [{ ...reader, id: 'org-2' }, reader], 'org-1')
      expect(user.organization_id).toBe('org-1')
      expect(user.organizations).toEqual([{ ...reader, id: 'org-2' }, reader])
      expect(user.capabilities).toMatchObject({ apply: true, 'org:view': true, 'org:manage': false, 'org:issue': false })
    },
  )

  it('does not promote a provider admin over an explicit applicant restriction', () => {
    const user = createEnrichedUser({
      roles: ['admin'], capabilities: { 'org:view': false }, organization_id: 'org-1',
    }, [reader], 'org-1')
    expect(user.organization_access_restricted).toBe(true)
    expect(getConsoleEligibleOrganizations(user.organizations)).toEqual([])
    expect(getAuthFlags(user).isVendor).toBe(false)
  })

  it('derives a default applicant organization from memberships when no explicit default is present', () => {
    const rawUser = {
      user_id: 'user-1',
      roles: ['applicant'],
      organization_id: null,
      organization_name: null,
    }

    expect(createEnrichedUser(rawUser, [reader], null)).toMatchObject({
      organization_id: 'org-1',
      organization_name: 'Acme',
      default_organization_id: 'org-1',
      default_organization_name: 'Acme',
    })
  })

  it('preserves an explicit default applicant organization from the auth payload', () => {
    const rawUser = {
      user_id: 'user-1',
      roles: ['applicant'],
      organization_id: 'org-2',
      organization_name: 'Beta',
      default_organization_id: 'org-1',
      default_organization_name: 'Acme',
    }

    expect(createEnrichedUser(
      rawUser,
      [reader, { ...reader, id: 'org-2', name: 'Beta' }],
      'org-2'
    )).toMatchObject({
      organization_id: 'org-2',
      organization_name: 'Beta',
      default_organization_id: 'org-1',
      default_organization_name: 'Acme',
    })
  })

  it('preserves an explicit applicant destination without granting membership', () => {
    const user = createEnrichedUser({ default_organization_id: 'org-1' }, [], 'org-1')
    expect(user.default_organization_id).toBe('org-1')
    expect(user.organization_id).toBeNull()
    expect(user.organizations).toEqual([])
  })

  it.each([
    { reason: 'missing membership', membership: undefined },
    { reason: 'pending request', membership: { ...reader.membership, status: 'pending' } },
    { reason: 'invitation without acceptance', membership: { ...reader.membership, status: 'invited' } },
    { reason: 'deactivated owner', membership: { status: 'deactivated', is_owner: true } },
    { reason: 'missing status', membership: { has_org_console_access: true } },
    { reason: 'untrusted flag types', membership: { status: 'active', has_org_console_access: 'false', is_owner: 1 } },
    { reason: 'denied admin', membership: {
      status: 'active', has_org_console_access: false, roles: [{ name: 'admin' }], permissions: ['team:view'],
    } },
  ])('excludes $reason from console selection', ({ membership }) => {
    expect(getConsoleEligibleOrganizations([{ id: 'org-1', membership }])).toEqual([])
  })

  it('discards a withdrawn selection while preserving an active tenant and its permission scope', () => {
    const old = { ...reader, id: 'old', membership: { status: 'deactivated', is_owner: true } }
    const user = createEnrichedUser({ organization_id: 'old' }, [old, reader], 'old')
    expect(user.organization_id).toBe(reader.id)
    expect(user.organizations).toEqual([reader])
    expect(user.capabilities['org:manage']).toBe(false)
  })

  it('preserves explicitly limited API capabilities for an eligible operator', () => {
    const user = createEnrichedUser({
      roles: ['vendor'], capabilities: { apply: false, 'org:manage': true, 'org:issue': false },
    }, [reader], null)
    expect(user.capabilities).toMatchObject({ apply: false, 'org:view': true, 'org:manage': true, 'org:issue': false })
  })

  it.each(organizationDomainContract.member_cases)(
    'matches native organization membership eligibility for $name',
    ({ roles, has_console_access, is_owner }) => {
      expect(membershipHasOrgConsoleAccess({
        membership: {
          roles: roles.map(({ name }) => ({ name })),
          permissions: roles.flatMap(({ permissions }) => permissions),
          has_org_console_access: has_console_access,
          is_owner,
          status: 'active',
        },
      })).toBe(has_console_access || is_owner)
    },
  )

  it('does not promote the default native applicant membership into organization access', () => {
    const applicant = organizationDomainContract.member_cases.find(({ name }) => name === 'applicant_only')!
    const organizations = [{
      id: 'marty-org',
      name: 'Marty',
      membership: {
        roles: applicant.roles.map(({ name }) => ({ name })),
        permissions: applicant.roles.flatMap(({ permissions }) => permissions),
        has_org_console_access: false,
        status: 'active',
      },
    }]
    const enriched = createEnrichedUser({
      user_id: 'native-applicant',
      roles: ['applicant'],
      organization_id: 'marty-org',
    }, organizations, 'marty-org')

    expect(enriched.organizations).toHaveLength(1)
    expect(enriched.default_organization_id).toBe('marty-org')
    expect(getConsoleEligibleOrganizations(enriched.organizations)).toEqual([])
    expect(getAuthFlags(enriched)).toMatchObject({ isApplicant: true, isVendor: false })
    expect(enriched.capabilities['org:view']).toBe(false)
  })

  it('retains explicit native console access for a custom read-only membership', () => {
    expect(membershipHasOrgConsoleAccess({
      membership: {
        roles: [{ name: 'custom-reader' }],
        permissions: ['organization:view'],
        has_org_console_access: true,
        status: 'active',
      },
    })).toBe(true)
  })

  it('distinguishes missing memberships from an applicant restriction', () => {
    const user = createEnrichedUser({ user_id: 'new-user', roles: ['applicant'] }, [], null)
    expect(user.capabilities['org:view']).toBe(false)
    expect(user.organization_access_restricted).toBe(false)
  })

  it('derives auth flags for the context shell', () => {
    expect(getAuthFlags({ roles: ['vendor'], capabilities: { 'org:view': true } })).toEqual({
      isAdministrator: false,
      isVendor: true,
      isApplicant: true,
      capabilities: { 'org:view': true },
    })
  })

  it('preserves impersonation context from raw user through enrichment', () => {
    const impersonationContext = {
      active: true,
      admin_user_id: 'admin-1',
      admin_username: 'admin',
      admin_email: 'admin@example.com',
      admin_display_name: 'Admin User',
      target_user_id: 'user-1',
      target_email: 'vendor@example.com',
      organization_id: 'org-1',
      organization_name: 'Vendor Org',
      started_at: '2026-04-16T02:00:00.000Z',
      launch_mode: 'new-tab',
    }

    const rawUser = {
      user_id: 'user-1',
      email: 'vendor@example.com',
      roles: ['vendor'],
      organization_id: 'org-1',
      organization_name: 'Vendor Org',
      impersonation: impersonationContext,
    }

    const enriched = createEnrichedUser(rawUser, [{ id: 'org-1', name: 'Vendor Org' }], 'org-1')

    expect(enriched).toMatchObject({
      user_id: 'user-1',
      email: 'vendor@example.com',
      impersonation: impersonationContext,
    })
  })

  it('returns null impersonation when not active', () => {
    const rawUser = {
      user_id: 'user-1',
      email: 'user@example.com',
      roles: ['applicant'],
      impersonation: null,
    }

    const enriched = createEnrichedUser(rawUser, [], null)

    expect(enriched?.impersonation).toBeNull()
  })
})
