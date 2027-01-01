import { describe, expect, it, vi } from 'vitest'
import { Route, Routes } from 'react-router'
import { http, HttpResponse } from 'msw'
import { server } from '@test/mocks/server'
import { screen, waitFor } from '@testing-library/react'
import { renderWithRouter } from '@test/utils'

import PresentationPoliciesPage from '../PresentationPoliciesPage'
import DeploymentProfilesPage from '../../deploy/DeploymentsPage'
import ComplianceProfilesPage from '../ComplianceProfilesPage'
import CredentialTemplatesPage from '../../templates/CredentialTemplatesPage'
import TrustProfilesPage from '../../trust/TrustProfilesPage'
import { AuthProvider } from '../../../../contexts/AuthContext'
import { ConsoleProvider, useConsole } from '../../../../contexts/ConsoleContext'
import { OrgConsoleRoute } from '../../../ProtectedRoute'
import OrgSetupPage from '../../org/OrgSetupPage'
import AuthCallback from '../../../AuthCallback'

const reader = {
  id: 'org-123',
  membership: { status: 'active', has_org_console_access: true, permissions: ['compliance-profile:view'], roles: [] },
}

const compliance = '/console/org/policies/compliance'
const policies = '/console/org/policies/presentation'
const deployments = '/console/org/deploy/profiles'
const templates = '/console/org/templates/credentials'
const trust = '/console/org/trust/profiles'

function RefreshAccess() {
  const { refreshMemberships } = useConsole()
  return <button onClick={() => refreshMemberships()}>Recheck membership</button>
}

function renderReader(destination = compliance, permissions = reader.membership.permissions) {
  let exchanged = false
  const principal = { user_id: 'reader', roles: ['applicant'] }
  const state = encodeURIComponent(btoa(JSON.stringify({ returnTo: destination })))
  window.localStorage.setItem('activeOrgId', reader.id)
  server.use(
    http.get('*/v1/auth/me', () => HttpResponse.json({ authenticated: exchanged, user: exchanged ? principal : null })),
    http.get('*/v1/auth/callback', () => { exchanged = true; return HttpResponse.json({ ok: true }) }),
    http.get('*/v1/me/preferences', () => HttpResponse.json({ last_view_mode: 'applicant', last_active_org_id: reader.id })),
    http.put('*/v1/me/preferences', async ({ request }) => HttpResponse.json(await request.json() as Record<string, string>)),
    http.get('*/v1/organizations/mine', () => HttpResponse.json([{ ...reader, membership: { ...reader.membership, permissions } }])),
  )
  return renderWithRouter(<AuthProvider><ConsoleProvider><RefreshAccess /><Routes>
    <Route path="/console/auth/callback" element={<AuthCallback />} />
    <Route path="/console/org/setup" element={<OrgSetupPage />} />
    <Route path={compliance} element={<OrgConsoleRoute><ComplianceProfilesPage /></OrgConsoleRoute>} />
    <Route path={policies} element={<OrgConsoleRoute><PresentationPoliciesPage /></OrgConsoleRoute>} />
    <Route path={deployments} element={<OrgConsoleRoute><DeploymentProfilesPage /></OrgConsoleRoute>} />
    <Route path={templates} element={<OrgConsoleRoute><CredentialTemplatesPage /></OrgConsoleRoute>} />
    <Route path={trust} element={<OrgConsoleRoute><TrustProfilesPage /></OrgConsoleRoute>} />
  </Routes></ConsoleProvider></AuthProvider>, {
    initialEntries: [`/console/auth/callback?code=reader-code&state=${state}`],
  })
}

describe('Governed inventories', () => {
  it.each([
    [policies, 'presentation-policy', 'presentation-policies'],
    [deployments, 'deployment-profile', 'deployment-profiles'],
  ])('drops nominated access to %s after withdrawal', async (route, resource, endpoint) => {
    const requests: URL[] = []
    server.use(...['deployment-profiles', 'presentation-policies', 'trust-profiles', 'credential-templates'].map(path =>
      http.get('*/v1/' + path, ({ request }) => {
        requests.push(new URL(request.url))
        return HttpResponse.json([{ id: 'nominee', organization_id: reader.id, name: 'Reviewed inventory', status: 'draft',
          network_mode: 'ONLINE', credential_template_ids: [], presentation_policy_ids: [] }])
      })
    ))
    const { user } = renderReader(route, [resource + ':view'])
    await user.click(await screen.findByRole('button', { name: 'Open Org Console' }))
    expect(await screen.findByText('Reviewed inventory')).toBeInTheDocument()
    expect(requests.map(url => url.pathname)).toEqual(['/v1/' + endpoint])
    expect(requests[0].searchParams.get('organization_id')).toBe(reader.id)
    expect(document.querySelector('a[href*="/new"], a[href$="/edit"], a[href$="/operate/verify"]')).toBeNull()
    expect(screen.queryByRole('button', { name: /build|create|edit|delete/i })).not.toBeInTheDocument()
    server.use(http.get('*/v1/organizations/mine', () => HttpResponse.json([reader])))
    await user.click(screen.getByRole('button', { name: 'Recheck membership' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('do not have permission')
    expect(screen.queryByText('Reviewed inventory')).not.toBeInTheDocument()
    expect(requests).toHaveLength(1)
  })

  it('discards the entire deployment inventory when a later page changes tenant', async () => {
    const offsets: number[] = []
    server.use(http.get('*/v1/deployment-profiles', ({ request }) => {
      const offset = Number(new URL(request.url).searchParams.get('offset'))
      offsets.push(offset)
      return HttpResponse.json(Array.from({ length: offset ? 1 : 100 }, (_, i) => ({
        id: 'profile-' + (offset + i), name: 'Private inventory', organization_id: offset ? 'other' : reader.id,
      })))
    }))
    const { user } = renderReader(deployments, ['deployment-profile:view'])
    await user.click(await screen.findByRole('button', { name: 'Open Org Console' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(/Invalid deployment profile inventory/)
    expect(screen.queryByText('Private inventory')).not.toBeInTheDocument()
    expect(offsets).toEqual([0, 100])
  })

  it('patches only the edited deployment field and reloads the selected tenant', async () => {
    const profile = { id: 'lab', name: 'Original display', organization_id: reader.id, network_mode: 'ONLINE',
      status: 'DRAFT', environment_config: {}, credential_template_ids: ['badge'], presentation_policy_ids: [] }
    const edits: unknown[] = []
    server.use(
      http.get('*/v1/deployment-profiles', () => HttpResponse.json([profile])),
      http.patch('*/v1/deployment-profiles/lab', async ({ request }) => {
        edits.push(await request.json())
        profile.name = 'Confirmed display'
        return HttpResponse.json(profile)
      }),
    )
    const { user } = renderReader(deployments, ['deployment-profile:view', 'deployment-profile:edit'])
    await user.click(await screen.findByRole('button', { name: 'Open Org Console' }))
    await user.click(await screen.findByRole('button', { name: /edit/i }))
    const field = screen.getByDisplayValue('Original display')
    await user.clear(field)
    await user.type(field, 'Proposed display')
    await user.click(screen.getByRole('button', { name: /update/i }))
    expect(await screen.findByText('Confirmed display')).toBeInTheDocument()
    expect(edits).toEqual([{ name: 'Proposed display' }])
  })

  it('withdraws template review while retaining the independent Compliance grant', async () => {
    const requests: URL[] = []
    server.use(http.get('*/v1/credential-templates', ({ request }) => {
      requests.push(new URL(request.url))
      return HttpResponse.json([{ id: 'badge', organization_id: reader.id, name: 'Employee badge', status: 'draft' }])
    }), http.get('*/v1/trust-profiles', ({ request }) => {
      requests.push(new URL(request.url))
      return HttpResponse.json([])
    }))
    const { user } = renderReader(templates, ['compliance-profile:view', 'credential-template:view'])
    await user.click(await screen.findByRole('button', { name: 'Open Org Console' }))
    expect(await screen.findByText('Employee badge')).toBeInTheDocument()
    expect(requests).toHaveLength(1)
    expect(requests[0].searchParams.get('organization_id')).toBe(reader.id)
    expect(document.querySelector('a[href$="/templates/credentials/badge"]')).toBeTruthy()
    expect(document.querySelector('a[href*="/new"], a[href$="/edit"]')).toBeNull()
    expect(screen.queryByRole('button', { name: /build|create/i })).not.toBeInTheDocument()

    server.use(http.get('*/v1/organizations/mine', () => HttpResponse.json([reader])))
    await user.click(screen.getByRole('button', { name: 'Recheck membership' }))
    expect(await screen.findByText(/do not have permission to view credential templates/)).toBeInTheDocument()
    expect(screen.queryByText('Employee badge')).not.toBeInTheDocument()
    expect(requests).toHaveLength(1)
  })

  it('opens Trust with only its view grant and drops the inventory when only Compliance remains', async () => {
    const requests: URL[] = []
    server.use(http.get('*/v1/trust-profiles', ({ request }) => {
      requests.push(new URL(request.url))
      return HttpResponse.json([{ id: 'trust-1', organization_id: reader.id, name: 'Issuer policy', status: 'active' }])
    }))
    const { user } = renderReader(trust, ['trust-profile:view'])
    await user.click(await screen.findByRole('button', { name: 'Open Org Console' }))
    expect(await screen.findByText('Issuer policy')).toBeInTheDocument()
    expect(requests).toHaveLength(1)
    expect(requests[0].searchParams.get('organization_id')).toBe(reader.id)
    expect(screen.getByRole('link', { name: 'View details' })).toHaveAttribute('href', trust + '/trust-1')
    expect(screen.queryByRole('link', { name: 'Edit' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /build|create/i })).not.toBeInTheDocument()

    server.use(http.get('*/v1/organizations/mine', () => HttpResponse.json([reader])))
    await user.click(screen.getByRole('button', { name: 'Recheck membership' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('do not have permission')
    expect(screen.queryByText('Issuer policy')).not.toBeInTheDocument()
    expect(requests).toHaveLength(1)
  })

  it('uses the scoped Gateway inventory for a Compliance Profile Reader without offering writes', async () => {
    const requests: URL[] = []
    server.use(http.get('*/v1/compliance-profiles', ({ request }) => {
      requests.push(new URL(request.url))
      return HttpResponse.json([
        {
          id: 'compliance-1',
          organization_id: 'org-123',
          name: 'Enterprise VC Baseline',
          compliance_code: 'ENTERPRISE_VC',
          credential_format: 'SD_JWT_VC',
          issuance_protocol: 'OID4VCI_PRE_AUTH',
          is_system: false,
          created_at: '2026-07-09T00:00:00Z',
        },
      ])
    }))

    const { user } = renderReader()
    await user.click(await screen.findByRole('button', { name: 'Open Org Console' }))

    await waitFor(() => expect(requests).toHaveLength(1))
    expect(Object.fromEntries(requests[0].searchParams)).toEqual({ organization_id: 'org-123', limit: '50' })
    expect(screen.queryByRole('link', { name: /Create Compliance Profile/i })).not.toBeInTheDocument()
    expect(await screen.findByText('Enterprise VC Baseline')).toBeInTheDocument()
    expect(screen.getByText('ENTERPRISE_VC')).toBeInTheDocument()
    expect(screen.getByText('SD_JWT_VC')).toBeInTheDocument()
    expect(screen.getByText('OID4VCI_PRE_AUTH')).toBeInTheDocument()
    expect(screen.getByText('Organization')).toBeInTheDocument()

    // Stay in the same organization with a different narrow grant.
    server.use(http.get('*/v1/organizations/mine', () => HttpResponse.json([{
      ...reader, membership: { ...reader.membership, permissions: ['audit:view'] },
    }])))
    await user.click(screen.getByRole('button', { name: 'Recheck membership' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('do not have permission')
    expect(screen.queryByText('Enterprise VC Baseline')).not.toBeInTheDocument()
    expect(requests).toHaveLength(1)
  })
})


it('does not present a foreign organization inventory', async () => {
  server.use(http.get('*/v1/compliance-profiles', () => HttpResponse.json([
    { id: 'foreign', organization_id: 'other', name: 'Foreign profile' },
  ])));
  const { user } = renderReader()
  await user.click(await screen.findByRole('button', { name: 'Open Org Console' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('outside the selected organization');
  expect(screen.queryByText('Foreign profile')).not.toBeInTheDocument();
});

it.each([
  { organizations: [] },
  { organizations: [{ ...reader, id: 'other' }] },
  { organizations: [reader, reader] },
  { organizations: [{ ...reader, membership: { ...reader.membership, status: 'deactivated' } }] },
  { organizations: [{ ...reader, membership: { ...reader.membership, permissions: [] } }] },
])('does not fetch inventory on a stale or ambiguous reader grant %#', async ({ organizations }) => {
  const inventory = vi.fn()
  server.use(
    http.get('*/v1/compliance-profiles', () => { inventory(); return HttpResponse.json([]) }),
  )
  const { user } = renderReader()
  const choose = await screen.findByRole('button', { name: 'Open Org Console' })
  server.use(http.get('*/v1/organizations/mine', () => HttpResponse.json(organizations)))
  await user.click(choose)
  expect(await screen.findByRole('alert')).toHaveTextContent('do not have permission')
  expect(inventory).not.toHaveBeenCalled()
})
