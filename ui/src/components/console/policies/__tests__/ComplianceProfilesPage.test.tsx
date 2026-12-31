import { describe, expect, it, vi } from 'vitest'
import { Route, Routes } from 'react-router'
import { http, HttpResponse } from 'msw'
import { server } from '@test/mocks/server'
import { screen, waitFor } from '@testing-library/react'
import { renderWithRouter } from '@test/utils'

import ComplianceProfilesPage from '../ComplianceProfilesPage'
import { AuthProvider } from '../../../../contexts/AuthContext'
import { ConsoleProvider, useConsole } from '../../../../contexts/ConsoleContext'
import { OrgConsoleRoute } from '../../../ProtectedRoute'
import OrgSetupPage from '../../org/OrgSetupPage'
import AuthCallback from '../../../AuthCallback'

const reader = {
  id: 'org-123',
  membership: { status: 'active', has_org_console_access: true, permissions: ['compliance-profile:view'], roles: [] },
}

const destination = '/console/org/policies/compliance'

function RefreshAccess() {
  const { refreshMemberships } = useConsole()
  return <button onClick={() => refreshMemberships()}>Recheck membership</button>
}

function renderReader() {
  let exchanged = false
  const principal = { user_id: 'reader', roles: ['applicant'] }
  const state = encodeURIComponent(btoa(JSON.stringify({ returnTo: destination })))
  window.localStorage.setItem('activeOrgId', reader.id)
  server.use(
    http.get('*/v1/auth/me', () => HttpResponse.json({ authenticated: exchanged, user: exchanged ? principal : null })),
    http.get('*/v1/auth/callback', () => { exchanged = true; return HttpResponse.json({ ok: true }) }),
    http.get('*/v1/me/preferences', () => HttpResponse.json({ last_view_mode: 'applicant', last_active_org_id: reader.id })),
    http.put('*/v1/me/preferences', async ({ request }) => HttpResponse.json(await request.json() as Record<string, string>)),
    http.get('*/v1/organizations/mine', () => HttpResponse.json([reader])),
  )
  return renderWithRouter(<AuthProvider><ConsoleProvider><RefreshAccess /><Routes>
    <Route path="/console/auth/callback" element={<AuthCallback />} />
    <Route path="/console/org/setup" element={<OrgSetupPage />} />
    <Route path={destination} element={<OrgConsoleRoute><ComplianceProfilesPage /></OrgConsoleRoute>} />
  </Routes></ConsoleProvider></AuthProvider>, {
    initialEntries: [`/console/auth/callback?code=reader-code&state=${state}`],
  })
}

vi.mock('../../../common', () => ({
  ResourcePage: ({ children, title, tabs, actions }: { actions?: React.ReactNode; children: React.ReactNode; title: string; tabs?: Array<{ label: string }> }) => (
    <div>
      <h1>{title}</h1>
      {tabs?.length ? <div data-testid="resource-tabs">{tabs.map((tab) => tab.label).join(',')}</div> : null}
      {actions}
      {children}
    </div>
  ),
}))

describe('ComplianceProfilesPage', () => {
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
