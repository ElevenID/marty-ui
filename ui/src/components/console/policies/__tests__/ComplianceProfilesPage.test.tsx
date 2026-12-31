import { describe, expect, it, vi } from 'vitest'
import { http, HttpResponse } from 'msw'
import { server } from '@test/mocks/server'
import { screen, waitFor } from '@testing-library/react'
import { renderWithRouter } from '@test/utils'

import ComplianceProfilesPage from '../ComplianceProfilesPage'

vi.mock('../../../../hooks/usePermissions', () => ({ usePermissions: () => ({ can: (resource: string, action: string) => resource === 'compliance-profile' && action === 'view', isLoading: false }) }))

const translations: Record<string, string> = {
  'policies.presentationPolicies': 'Presentation Policies',
  'policies.complianceProfiles': 'Compliance Profiles',
  'complianceProfilesPage.title': 'Compliance Profiles',
  'complianceProfilesPage.description': 'Manage compliance profiles.',
  'complianceProfilesPage.resourceName': 'Compliance Profile',
  'complianceProfilesPage.breadcrumbs.console': 'Console',
  'complianceProfilesPage.breadcrumbs.policies': 'Policies',
  'complianceProfilesPage.breadcrumbs.complianceProfiles': 'Compliance Profiles',
  'complianceProfilesPage.tableHeaders.name': 'Name',
  'complianceProfilesPage.tableHeaders.actions': 'Actions',
  'complianceProfilesPage.emptyState': 'No compliance profiles',
}

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, options: Record<string, unknown> = {}) => String(options.defaultValue || translations[key] || key),
  }),
}))

vi.mock('../../../../contexts/ConsoleContext', () => ({
  useConsole: () => ({ activeOrgId: 'org-123' }),
}))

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

    renderWithRouter(<ComplianceProfilesPage />)

    await waitFor(() => expect(requests).toHaveLength(1))
    expect(Object.fromEntries(requests[0].searchParams)).toEqual({ organization_id: 'org-123', limit: '50' })
    expect(screen.queryByRole('link', { name: /Create Compliance Profile/i })).not.toBeInTheDocument()
    expect(await screen.findByText('Enterprise VC Baseline')).toBeInTheDocument()
    expect(screen.getByText('ENTERPRISE_VC')).toBeInTheDocument()
    expect(screen.getByText('SD_JWT_VC')).toBeInTheDocument()
    expect(screen.getByText('OID4VCI_PRE_AUTH')).toBeInTheDocument()
    expect(screen.getByText('Organization')).toBeInTheDocument()
  })
})


it('does not present a foreign organization inventory', async () => {
  server.use(http.get('*/v1/compliance-profiles', () => HttpResponse.json([
    { id: 'foreign', organization_id: 'other', name: 'Foreign profile' },
  ])));
  renderWithRouter(<ComplianceProfilesPage />);
  expect(await screen.findByRole('alert')).toHaveTextContent('outside the selected organization');
  expect(screen.queryByText('Foreign profile')).not.toBeInTheDocument();
});
