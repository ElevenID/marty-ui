import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderWithRouter, screen, waitFor } from '@test/utils';
import FlowAuthenticationPage from '../FlowAuthenticationPage';
import { oidcAuthenticationDefinition } from '../../../../services/applicationFlowBindingsApi';

const mocks = vi.hoisted(() => ({
  scope: { organizationId: 'org-1' as string | null, canView: true, canManage: true },
  listProviders: vi.fn(), getBinding: vi.fn(), listFlows: vi.fn(), save: vi.fn(),
}));
vi.mock('../../../../contexts/ConsoleContext', () => ({ useConsole: () => ({ activeOrgId: mocks.scope.organizationId }) }));
vi.mock('../../../../hooks/usePermissions', () => ({
  usePermissions: () => ({
    isLoading: false,
    can: (resource: string, action: string) => resource === 'flow-definition' && (action === 'view' ? mocks.scope.canView : mocks.scope.canManage),
  }),
}));
vi.mock('../../../../services/applicationFlowBindingsApi', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../../services/applicationFlowBindingsApi')>(),
  listRegisteredOidcProviders: (...args: unknown[]) => mocks.listProviders(...args),
  getApplicationFlowBinding: (...args: unknown[]) => mocks.getBinding(...args),
  listApplicationBindingFlows: (...args: unknown[]) => mocks.listFlows(...args),
  updateApplicationFlowBinding: (...args: unknown[]) => mocks.save(...args),
}));

const registration = { id: 'work', revision: 2, configuration_digest: `sha256:${'b'.repeat(64)}` };
const provider = {
  provider_registration: registration, display_name: 'Work account', adapter: 'keycloak',
  client_id: 'marty-ui', issuer: 'https://id.example.test', qualified_capabilities: ['existing_member_login'],
};
const definition = {
  id: 'flow-1', organization_id: 'org-1', name: 'Member credential', status: 'ACTIVE', version: 3,
  flow_type: 'oid4vp_presentation', approval_strategy: 'AUTO', hooks: {}, presentation_policy_id: 'policy-1', deployment_profile_ids: [],
  resolved_steps: ['create_request', 'wallet_selection', 'presentation_submission', 'verify_presentation'],
};
const binding = {
  organization_id: 'org-1', application_id: 'credential-login',
  definition: { organization_id: 'org-1', definition_id: 'flow-1', version: 3 },
  issuer_did: 'did:web:verifier.example', policy_configuration_digest: `sha256:${'a'.repeat(64)}`,
  account_policy: 'existing_principal_subject', enabled: true, revision: 7,
  updated_at: '2026-11-29T12:00:00Z',
};
const renderPage = () => renderWithRouter(<FlowAuthenticationPage />, { initialEntries: ['/console/org/flows/authentication'] });
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

describe('managed sign-in binding page', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.listProviders.mockResolvedValue({ registry_configured: true, providers: [provider] });
    mocks.scope.organizationId = 'org-1';
    mocks.scope.canView = true;
    mocks.scope.canManage = true;
    mocks.getBinding.mockResolvedValue(null);
    mocks.listFlows.mockResolvedValue([definition]);
    mocks.save.mockImplementation(async (_application, input) => ({
      ...binding, organization_id: input.organization_id,
      definition: { organization_id: input.organization_id, definition_id: input.flow_definition_id, version: input.flow_definition_version },
      issuer_did: input.issuer_did, oidc: input.oidc, enabled: input.enabled, revision: input.expected_revision + 1,
    }));
  });

  it('configures an OIDC application with an organization broker and no verifier DID', async () => {
    const oidcDefinition = { ...oidcAuthenticationDefinition('org-1'), id: 'oidc-1', version: 1, status: 'ACTIVE', hooks: {}, deployment_profile_ids: [] };
    mocks.listFlows.mockResolvedValue([oidcDefinition]);
    const { user } = renderPage();
    await screen.findByRole('button', { name: 'Save and enable binding' });
    await user.click(screen.getByRole('button', { name: 'OIDC sign-in' }));
    await waitFor(() => expect(mocks.getBinding).toHaveBeenLastCalledWith('oidc-login', 'org-1', expect.any(Object)));
    await user.click(await screen.findByRole('combobox', { name: /Approved Flow version/ }));
    await user.click(screen.getByRole('option', { name: 'Organization OIDC sign-in — version 1' }));
    expect(screen.queryByRole('textbox', { name: 'Verifier / issuer DID' })).not.toBeInTheDocument();
    expect(mocks.listProviders).toHaveBeenLastCalledWith('oidc-login', 'org-1', expect.any(Object));
    await user.click(screen.getByRole('combobox', { name: /Registered sign-in provider/ }));
    await user.click(screen.getByRole('option', { name: /Work account.*revision 2/ }));
    const client = screen.getByRole('textbox', { name: 'OIDC client ID' });
    expect(client).toHaveValue('marty-ui');
    expect(client).toHaveAttribute('readonly');
    await user.click(screen.getByRole('combobox', { name: /Keycloak authentication method/ }));
    await user.click(screen.getByRole('option', { name: 'Managed OIDC broker' }));
    await user.type(screen.getByRole('textbox', { name: /Organization identity provider/ }), 'org-other-work');
    expect(screen.getByRole('button', { name: 'Save and enable binding' })).toBeDisabled();
    await user.clear(screen.getByRole('textbox', { name: /Organization identity provider/ }));
    await user.type(screen.getByRole('textbox', { name: /Organization identity provider/ }), 'org-org-1-work');
    await user.click(screen.getByRole('button', { name: 'Save and enable binding' }));
    expect(mocks.save).toHaveBeenCalledWith('oidc-login', expect.objectContaining({
      organization_id: 'org-1', flow_definition_id: 'oidc-1', issuer_did: '',
      oidc: {
        client_id: 'marty-ui', identity_provider: 'org-org-1-work', provider_registration: registration,
        assurance: { schema_version: 1, fresh_authentication: true, native_password_totp: false, maximum_clock_skew_seconds: 30 },
        composition: null,
      },
    }), expect.any(Object));
  });

  it('preserves the saved OIDC configuration when disabling after form edits', async () => {
    const oidcDefinition = { ...oidcAuthenticationDefinition('org-1'), id: 'oidc-1', version: 1, status: 'ACTIVE', hooks: {}, deployment_profile_ids: [] };
    const oidc = { client_id: 'marty-ui', identity_provider: null, provider_registration: registration };
    mocks.getBinding.mockResolvedValue({ ...binding, issuer_did: '', oidc, definition: { ...binding.definition, definition_id: 'oidc-1', version: 1 } });
    mocks.listFlows.mockResolvedValue([oidcDefinition]);
    const { user } = renderPage();
    await user.click(await screen.findByRole('combobox', { name: /Keycloak authentication method/ }));
    await user.click(screen.getByRole('option', { name: 'Managed OIDC broker' }));
    await user.type(screen.getByRole('textbox', { name: /Organization identity provider/ }), 'org-org-1-work');
    await user.click(screen.getByRole('button', { name: 'Disable binding' }));
    expect(mocks.save).toHaveBeenCalledWith('credential-login', expect.objectContaining({ oidc, issuer_did: '', enabled: false, expected_revision: 7 }), expect.any(Object));
  });

  it('requires an explicit approved version and saves it with the current organization and member policy', async () => {
    mocks.listFlows.mockResolvedValue([
      definition, { ...definition, id: 'draft', name: 'Unapproved draft', status: 'DRAFT' },
      { ...definition, id: 'legacy', name: 'Legacy login', flow_type: 'custom', extension: {} },
      { ...definition, id: 'approval', name: 'Manual approval', approval_strategy: 'MANUAL' },
    ]);
    const { user } = renderPage();
    const save = await screen.findByRole('button', { name: 'Save and enable binding' });
    expect(save).toBeDisabled();
    await user.click(screen.getByRole('combobox', { name: /Approved Flow version/ }));
    expect(screen.queryByRole('option', { name: /Unapproved|Legacy|Manual/ })).not.toBeInTheDocument();
    await user.click(screen.getByRole('option', { name: 'Member credential — version 3' }));
    await user.type(screen.getByRole('textbox', { name: 'Verifier / issuer DID' }), 'did:web:verifier.example');
    await user.click(save);
    expect(mocks.save).toHaveBeenCalledWith('credential-login', {
      organization_id: 'org-1', flow_definition_id: 'flow-1', flow_definition_version: 3,
      issuer_did: 'did:web:verifier.example', account_policy: 'existing_principal_subject', enabled: true, expected_revision: 0,
    }, expect.objectContaining({ isCurrent: expect.any(Function) }));
    expect(await screen.findByText('The sign-in binding was saved and enabled.')).toBeInTheDocument();
  });

  it('shows a stale pinned version and disables it using the saved fields even after form edits', async () => {
    mocks.getBinding.mockResolvedValue(binding);
    mocks.listFlows.mockResolvedValue([{ ...definition, version: 4 }]);
    const { user } = renderPage();
    expect(await screen.findByText(/version 3 is pinned, while the current version is 4/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save binding' })).toBeDisabled();
    await user.click(screen.getByRole('combobox', { name: /Approved Flow version/ }));
    await user.click(screen.getByRole('option', { name: 'Member credential — version 4' }));
    await user.clear(screen.getByRole('textbox', { name: 'Verifier / issuer DID' }));
    await user.type(screen.getByRole('textbox', { name: 'Verifier / issuer DID' }), 'did:web:new.example');
    await user.click(screen.getByRole('button', { name: 'Disable binding' }));
    expect(mocks.save).toHaveBeenCalledWith('credential-login', expect.objectContaining({
      flow_definition_id: 'flow-1', flow_definition_version: 3, issuer_did: binding.issuer_did,
      expected_revision: 7, enabled: false,
    }), expect.any(Object));
    expect(await screen.findByText('The sign-in binding was disabled.')).toBeInTheDocument();
  });

  it('allows an explicit version replacement without silently advancing the saved pin', async () => {
    mocks.getBinding.mockResolvedValue(binding);
    mocks.listFlows.mockResolvedValue([{ ...definition, version: 4 }]);
    const { user } = renderPage();
    await screen.findByText(/version 3 is pinned/);
    expect(mocks.save).not.toHaveBeenCalled();
    await user.click(screen.getByRole('combobox', { name: /Approved Flow version/ }));
    await user.click(screen.getByRole('option', { name: 'Member credential — version 4' }));
    await user.click(screen.getByRole('button', { name: 'Save binding' }));
    expect(mocks.save).toHaveBeenCalledWith('credential-login', expect.objectContaining({ flow_definition_version: 4, expected_revision: 7 }), expect.any(Object));
    await screen.findByText('The sign-in binding was saved and enabled.');
    expect(screen.queryByText(/version 3 is pinned/)).not.toBeInTheDocument();
  });

  it('requires a reload after concurrent modification instead of overwriting the newer binding', async () => {
    mocks.getBinding.mockResolvedValue(binding);
    mocks.save.mockRejectedValue(Object.assign(new Error('Changed'), { status: 409 }));
    const { user } = renderPage();
    await user.click(await screen.findByRole('button', { name: 'Save binding' }));
    expect(await screen.findByText(/Reload the latest configuration before saving again/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save binding' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Disable binding' })).toBeDisabled();
    expect(screen.queryByText('The sign-in binding was saved and enabled.')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Reload configuration' }));
    expect(await screen.findByRole('button', { name: 'Save binding' })).toBeEnabled();
    expect(mocks.save).toHaveBeenCalledTimes(1);
  });

  it('does not turn an authorization failure into an empty editable binding', async () => {
    mocks.getBinding.mockRejectedValue(Object.assign(new Error('Access denied'), { status: 403 }));
    renderPage();
    expect(await screen.findByRole('alert')).toHaveTextContent('could not be loaded');
    expect(screen.queryByRole('button', { name: /Save.*binding/ })).not.toBeInTheDocument();
    expect(mocks.save).not.toHaveBeenCalled();
  });

  it('requires an organization and its grants before reading or writing', async () => {
    mocks.scope.organizationId = null;
    const view = renderPage();
    expect(screen.getByText('Select an organization to configure managed sign-in.')).toBeInTheDocument();
    expect(mocks.getBinding).not.toHaveBeenCalled();
    mocks.scope.organizationId = 'org-1';
    mocks.scope.canView = false;
    view.rerender(<FlowAuthenticationPage />);
    expect(screen.getByText(/do not have permission to view/)).toBeInTheDocument();
    expect(mocks.getBinding).not.toHaveBeenCalled();
    mocks.scope.canView = true;
    mocks.scope.canManage = false;
    mocks.getBinding.mockResolvedValue(binding);
    view.rerender(<FlowAuthenticationPage />);
    expect(await screen.findByRole('button', { name: 'Save binding' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Disable binding' })).toBeDisabled();
    expect(mocks.save).not.toHaveBeenCalled();
  });

  it('does not carry a pending save or its success into a different organization', async () => {
    mocks.getBinding.mockResolvedValue(binding);
    const pending = deferred<typeof binding>();
    mocks.save.mockReturnValue(pending.promise);
    const view = renderPage();
    await view.user.click(await screen.findByRole('button', { name: 'Save binding' }));
    expect(screen.getByRole('button', { name: 'Saving…' })).toBeDisabled();
    const options = mocks.save.mock.calls[0][2];
    mocks.scope.organizationId = 'org-2';
    mocks.getBinding.mockResolvedValue(null);
    mocks.listFlows.mockResolvedValue([]);
    view.rerender(<FlowAuthenticationPage />);
    await screen.findByText("No Flow is selected for this application's managed sign-in.");
    expect(options.isCurrent()).toBe(false);
    await act(async () => { pending.resolve({ ...binding, revision: 8 }); await pending.promise; });
    expect(screen.queryByText('The sign-in binding was saved and enabled.')).not.toBeInTheDocument();
    expect(screen.queryByText(binding.issuer_did)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save and enable binding' })).toBeDisabled();
  });

  it('discards a late binding load after the organization changes', async () => {
    const pending = deferred<typeof binding>();
    mocks.getBinding.mockReturnValueOnce(pending.promise);
    const view = renderPage();
    await waitFor(() => expect(mocks.getBinding).toHaveBeenCalledTimes(1));
    mocks.scope.organizationId = 'org-2';
    mocks.getBinding.mockResolvedValue(null);
    mocks.listFlows.mockResolvedValue([]);
    view.rerender(<FlowAuthenticationPage />);
    await screen.findByText("No Flow is selected for this application's managed sign-in.");
    await act(async () => { pending.resolve(binding); await pending.promise; });
    expect(screen.queryByText(binding.issuer_did)).not.toBeInTheDocument();
    expect(screen.getByText('Not configured')).toBeInTheDocument();
  });
});
