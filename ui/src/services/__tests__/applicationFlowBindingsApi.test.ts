import { describe, expect, it } from 'vitest';
import { http, HttpResponse } from 'msw';
import { server } from '@test/mocks/server';
import {
  getApplicationFlowBinding,
  isApplicationBindingFlow,
  oidcAuthenticationDefinition,
  listApplicationBindingFlows,
  updateApplicationFlowBinding,
} from '../applicationFlowBindingsApi';

const endpoint = 'http://localhost:8000/v1/flows/application-bindings/credential-login';
const binding = {
  organization_id: 'org-1', application_id: 'credential-login',
  definition: { organization_id: 'org-1', definition_id: 'flow-1', version: 3 },
  issuer_did: 'did:web:verifier.example', policy_configuration_digest: `sha256:${'a'.repeat(64)}`,
  account_policy: 'existing_principal_subject', enabled: true, revision: 1,
  updated_at: '2026-11-29T12:00:00Z',
};
const input = {
  organization_id: 'org-1', flow_definition_id: 'flow-1', flow_definition_version: 3,
  issuer_did: binding.issuer_did, account_policy: binding.account_policy,
  enabled: true, expected_revision: 0,
};
const flow = {
  id: 'flow-1', organization_id: 'org-1', version: 3, name: 'Member credential',
  status: 'ACTIVE', flow_type: 'oid4vp_presentation', approval_strategy: 'AUTO',
  hooks: {}, presentation_policy_id: 'policy-1', deployment_profile_ids: [],
  resolved_steps: ['create_request', 'wallet_selection', 'presentation_submission', 'verify_presentation'],
};

describe('application Flow binding API', () => {
  it('loads the selected organization through the Gateway API path', async () => {
    let organization: string | null = null;
    server.use(http.get(endpoint, ({ request }) => {
      organization = new URL(request.url).searchParams.get('organization_id');
      return HttpResponse.json(binding);
    }));
    await expect(getApplicationFlowBinding('credential-login', ' org-1 ')).resolves.toEqual(binding);
    expect(organization).toBe('org-1');
  });

  it('treats only an explicit missing-binding response as unconfigured', async () => {
    server.use(http.get(endpoint, () => HttpResponse.json({ error: 'FLOW.APPLICATION_BINDING_NOT_FOUND', detail: 'No binding' }, { status: 404 })));
    await expect(getApplicationFlowBinding('credential-login', 'org-1')).resolves.toBeNull();
    server.use(http.get(endpoint, () => HttpResponse.json({ error: 'route_not_found' }, { status: 404 })));
    await expect(getApplicationFlowBinding('credential-login', 'org-1')).rejects.toMatchObject({ status: 404 });
    server.use(http.get(endpoint, () => HttpResponse.json({ error: 'forbidden' }, { status: 403 })));
    await expect(getApplicationFlowBinding('credential-login', 'org-1')).rejects.toMatchObject({ status: 403 });
  });

  it.each([
    { organization_id: 'other-org' },
    { application_id: 'different-application' },
    { definition: { ...binding.definition, organization_id: 'other-org' } },
    { definition: { ...binding.definition, version: 0 } },
    { revision: Number.MAX_SAFE_INTEGER + 1 },
    { account_policy: 'match_by_email' },
    { enabled: 'true' },
    { policy_configuration_digest: 'not-a-digest' },
  ])('rejects a binding with invalid scope or evidence: %j', async (changes) => {
    server.use(http.get(endpoint, () => HttpResponse.json({ ...binding, ...changes })));
    await expect(getApplicationFlowBinding('credential-login', 'org-1')).rejects.toMatchObject({ code: 'MALFORMED_RESPONSE' });
  });

  it('saves the exact immutable selection and optimistic revision', async () => {
    let body: unknown;
    server.use(http.put(endpoint, async ({ request }) => {
      body = await request.json();
      return HttpResponse.json(binding);
    }));
    await expect(updateApplicationFlowBinding('credential-login', input)).resolves.toEqual(binding);
    expect(body).toEqual(input);
  });

  it('saves organization OIDC configuration without a verifier DID or secret fields', async () => {
    const oidc = { client_id: 'marty-ui', identity_provider: 'org-org-1-work' };
    let body: unknown;
    server.use(http.put(endpoint, async ({ request }) => {
      body = await request.json();
      return HttpResponse.json({ ...binding, issuer_did: '', oidc });
    }));
    await expect(updateApplicationFlowBinding('credential-login', { ...input, issuer_did: '', oidc }))
      .resolves.toMatchObject({ oidc });
    expect(body).toEqual({ ...input, issuer_did: '', oidc });
    for (const invalid of [
      { ...oidc, identity_provider: 'org-other-work' }, { ...oidc, client_id: '' },
      { ...oidc, client_id: 'c'.repeat(129) }, { ...oidc, client_id: 'clïent' },
      { ...oidc, identity_provider: 'org-org-1-Work' },
      { ...oidc, identity_provider: `org-org-1-${'p'.repeat(65)}` },
    ]) await expect(updateApplicationFlowBinding('credential-login', { ...input, issuer_did: '', oidc: invalid })).rejects.toThrow();
    await expect(updateApplicationFlowBinding('credential-login', { ...input, oidc })).rejects.toThrow();
  });

  it('preserves an exact external issuer selection and refuses a mixed broker or changed issuer', async () => {
    const oidc = { client_id: 'registered-client', identity_provider: null, external_issuer: 'https://project.supabase.invalid/auth/v1' };
    let body: unknown;
    server.use(http.put(endpoint, async ({ request }) => {
      body = await request.json();
      return HttpResponse.json({ ...binding, issuer_did: '', oidc });
    }));
    const request = { ...input, issuer_did: '', oidc };
    await expect(updateApplicationFlowBinding('credential-login', request)).resolves.toMatchObject({ oidc });
    expect(body).toEqual(request);
    for (const invalid of [
      { ...oidc, external_issuer: 'http://project.supabase.invalid/auth/v1' },
      { ...oidc, external_issuer: 'https://user@project.supabase.invalid/auth/v1' },
      { ...oidc, external_issuer: 'https://project.supabase.invalid/auth/v1#fragment' },
      { ...oidc, identity_provider: 'org-org-1-broker' },
    ]) await expect(updateApplicationFlowBinding('credential-login', { ...request, oidc: invalid })).rejects.toThrow();
    server.use(http.put(endpoint, () => HttpResponse.json({ ...binding, issuer_did: '', oidc: { ...oidc, external_issuer: 'https://foreign.invalid' } })));
    await expect(updateApplicationFlowBinding('credential-login', request)).rejects.toMatchObject({ code: 'MALFORMED_RESPONSE' });
  });

  it('does not confirm a response that changes the bound OIDC client or provider', async () => {
    const oidc = { client_id: 'marty-ui', identity_provider: null };
    for (const changed of [{ ...oidc, client_id: 'other' }, { ...oidc, identity_provider: 'org-org-1-work' }]) {
      server.use(http.put(endpoint, () => HttpResponse.json({ ...binding, issuer_did: '', oidc: changed })));
      await expect(updateApplicationFlowBinding('credential-login', { ...input, issuer_did: '', oidc }))
        .rejects.toMatchObject({ code: 'MALFORMED_RESPONSE' });
    }
  });

  it.each([
    { definition: { ...binding.definition, version: 4 } },
    { revision: 2 },
    { enabled: false },
    { issuer_did: 'did:web:different.example' },
  ])('does not report success when the saved response differs: %j', async (changes) => {
    server.use(http.put(endpoint, () => HttpResponse.json({ ...binding, ...changes })));
    await expect(updateApplicationFlowBinding('credential-login', input)).rejects.toMatchObject({ code: 'MALFORMED_RESPONSE' });
  });

  it('rejects writes without organization, version, member policy, or a usable revision before dispatch', async () => {
    let requests = 0;
    server.use(http.put(endpoint, () => { requests += 1; return HttpResponse.json(binding); }));
    for (const changes of [{ organization_id: '' }, { flow_definition_version: 0 }, { account_policy: 'auto_create' }, { expected_revision: -1 }]) {
      await expect(updateApplicationFlowBinding('credential-login', { ...input, ...changes })).rejects.toThrow();
    }
    await expect(updateApplicationFlowBinding('../internal', input)).rejects.toThrow();
    expect(requests).toBe(0);
  });

  it('loads all catalog pages and rejects foreign or ambiguous definitions', async () => {
    const offsets: string[] = [];
    server.use(http.get('http://localhost:8000/v1/flows/definitions', ({ request }) => {
      const url = new URL(request.url);
      expect(url.searchParams.get('organization_id')).toBe('org-1');
      expect(url.searchParams.get('limit')).toBe('500');
      const offset = url.searchParams.get('offset')!;
      offsets.push(offset);
      return HttpResponse.json(offset === '0'
        ? Array.from({ length: 500 }, (_, i) => ({ ...flow, id: `flow-${i}` }))
        : [{ ...flow, id: 'flow-last' }]);
    }));
    expect(await listApplicationBindingFlows('org-1')).toHaveLength(501);
    expect(offsets).toEqual(['0', '500']);
    for (const response of [[{ ...flow, organization_id: 'other-org' }], [flow, flow]]) {
      server.use(http.get('http://localhost:8000/v1/flows/definitions', () => HttpResponse.json(response)));
      await expect(listApplicationBindingFlows('org-1')).rejects.toMatchObject({ code: 'MALFORMED_RESPONSE' });
    }
  });

  it('stops a paginated continuation when its organization view changes', async () => {
    let current = true;
    let requests = 0;
    server.use(http.get('http://localhost:8000/v1/flows/definitions', () => {
      requests += 1;
      current = false;
      return HttpResponse.json(Array.from({ length: 500 }, (_, i) => ({ ...flow, id: `flow-${i}` })));
    }));
    await expect(listApplicationBindingFlows('org-1', { isCurrent: () => current })).rejects.toMatchObject({ name: 'AbortError' });
    expect(requests).toBe(1);
  });

  it('offers only active canonical verification definitions without omitted work', () => {
    expect(isApplicationBindingFlow(flow)).toBe(true);
    for (const changes of [
      { status: 'DRAFT' }, { flow_type: 'custom' }, { extension: {} }, { approval_strategy: 'MANUAL' },
      { hooks: { after_verify: [] } }, { credential_template_id: 'template-1' },
      { deployment_profile_ids: ['deployment-1'] }, { deployment_profile_id: 'deployment-1' },
      { resolved_steps: [...flow.resolved_steps, 'issue_credential'] }, { presentation_policy_id: '' },
    ]) expect(isApplicationBindingFlow({ ...flow, ...changes })).toBe(false);
  });

  it('offers the complete registered OIDC graph while rejecting draft, cross-purpose, or modified work', () => {
    const definition = { ...oidcAuthenticationDefinition('org-1'), id: 'oidc', version: 1, status: 'ACTIVE', hooks: {}, deployment_profile_ids: [] };
    expect(isApplicationBindingFlow(definition)).toBe(true);
    for (const changes of [
      { status: 'DRAFT' }, { hooks: { after_verify: [] } }, { presentation_policy_id: 'policy' },
      { extension: { ...definition.extension, extension_uri: 'urn:other' } },
      { extension: { ...definition.extension, steps: [definition.extension.steps[0]] } },
      { extension: { ...definition.extension, transitions: [] } },
    ]) expect(isApplicationBindingFlow({ ...definition, ...changes })).toBe(false);
  });
});
