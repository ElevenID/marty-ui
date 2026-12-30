import { useLayoutEffect, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router';
import { Alert, Box, Button, Checkbox, Chip, CircularProgress, FormControlLabel, MenuItem, Paper, Stack, TextField, Typography } from '@mui/material';
import { ResourcePage } from '../../common';
import AuthenticationCompositionDraft from './AuthenticationCompositionDraft';
import { useConsole } from '../../../contexts/ConsoleContext';
import { usePermissions } from '../../../hooks/usePermissions';
import { useAsyncData } from '../../../hooks/useAsyncData';
import { useAsyncActionScope } from '../../../hooks/useAsyncActionScope';
import { useBrowserEntry, useIsCurrentBrowserEntry } from '../../../hooks/useBrowserEntry';
import {
  CREDENTIAL_LOGIN_APPLICATION,
  OIDC_LOGIN_APPLICATION,
  EXISTING_PRINCIPAL_SUBJECT,
  applicationBindingErrorCode,
  getApplicationFlowBinding,
  isApplicationBindingFlow,
  isApplicationId,
  isOidcAuthenticationFlow,
  isOidcAuthenticationCompositionFlow,
  isOidcBinding,
  isVerifierDid,
  listApplicationBindingFlows,
  listRegisteredOidcProviders,
  providerRegistrationKey,
  oidcAuthenticationDefinition,
  updateApplicationFlowBinding,
} from '../../../services/applicationFlowBindingsApi';
import { createFlow } from '../../../services/flowsApi';

const PAGE_PATH = '/console/org/flows/authentication';
const TABS = [
  { label: 'Flow definitions', path: '/console/org/flows/definitions' },
  { label: 'Managed sign-in', path: PAGE_PATH },
  { label: 'Flow instances', path: '/console/org/operate/flow-instances' },
];
const selectionKey = (id, version) => `${id}:${version}`;
const keycloakMethod = (oidc) => oidc?.credential_method ? 'credential' : oidc?.identity_provider ? 'broker' : 'native';

function writeErrorMessage(error) {
  if (error?.status === 409) return 'The binding or Flow changed. Reload the latest configuration before saving again.';
  if (error?.status === 403) return 'You do not have permission to change this sign-in binding.';
  if (applicationBindingErrorCode(error) === 'FLOW.APPLICATION_BINDING_UNSUPPORTED') {
    return 'This Flow requires migration before it can be used for managed sign-in. Its approval, hook, or issuance steps cannot be skipped.';
  }
  if (error?.status === 422 || error?.status === 400) {
    const detail = error?.response?.detail;
    return (typeof detail === 'string' && detail) || error.message || 'The selected Flow or verifier DID could not be validated.';
  }
  return 'The update could not be confirmed. Reload to check the saved binding before trying again.';
}

function BindingEditor({ organizationId, applicationId, initialBinding, definitions, providerCatalog, canManage, canCreate, browserEntry, reload }) {
  const navigate = useNavigate();
  const [binding, setBinding] = useState(initialBinding);
  const [selectedKey, setSelectedKey] = useState(initialBinding
    ? selectionKey(initialBinding.definition.definition_id, initialBinding.definition.version) : '');
  const [issuerDid, setIssuerDid] = useState(initialBinding?.issuer_did || '');
  const [selectedProviderKey, setSelectedProviderKey] = useState(providerRegistrationKey(initialBinding?.oidc?.provider_registration));
  const [identityProvider, setIdentityProvider] = useState(initialBinding?.oidc?.identity_provider || '');
  const [selectedKeycloakMethod, setSelectedKeycloakMethod] = useState(keycloakMethod(initialBinding?.oidc));
  const [credentialMethod, setCredentialMethod] = useState(initialBinding?.oidc?.credential_method || null);
  const [credentialApplicationDraft, setCredentialApplicationDraft] = useState(initialBinding?.oidc?.credential_method?.application_id || CREDENTIAL_LOGIN_APPLICATION);
  const [credentialApplication, setCredentialApplication] = useState(initialBinding?.oidc?.credential_method?.application_id || CREDENTIAL_LOGIN_APPLICATION);
  const [assuranceEnabled, setAssuranceEnabled] = useState(Boolean(initialBinding?.oidc?.assurance));
  const [nativeTotp, setNativeTotp] = useState(initialBinding?.oidc?.assurance?.native_password_totp || false);
  const [clockSkew, setClockSkew] = useState(initialBinding?.oidc?.assurance?.maximum_clock_skew_seconds ?? 30);
  const [selectedCompositionKey, setSelectedCompositionKey] = useState(initialBinding?.oidc?.composition
    ? selectionKey(initialBinding.oidc.composition.flow_definition_id, initialBinding.oidc.composition.flow_definition_version) : '');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [mustReload, setMustReload] = useState(false);
  const startAction = useAsyncActionScope();
  const startCredentialRead = useAsyncActionScope();
  const isCurrentBrowserEntry = useIsCurrentBrowserEntry(browserEntry);
  useLayoutEffect(() => {
    const invalidate = () => { startAction(); startCredentialRead(); };
    window.addEventListener('popstate', invalidate, true);
    return () => window.removeEventListener('popstate', invalidate, true);
  }, [startAction, startCredentialRead]);

  const candidates = definitions.filter(isApplicationBindingFlow);
  const selected = candidates.find((definition) => selectionKey(definition.id, definition.version) === selectedKey);
  const oidcSelected = isOidcAuthenticationFlow(selected) || (!selected && Boolean(binding?.oidc));
  const compositions = definitions.filter(isOidcAuthenticationCompositionFlow);
  const selectedComposition = compositions.find((definition) => selectionKey(definition.id, definition.version) === selectedCompositionKey);
  const selectedProvider = providerCatalog.providers.find((provider) => providerRegistrationKey(provider.provider_registration) === selectedProviderKey);
  const credentialSelected = selectedProvider?.adapter === 'keycloak' && selectedKeycloakMethod === 'credential';
  const { data: credentialBinding, loading: credentialLoading, error: credentialError, reload: reloadCredential } = useAsyncData(async () => {
    if (!credentialSelected || !oidcSelected || credentialApplication === applicationId) return null;
    const action = startCredentialRead();
    const options = { isCurrent: () => action.isCurrent() && isCurrentBrowserEntry() };
    return action.run(getApplicationFlowBinding, credentialApplication, organizationId, options);
  }, [organizationId, applicationId, credentialApplication, credentialSelected, oidcSelected, selectedProviderKey, isCurrentBrowserEntry]);
  const credentialDefinition = credentialBinding && definitions.find((definition) => definition.id === credentialBinding.definition.definition_id
    && definition.version === credentialBinding.definition.version);
  const credentialCandidateEligible = credentialSelected && !credentialLoading && !credentialError
    && credentialApplication !== applicationId
    && credentialBinding?.application_id === credentialApplication && credentialBinding.organization_id === organizationId
    && credentialBinding?.enabled && !credentialBinding.oidc
    && credentialDefinition?.organization_id === organizationId
    && credentialDefinition.flow_type === 'oid4vp_presentation' && isApplicationBindingFlow(credentialDefinition);
  const credentialCandidateValid = credentialCandidateEligible && credentialApplicationDraft === credentialApplication;
  const credentialPinCurrent = credentialCandidateValid && credentialMethod?.application_id === credentialBinding.application_id
    && credentialMethod.binding_revision === credentialBinding.revision;
  const providerConfiguration = selectedProvider ? {
    client_id: selectedProvider.client_id,
    identity_provider: selectedProvider.adapter === 'keycloak' && selectedKeycloakMethod === 'broker' ? identityProvider.trim() || null : null,
    ...(credentialSelected && credentialMethod ? { credential_method: credentialMethod } : {}),
    ...(selectedProvider.external_issuer ? { external_issuer: selectedProvider.external_issuer } : {}),
    provider_registration: selectedProvider.provider_registration,
    ...(assuranceEnabled ? { assurance: {
      schema_version: 1, fresh_authentication: true,
      native_password_totp: nativeTotp, maximum_clock_skew_seconds: clockSkew,
    } } : {}),
  } : (!providerCatalog.registry_configured ? binding?.oidc : null);
  const oidc = providerConfiguration ? {
    ...providerConfiguration,
    composition: selectedComposition ? {
      flow_definition_id: selectedComposition.id, flow_definition_version: selectedComposition.version,
    } : null,
  } : null;
  const configurationValid = oidcSelected ? Boolean(oidc) && isOidcBinding(oidc, organizationId)
    && (!selectedCompositionKey || Boolean(selectedComposition))
    && (!oidc.credential_method || (selectedProvider?.adapter === 'keycloak' && credentialPinCurrent))
    && (!credentialSelected || credentialPinCurrent)
    && (selectedProvider?.adapter !== 'keycloak' || selectedKeycloakMethod !== 'broker' || Boolean(identityProvider.trim()))
    && (!oidc.assurance?.native_password_totp || selectedProvider?.qualified_capabilities.includes('native_password_totp'))
    : isVerifierDid(issuerDid.trim());
  const providerUnavailable = providerCatalog.registry_configured && Boolean(binding?.oidc) && !selectedProvider;
  const pinned = binding && definitions.find((definition) => definition.id === binding.definition.definition_id);
  const stale = binding && (!pinned || pinned.version !== binding.definition.version || !isApplicationBindingFlow(pinned));
  const savedComposition = binding?.oidc?.composition;
  const pinnedComposition = savedComposition && definitions.find((definition) => definition.id === savedComposition.flow_definition_id);
  const staleComposition = savedComposition && (!isOidcAuthenticationCompositionFlow(pinnedComposition)
    || pinnedComposition.version !== savedComposition.flow_definition_version);
  const savedCredentialMethod = binding?.oidc?.credential_method;
  const staleCredentialMethod = savedCredentialMethod && credentialSelected && !credentialLoading && !credentialError
    && credentialApplication === savedCredentialMethod.application_id
    && (!credentialCandidateEligible || credentialBinding.revision !== savedCredentialMethod.binding_revision);
  const missingOption = selectedKey && !candidates.some((definition) => selectionKey(definition.id, definition.version) === selectedKey);
  const locked = !canManage || saving || mustReload;

  async function save(enabled) {
    if (locked || !isCurrentBrowserEntry() || (enabled && (!selected || !configurationValid))
      || (!enabled && !binding?.enabled)) return;
    const action = startAction();
    const isCurrent = () => action.isCurrent() && isCurrentBrowserEntry();
    setSaving(true);
    setError('');
    setNotice('');
    try {
      // Disabling always preserves the saved selection, including an obsolete pin.
      const result = await action.run(updateApplicationFlowBinding, applicationId, {
        organization_id: organizationId,
        flow_definition_id: enabled ? selected.id : binding.definition.definition_id,
        flow_definition_version: enabled ? selected.version : binding.definition.version,
        issuer_did: enabled ? (oidcSelected ? '' : issuerDid.trim()) : (binding.issuer_did || ''),
        ...((enabled ? oidcSelected : Boolean(binding?.oidc)) ? { oidc: enabled ? oidc : binding.oidc } : {}),
        account_policy: EXISTING_PRINCIPAL_SUBJECT,
        enabled,
        expected_revision: binding?.revision || 0,
      }, { isCurrent });
      if (!isCurrent()) return;
      setBinding(result);
      setSelectedKey(selectionKey(result.definition.definition_id, result.definition.version));
      setIssuerDid(result.issuer_did || '');
      setSelectedProviderKey(providerRegistrationKey(result.oidc?.provider_registration));
      setIdentityProvider(result.oidc?.identity_provider || '');
      setSelectedKeycloakMethod(keycloakMethod(result.oidc));
      setCredentialMethod(result.oidc?.credential_method || null);
      setCredentialApplicationDraft(result.oidc?.credential_method?.application_id || CREDENTIAL_LOGIN_APPLICATION);
      setCredentialApplication(result.oidc?.credential_method?.application_id || CREDENTIAL_LOGIN_APPLICATION);
      setAssuranceEnabled(Boolean(result.oidc?.assurance));
      setNativeTotp(result.oidc?.assurance?.native_password_totp || false);
      setClockSkew(result.oidc?.assurance?.maximum_clock_skew_seconds ?? 30);
      setSelectedCompositionKey(result.oidc?.composition
        ? selectionKey(result.oidc.composition.flow_definition_id, result.oidc.composition.flow_definition_version) : '');
      setNotice(enabled ? 'The sign-in binding was saved and enabled.' : 'The sign-in binding was disabled.');
    } catch (failure) {
      if (!isCurrent() || failure?.name === 'AbortError') return;
      setError(writeErrorMessage(failure));
      setMustReload(![400, 422].includes(failure?.status));
    } finally {
      if (isCurrent()) setSaving(false);
    }
  }

  async function createOidcDraft(definition = oidcAuthenticationDefinition(organizationId)) {
    if (locked || !canCreate || !isCurrentBrowserEntry()) return;
    const action = startAction();
    const isCurrent = () => action.isCurrent() && isCurrentBrowserEntry();
    setSaving(true);
    setError('');
    try {
      const draft = await action.run(createFlow, definition, { isCurrent });
      if (!isCurrent()) return;
      if (!draft?.id || draft.organization_id !== organizationId) throw new Error('The created Flow could not be confirmed. Reload the Flow definitions.');
      navigate(`/console/org/flows/definitions/${encodeURIComponent(draft.id)}`);
    } catch (failure) {
      if (isCurrent() && failure?.name !== 'AbortError') {
        setError(failure?.message || 'The OIDC Flow draft could not be created. Reload the Flow definitions before trying again.');
        setMustReload(true);
      }
    } finally {
      if (isCurrent()) setSaving(false);
    }
  }

  return (
    <Stack spacing={3}>
      {notice && <Alert severity="success">{notice}</Alert>}
      {error && <Alert severity="error">{error}</Alert>}
      {!canManage && <Alert severity="info">You can view this binding. Permission to activate Flows is required to change it.</Alert>}
      <Paper variant="outlined" sx={{ p: 3 }}>
        <Stack direction="row" spacing={2} sx={{ mb: 2, justifyContent: 'space-between', alignItems: 'center' }}>
          <Typography component="h2" variant="h6">Current sign-in binding</Typography>
          <Chip label={binding ? (binding.enabled ? 'Enabled' : 'Disabled') : 'Not configured'} color={binding?.enabled ? 'success' : 'default'} />
        </Stack>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          Application: {applicationId}. Sign-in requires a verified identity linked to an existing active organization member.
          {' '}Sign-in requires an enabled binding for this organization and application.
        </Typography>
        {binding ? (
          <Box component="dl" sx={{ m: 0, '& dt': { fontWeight: 600, mt: 1.5 }, '& dd': { m: 0, overflowWrap: 'anywhere' } }}>
            <Typography component="dt">Pinned Flow</Typography>
            <Typography component="dd"><Link to={`/console/org/flows/definitions/${encodeURIComponent(binding.definition.definition_id)}`}>{pinned?.name || binding.definition.definition_id}</Link></Typography>
            <Typography component="dt">Pinned version</Typography>
            <Typography component="dd">{binding.definition.version}</Typography>
            {binding.oidc ? <>
              <Typography component="dt">OIDC client</Typography>
              <Typography component="dd">{binding.oidc.client_id}</Typography>
              <Typography component="dt">Identity provider</Typography>
              <Typography component="dd">{savedCredentialMethod ? 'Credential presentation through Keycloak' : binding.oidc.external_issuer || binding.oidc.identity_provider || 'Managed local authentication'}</Typography>
              {binding.oidc.provider_registration && <>
                <Typography component="dt">Provider registration</Typography>
                <Typography component="dd">{binding.oidc.provider_registration.id} · revision {binding.oidc.provider_registration.revision}</Typography>
              </>}
              {savedComposition && <>
                <Typography component="dt">Additional sign-in checks</Typography>
                <Typography component="dd"><Link to={`/console/org/flows/definitions/${encodeURIComponent(savedComposition.flow_definition_id)}`}>{pinnedComposition?.name || savedComposition.flow_definition_id}</Link> · version {savedComposition.flow_definition_version}</Typography>
              </>}
              {savedCredentialMethod && <>
                <Typography component="dt">Issuer credential method</Typography>
                <Typography component="dd">{savedCredentialMethod.application_id} · binding revision {savedCredentialMethod.binding_revision}</Typography>
              </>}
            </> : <>
              <Typography component="dt">Verifier / issuer DID</Typography>
              <Typography component="dd">{binding.issuer_did}</Typography>
            </>}
            <Typography component="dt">Binding revision</Typography>
            <Typography component="dd">{binding.revision}</Typography>
          </Box>
        ) : <Typography>No Flow is selected for this application's managed sign-in.</Typography>}
      </Paper>
      {stale && <Alert severity="warning">
        The pinned Flow is unavailable for new sign-ins{pinned && pinned.version !== binding.definition.version ? `: version ${binding.definition.version} is pinned, while the current version is ${pinned.version}` : ' or is no longer an active compatible definition'}.
        {' '}Select and save an approved version explicitly, or disable the binding.
      </Alert>}
      {staleComposition && <Alert severity="warning">The pinned sign-in composition is no longer an active compatible version. Select an approved version explicitly, remove the additional checks, or disable the binding.</Alert>}
      {staleCredentialMethod && <Alert severity="warning">The issuer credential method's saved binding revision is no longer available. Review and explicitly select the current approved revision, or disable this sign-in binding.</Alert>}
      <Paper component="form" variant="outlined" sx={{ p: 3 }} onSubmit={(event) => { event.preventDefault(); save(true); }}>
        <Stack spacing={2.5}>
          <Typography component="h2" variant="h6">Select a sign-in Flow</Typography>
          <Typography variant="body2" color="text.secondary">
            Choose an active credential verification or organization OIDC Flow. Saving pins its approved version.
            {' '}OIDC authenticates with the selected provider and verifies existing membership. Credential verification requires holder binding and a directly disclosed, issuer-signed principal subject.
          </Typography>
          {candidates.length === 0 && <Alert severity="warning">No compatible active sign-in Flows are available. Review and activate a compatible Flow definition first.</Alert>}
          {canCreate && <Box><Button onClick={() => createOidcDraft()} disabled={locked}>Create OIDC Flow draft</Button>
            <Typography variant="body2" color="text.secondary">Review and activate the draft before selecting its version here.</Typography></Box>}
          <TextField
            select fullWidth required label="Approved Flow version" value={selectedKey}
            onChange={(event) => { setSelectedKey(event.target.value); setNotice(''); }} disabled={locked || candidates.length === 0}
            helperText="Each option is an explicit version. A newer version is never selected automatically."
          >
            <MenuItem value="" disabled>Select a Flow version</MenuItem>
            {missingOption && <MenuItem value={selectedKey} disabled>Saved version is unavailable</MenuItem>}
            {candidates.map((definition) => <MenuItem key={definition.id} value={selectionKey(definition.id, definition.version)}>{definition.name || definition.id} — version {definition.version}</MenuItem>)}
          </TextField>
          {oidcSelected ? <>
            <TextField select fullWidth label="Additional sign-in checks" value={selectedCompositionKey} disabled={locked}
              onChange={(event) => { setSelectedCompositionKey(event.target.value); setNotice(''); }}
              helperText="Select a separately approved composition version and a registered provider. Saving keeps the existing OIDC bridge and pins these additional checks."
            >
              <MenuItem value="">No additional composition</MenuItem>
              {selectedCompositionKey && !selectedComposition && <MenuItem value={selectedCompositionKey} disabled>Saved composition version is unavailable</MenuItem>}
              {compositions.map((definition) => <MenuItem key={definition.id} value={selectionKey(definition.id, definition.version)}>{definition.name || definition.id} — version {definition.version}</MenuItem>)}
            </TextField>
            {selectedComposition && <Alert severity="info">
              Required after identity and membership checks: {selectedComposition.extension.steps.slice(2).map((step) => step.action === 'verify_authentication_credential'
                ? `credential verification (${step.config.application_id}, binding revision ${step.config.binding_revision})`
                : `approval by a configured organization member (${step.config.expires_after_seconds} seconds)`).join('; ')}.
            </Alert>}
            {providerCatalog.registry_configured ? <TextField select fullWidth required
              label="Registered sign-in provider" value={selectedProviderKey} disabled={locked}
              onChange={(event) => {
                setSelectedProviderKey(event.target.value); setIdentityProvider('');
                setSelectedKeycloakMethod('native'); setCredentialMethod(null);
                setAssuranceEnabled(true); setNativeTotp(false); setNotice('');
              }}
              helperText="Select a provider registered for this organization and application. Saving pins its reviewed revision."
            >
              <MenuItem value="" disabled>Select a provider</MenuItem>
              {selectedProviderKey && !selectedProvider && <MenuItem value={selectedProviderKey} disabled>Saved provider revision is unavailable</MenuItem>}
              {providerCatalog.providers.map((provider) => <MenuItem key={providerRegistrationKey(provider.provider_registration)} value={providerRegistrationKey(provider.provider_registration)}>
                {provider.display_name} · revision {provider.provider_registration.revision}
              </MenuItem>)}
            </TextField> : <Alert severity="info">Register a sign-in provider for this application to select a new provider. An existing binding can retain its current provider or be disabled.</Alert>}
            {providerUnavailable && <Alert severity="warning">Select an available registered provider revision before enabling this binding. The saved provider is no longer in this application's catalog.</Alert>}
            {oidc && <>
              <TextField fullWidth label="OIDC client ID" value={oidc.client_id} slotProps={{ input: { readOnly: true } }} />
              <TextField fullWidth label="Provider issuer" value={selectedProvider?.issuer || oidc.external_issuer || 'Managed local authentication'} slotProps={{ input: { readOnly: true } }} />
            </>}
            {selectedProvider?.adapter === 'keycloak' && <TextField select fullWidth label="Keycloak authentication method"
              value={selectedKeycloakMethod} disabled={locked} onChange={(event) => {
                setSelectedKeycloakMethod(event.target.value); setIdentityProvider(''); setCredentialMethod(null); setNotice('');
                if (event.target.value === 'credential') setNativeTotp(false);
              }} helperText="The approved binding selects this method for the issuer. Additional application sign-in checks remain separate.">
              <MenuItem value="native">Native authentication</MenuItem>
              <MenuItem value="broker">Managed OIDC broker</MenuItem>
              <MenuItem value="credential">Open Badge / credential presentation</MenuItem>
            </TextField>}
            {selectedProvider?.adapter === 'keycloak' && selectedKeycloakMethod === 'broker' && <TextField fullWidth required label="Organization identity provider" value={identityProvider}
              onChange={(event) => { setIdentityProvider(event.target.value); setNotice(''); }} disabled={locked}
              error={Boolean(identityProvider) && !isOidcBinding({ ...oidc, client_id: oidc?.client_id || 'client' }, organizationId)}
              helperText={`Use the managed broker reference org-${organizationId}-<name>.`}
              slotProps={{ htmlInput: { maxLength: `org-${organizationId}-`.length + 64 } }} />}
            {credentialSelected && <Stack spacing={2}>
              <TextField fullWidth label="Issuer credential application ID" value={credentialApplicationDraft} disabled={locked}
                onChange={(event) => { setCredentialApplicationDraft(event.target.value); setNotice(''); }}
                error={!isApplicationId(credentialApplicationDraft) || credentialApplicationDraft === applicationId}
                slotProps={{ htmlInput: { maxLength: 64 } }}
                helperText="Choose a different credential-verification application in this organization. Its Presentation Policy determines accepted credentials, issuers, holder proof and signed principal claims." />
              <Box><Button disabled={locked || credentialLoading || !isApplicationId(credentialApplicationDraft) || credentialApplicationDraft === applicationId}
                onClick={() => {
                  if (!isCurrentBrowserEntry()) return;
                  setCredentialMethod(null); setNotice('');
                  if (credentialApplicationDraft === credentialApplication) reloadCredential();
                  else setCredentialApplication(credentialApplicationDraft);
                }}>Load credential binding</Button></Box>
              {credentialLoading && <Box role="status"><CircularProgress size={22} aria-label="Loading issuer credential binding" /></Box>}
              {credentialError && <Alert severity="error">The issuer credential binding could not be loaded. {credentialError.message} Reload the binding before selecting its revision.</Alert>}
              {credentialBinding && <Typography variant="body2">
                {credentialBinding.application_id} · binding revision {credentialBinding.revision} · Flow {credentialDefinition?.name || credentialBinding.definition.definition_id} · version {credentialBinding.definition.version}
              </Typography>}
              {!credentialLoading && !credentialError && !credentialCandidateEligible && <Alert severity="warning">
                Load an enabled binding whose pinned version is an active canonical credential verification Flow. Configure the Open Badge Presentation Policy on that Flow before selecting it here.
              </Alert>}
              <Box><Button variant="outlined" disabled={locked || !credentialCandidateValid || credentialPinCurrent}
                onClick={() => {
                  if (!isCurrentBrowserEntry() || !credentialCandidateValid) return;
                  setCredentialMethod({ application_id: credentialBinding.application_id, binding_revision: credentialBinding.revision });
                  setNotice('');
                }}>{credentialPinCurrent ? 'Current revision selected' : 'Use this binding revision'}</Button></Box>
              {credentialMethod && <Typography variant="body2">Selected: {credentialMethod.application_id} · binding revision {credentialMethod.binding_revision}. Save the sign-in binding to apply this selection.</Typography>}
              <Typography variant="body2" color="text.secondary">A verified presentation must identify an existing active organization member and an existing enabled Keycloak account. This method does not create or link accounts by email.</Typography>
            </Stack>}
            {selectedProvider && <>
              <FormControlLabel control={<Checkbox checked={assuranceEnabled} disabled={locked}
                onChange={(event) => { setAssuranceEnabled(event.target.checked); setNotice(''); }} />}
                label="Require fresh authentication for application sign-in" />
              {assuranceEnabled && <>
                <TextField type="number" label="Allowed clock difference (seconds)" value={clockSkew}
                  onChange={(event) => { setClockSkew(Number(event.target.value)); setNotice(''); }} disabled={locked}
                  error={!Number.isInteger(clockSkew) || clockSkew < 0 || clockSkew > 30}
                  slotProps={{ htmlInput: { min: 0, max: 30, step: 1 } }} />
                {!credentialSelected && selectedProvider.qualified_capabilities.includes('native_password_totp') && <FormControlLabel
                  control={<Checkbox checked={nativeTotp} disabled={locked}
                    onChange={(event) => { setNativeTotp(event.target.checked); setNotice(''); }} />}
                  label="Require verified password and authenticator-code proof" />}
              </>}
            </>}
            <Typography variant="body2" color="text.secondary">Provider credentials remain with the deployment. Account links require verified ownership and an existing organization member.</Typography>
          </> : <TextField
            fullWidth required label="Verifier / issuer DID" value={issuerDid}
            onChange={(event) => { setIssuerDid(event.target.value); setNotice(''); }} disabled={locked}
            error={Boolean(issuerDid) && !isVerifierDid(issuerDid.trim())}
            helperText="Use the DID configured for this organization's verification provider."
            slotProps={{ htmlInput: { maxLength: 2048 } }}
          />}
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}>
            <Button type="submit" variant="contained" disabled={locked || !selected || !configurationValid}>
              {saving ? 'Saving…' : binding?.enabled ? 'Save binding' : 'Save and enable binding'}
            </Button>
            {binding?.enabled && <Button color="warning" variant="outlined" onClick={() => save(false)} disabled={locked}>Disable binding</Button>}
            <Button onClick={() => { if (isCurrentBrowserEntry()) reload(); }} disabled={saving}>Reload configuration</Button>
          </Stack>
          <Typography variant="body2" color="text.secondary">
            Disabling prevents new sign-in starts. OIDC completion also rechecks the active binding and membership; credential attempts retain their admitted Flow and its verification checks.
          </Typography>
        </Stack>
      </Paper>
      {canCreate && <AuthenticationCompositionDraft organizationId={organizationId} definitions={definitions}
        browserEntry={browserEntry} disabled={locked} onCreate={createOidcDraft} />}
    </Stack>
  );
}

function BindingContent({ organizationId, applicationId, canManage, canCreate, browserEntry }) {
  const startRead = useAsyncActionScope();
  const isCurrentBrowserEntry = useIsCurrentBrowserEntry(browserEntry);
  useLayoutEffect(() => {
    const invalidate = () => { startRead(); };
    window.addEventListener('popstate', invalidate, true);
    return () => window.removeEventListener('popstate', invalidate, true);
  }, [startRead]);
  const { data, loading, error, reload } = useAsyncData(async () => {
    const action = startRead();
    const options = { isCurrent: () => action.isCurrent() && isCurrentBrowserEntry() };
    const [binding, definitions, providerCatalog] = await action.run(() => Promise.all([
      getApplicationFlowBinding(applicationId, organizationId, options),
      listApplicationBindingFlows(organizationId, options),
      listRegisteredOidcProviders(applicationId, organizationId, options),
    ]));
    return { binding, definitions, providerCatalog };
  }, [organizationId, applicationId, isCurrentBrowserEntry]);
  if (loading) return <Box role="status" sx={{ p: 3 }}><CircularProgress size={24} aria-label="Loading sign-in binding" /></Box>;
  if (error) return <Alert severity="error" action={<Button color="inherit" onClick={reload}>Retry loading</Button>}>
    The sign-in configuration could not be loaded. {error.message || 'Check your organization permissions and try again.'}
  </Alert>;
  if (!data) return null;
  return <BindingEditor organizationId={organizationId} applicationId={applicationId} initialBinding={data.binding} definitions={data.definitions} providerCatalog={data.providerCatalog} canManage={canManage} canCreate={canCreate} browserEntry={browserEntry} reload={reload} />;
}

export default function FlowAuthenticationPage() {
  const { activeOrgId: organizationId } = useConsole();
  const { can, isLoading: permissionsLoading, error: permissionError } = usePermissions();
  const location = useLocation();
  const browserEntry = useBrowserEntry(location);
  const [applicationId, setApplicationId] = useState(CREDENTIAL_LOGIN_APPLICATION);
  const [applicationDraft, setApplicationDraft] = useState(CREDENTIAL_LOGIN_APPLICATION);
  const canView = !permissionsLoading && !permissionError && can('flow-definition', 'view');
  const canManage = canView && can('flow-definition', 'activate');
  const canCreate = canManage && can('flow-definition', 'create');
  return (
    <ResourcePage title="Managed sign-in" description="Bind an approved authentication Flow to an application in the selected organization."
      tabs={TABS} breadcrumbs={[{ label: 'Console', path: '/console' }, { label: 'Flows', path: '/console/org/flows' }, { label: 'Managed sign-in', path: PAGE_PATH }]}>
      {!organizationId ? <Alert severity="info">Select an organization to configure managed sign-in.</Alert>
        : permissionsLoading ? <CircularProgress aria-label="Loading permissions" size={24} />
          : !canView ? <Alert severity="error">{permissionError ? 'Sign-in binding permissions could not be loaded.' : 'You do not have permission to view sign-in Flow bindings.'}</Alert>
            : <Stack spacing={3}>
              <Paper component="form" variant="outlined" sx={{ p: 3 }} onSubmit={(event) => {
                event.preventDefault();
                if (isApplicationId(applicationDraft)) setApplicationId(applicationDraft);
              }}>
                <Stack spacing={2}>
                  <TextField label="Application ID" value={applicationDraft} onChange={(event) => setApplicationDraft(event.target.value)}
                    error={!isApplicationId(applicationDraft)} slotProps={{ htmlInput: { maxLength: 64 } }}
                    helperText="Use the application ID assigned to the registered client. External applications can have their own binding." />
                  <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
                    <Button type="submit" disabled={!isApplicationId(applicationDraft) || applicationDraft === applicationId}>Load application</Button>
                    <Button onClick={() => { setApplicationDraft(OIDC_LOGIN_APPLICATION); setApplicationId(OIDC_LOGIN_APPLICATION); }}>OIDC sign-in</Button>
                    <Button onClick={() => { setApplicationDraft(CREDENTIAL_LOGIN_APPLICATION); setApplicationId(CREDENTIAL_LOGIN_APPLICATION); }}>Credential sign-in</Button>
                  </Stack>
                </Stack>
              </Paper>
              <BindingContent key={JSON.stringify([organizationId, applicationId, location.key, browserEntry.generation, canManage])} organizationId={organizationId} applicationId={applicationId} canManage={canManage} canCreate={canCreate} browserEntry={browserEntry} />
            </Stack>}
    </ResourcePage>
  );
}
