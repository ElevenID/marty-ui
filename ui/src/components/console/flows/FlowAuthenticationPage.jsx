import { useLayoutEffect, useState } from 'react';
import { Link, useLocation } from 'react-router';
import { Alert, Box, Button, Chip, CircularProgress, MenuItem, Paper, Stack, TextField, Typography } from '@mui/material';
import { ResourcePage } from '../../common';
import { useConsole } from '../../../contexts/ConsoleContext';
import { usePermissions } from '../../../hooks/usePermissions';
import { useAsyncData } from '../../../hooks/useAsyncData';
import { useAsyncActionScope } from '../../../hooks/useAsyncActionScope';
import { useBrowserEntry, useIsCurrentBrowserEntry } from '../../../hooks/useBrowserEntry';
import {
  CREDENTIAL_LOGIN_APPLICATION,
  EXISTING_PRINCIPAL_SUBJECT,
  applicationBindingErrorCode,
  getApplicationFlowBinding,
  isApplicationBindingFlow,
  isVerifierDid,
  listApplicationBindingFlows,
  updateApplicationFlowBinding,
} from '../../../services/applicationFlowBindingsApi';

const PAGE_PATH = '/console/org/flows/authentication';
const TABS = [
  { label: 'Flow definitions', path: '/console/org/flows/definitions' },
  { label: 'Managed sign-in', path: PAGE_PATH },
  { label: 'Flow instances', path: '/console/org/operate/flow-instances' },
];
const selectionKey = (id, version) => `${id}:${version}`;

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

function BindingEditor({ organizationId, initialBinding, definitions, canManage, browserEntry, reload }) {
  const [binding, setBinding] = useState(initialBinding);
  const [selectedKey, setSelectedKey] = useState(initialBinding
    ? selectionKey(initialBinding.definition.definition_id, initialBinding.definition.version) : '');
  const [issuerDid, setIssuerDid] = useState(initialBinding?.issuer_did || '');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [mustReload, setMustReload] = useState(false);
  const startAction = useAsyncActionScope();
  const isCurrentBrowserEntry = useIsCurrentBrowserEntry(browserEntry);
  useLayoutEffect(() => {
    const invalidate = () => { startAction(); };
    window.addEventListener('popstate', invalidate, true);
    return () => window.removeEventListener('popstate', invalidate, true);
  }, [startAction]);

  const candidates = definitions.filter(isApplicationBindingFlow);
  const selected = candidates.find((definition) => selectionKey(definition.id, definition.version) === selectedKey);
  const pinned = binding && definitions.find((definition) => definition.id === binding.definition.definition_id);
  const stale = binding && (!pinned || pinned.version !== binding.definition.version || !isApplicationBindingFlow(pinned));
  const missingOption = selectedKey && !candidates.some((definition) => selectionKey(definition.id, definition.version) === selectedKey);
  const locked = !canManage || saving || mustReload;

  async function save(enabled) {
    if (locked || !isCurrentBrowserEntry() || (enabled && (!selected || !isVerifierDid(issuerDid.trim())))
      || (!enabled && !binding?.enabled)) return;
    const action = startAction();
    const isCurrent = () => action.isCurrent() && isCurrentBrowserEntry();
    setSaving(true);
    setError('');
    setNotice('');
    try {
      // Disabling always preserves the saved selection, including an obsolete pin.
      const result = await action.run(updateApplicationFlowBinding, CREDENTIAL_LOGIN_APPLICATION, {
        organization_id: organizationId,
        flow_definition_id: enabled ? selected.id : binding.definition.definition_id,
        flow_definition_version: enabled ? selected.version : binding.definition.version,
        issuer_did: enabled ? issuerDid.trim() : binding.issuer_did,
        account_policy: EXISTING_PRINCIPAL_SUBJECT,
        enabled,
        expected_revision: binding?.revision || 0,
      }, { isCurrent });
      if (!isCurrent()) return;
      setBinding(result);
      setSelectedKey(selectionKey(result.definition.definition_id, result.definition.version));
      setIssuerDid(result.issuer_did);
      setNotice(enabled ? 'The sign-in binding was saved and enabled.' : 'The sign-in binding was disabled.');
    } catch (failure) {
      if (!isCurrent() || failure?.name === 'AbortError') return;
      setError(writeErrorMessage(failure));
      setMustReload(![400, 422].includes(failure?.status));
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
        <Stack direction="row" justifyContent="space-between" alignItems="center" spacing={2} sx={{ mb: 2 }}>
          <Typography component="h2" variant="h6">Current sign-in binding</Typography>
          <Chip label={binding ? (binding.enabled ? 'Enabled' : 'Disabled') : 'Not configured'} color={binding?.enabled ? 'success' : 'default'} />
        </Stack>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          Application: {CREDENTIAL_LOGIN_APPLICATION}. The verified credential subject must exactly match an existing active organization member.
          {' '}Credential sign-in requires an enabled binding for the configured organization and application.
        </Typography>
        {binding ? (
          <Box component="dl" sx={{ m: 0, '& dt': { fontWeight: 600, mt: 1.5 }, '& dd': { m: 0, overflowWrap: 'anywhere' } }}>
            <Typography component="dt">Pinned Flow</Typography>
            <Typography component="dd"><Link to={`/console/org/flows/definitions/${encodeURIComponent(binding.definition.definition_id)}`}>{pinned?.name || binding.definition.definition_id}</Link></Typography>
            <Typography component="dt">Pinned version</Typography>
            <Typography component="dd">{binding.definition.version}</Typography>
            <Typography component="dt">Verifier / issuer DID</Typography>
            <Typography component="dd">{binding.issuer_did}</Typography>
            <Typography component="dt">Binding revision</Typography>
            <Typography component="dd">{binding.revision}</Typography>
          </Box>
        ) : <Typography>No Flow is selected for this application's managed sign-in.</Typography>}
      </Paper>
      {stale && <Alert severity="warning">
        The pinned Flow is unavailable for new sign-ins{pinned && pinned.version !== binding.definition.version ? `: version ${binding.definition.version} is pinned, while the current version is ${pinned.version}` : ' or is no longer an active compatible definition'}.
        {' '}Select and save an approved version explicitly, or disable the binding.
      </Alert>}
      <Paper component="form" variant="outlined" sx={{ p: 3 }} onSubmit={(event) => { event.preventDefault(); save(true); }}>
        <Stack spacing={2.5}>
          <Typography component="h2" variant="h6">Select a sign-in Flow</Typography>
          <Typography variant="body2" color="text.secondary">
            Choose an active OID4VP verification Flow. Saving pins its version and validates its policy, trust and signing dependencies.
            {' '}Its policy must require cryptographic holder binding and directly disclose the issuer-signed local principal subject from one required credential; an issuer-signed badge alone cannot authenticate its presenter.
            Legacy login and custom Flows require migration and approval before they can be selected here.
          </Typography>
          {candidates.length === 0 && <Alert severity="warning">No compatible active verification Flows are available. Review and activate a compatible Flow definition first.</Alert>}
          <TextField
            select fullWidth required label="Approved Flow version" value={selectedKey}
            onChange={(event) => { setSelectedKey(event.target.value); setNotice(''); }} disabled={locked || candidates.length === 0}
            helperText="Each option is an explicit version. A newer version is never selected automatically."
          >
            <MenuItem value="" disabled>Select a Flow version</MenuItem>
            {missingOption && <MenuItem value={selectedKey} disabled>Saved version is unavailable</MenuItem>}
            {candidates.map((definition) => <MenuItem key={definition.id} value={selectionKey(definition.id, definition.version)}>{definition.name || definition.id} — version {definition.version}</MenuItem>)}
          </TextField>
          <TextField
            fullWidth required label="Verifier / issuer DID" value={issuerDid}
            onChange={(event) => { setIssuerDid(event.target.value); setNotice(''); }} disabled={locked}
            error={Boolean(issuerDid) && !isVerifierDid(issuerDid.trim())}
            helperText="Use the DID configured for this organization's verification provider."
            slotProps={{ htmlInput: { maxLength: 2048 } }}
          />
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}>
            <Button type="submit" variant="contained" disabled={locked || !selected || !isVerifierDid(issuerDid.trim())}>
              {saving ? 'Saving…' : binding?.enabled ? 'Save binding' : 'Save and enable binding'}
            </Button>
            {binding?.enabled && <Button color="warning" variant="outlined" onClick={() => save(false)} disabled={locked}>Disable binding</Button>}
            <Button onClick={() => { if (isCurrentBrowserEntry()) reload(); }} disabled={saving}>Reload configuration</Button>
          </Stack>
          <Typography variant="body2" color="text.secondary">
            Disabling prevents new sign-in starts. Attempts already in progress keep their saved Flow and remain subject to verification and active membership checks.
          </Typography>
        </Stack>
      </Paper>
    </Stack>
  );
}

function BindingContent({ organizationId, canManage, browserEntry }) {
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
    const [binding, definitions] = await action.run(() => Promise.all([
      getApplicationFlowBinding(CREDENTIAL_LOGIN_APPLICATION, organizationId, options),
      listApplicationBindingFlows(organizationId, options),
    ]));
    return { binding, definitions };
  }, [organizationId, isCurrentBrowserEntry]);
  if (loading) return <Box role="status" sx={{ p: 3 }}><CircularProgress size={24} aria-label="Loading sign-in binding" /></Box>;
  if (error) return <Alert severity="error" action={<Button color="inherit" onClick={reload}>Retry loading</Button>}>
    The sign-in configuration could not be loaded. {error.message || 'Check your organization permissions and try again.'}
  </Alert>;
  if (!data) return null;
  return <BindingEditor organizationId={organizationId} initialBinding={data.binding} definitions={data.definitions} canManage={canManage} browserEntry={browserEntry} reload={reload} />;
}

export default function FlowAuthenticationPage() {
  const { activeOrgId: organizationId } = useConsole();
  const { can, isLoading: permissionsLoading, error: permissionError } = usePermissions();
  const location = useLocation();
  const browserEntry = useBrowserEntry(location);
  const canView = !permissionsLoading && !permissionError && can('flow-definition', 'view');
  const canManage = canView && can('flow-definition', 'activate');
  return (
    <ResourcePage title="Managed sign-in" description="Bind an approved verification Flow to credential sign-in for the selected organization."
      tabs={TABS} breadcrumbs={[{ label: 'Console', path: '/console' }, { label: 'Flows', path: '/console/org/flows' }, { label: 'Managed sign-in', path: PAGE_PATH }]}>
      {!organizationId ? <Alert severity="info">Select an organization to configure managed sign-in.</Alert>
        : permissionsLoading ? <CircularProgress aria-label="Loading permissions" size={24} />
          : !canView ? <Alert severity="error">{permissionError ? 'Sign-in binding permissions could not be loaded.' : 'You do not have permission to view sign-in Flow bindings.'}</Alert>
            : <BindingContent key={JSON.stringify([organizationId, location.key, browserEntry.generation, canManage])} organizationId={organizationId} canManage={canManage} browserEntry={browserEntry} />}
    </ResourcePage>
  );
}
