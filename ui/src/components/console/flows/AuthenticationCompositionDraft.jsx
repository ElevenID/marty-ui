import { useLayoutEffect, useState } from 'react';
import { Alert, Autocomplete, Box, Button, Checkbox, CircularProgress, FormControlLabel, Paper, Stack, TextField, Typography } from '@mui/material';
import { useAsyncActionScope } from '../../../hooks/useAsyncActionScope';
import { useAsyncData } from '../../../hooks/useAsyncData';
import { useIsCurrentBrowserEntry } from '../../../hooks/useBrowserEntry';
import { usePermissions } from '../../../hooks/usePermissions';
import { listMembers } from '../../../services/teamApi';
import {
  CREDENTIAL_LOGIN_APPLICATION, getApplicationFlowBinding, isApplicationBindingFlow, isApplicationId,
  isAuthenticationApprovalConfiguration, isAuthenticationApproverPrincipal,
  oidcAuthenticationCompositionDefinition,
} from '../../../services/applicationFlowBindingsApi';

export default function AuthenticationCompositionDraft({ organizationId, definitions, browserEntry, disabled, onCreate }) {
  const [credentialEnabled, setCredentialEnabled] = useState(false);
  const [approvalEnabled, setApprovalEnabled] = useState(false);
  const [credentialApplication, setCredentialApplication] = useState(CREDENTIAL_LOGIN_APPLICATION);
  const [applicationDraft, setApplicationDraft] = useState(CREDENTIAL_LOGIN_APPLICATION);
  const [approverIds, setApproverIds] = useState([]);
  const [approvalLifetime, setApprovalLifetime] = useState(300);
  const { can, isLoading: permissionsLoading, error: permissionsError } = usePermissions();
  const canViewMembers = !permissionsLoading && !permissionsError && can('team', 'view');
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
    const [credentialBinding, members] = await action.run(() => Promise.all([
      credentialEnabled ? getApplicationFlowBinding(credentialApplication, organizationId, options) : null,
      approvalEnabled && canViewMembers ? listMembers(organizationId, { status: 'active' }, options) : [],
    ]));
    const seen = new Set();
    const approvers = members.filter((member) => member.status === 'active' && isAuthenticationApproverPrincipal(member.user_id));
    for (const member of approvers) {
      if (seen.has(member.user_id)) throw new Error('The member inventory contains an ambiguous principal. Reload before selecting approvers.');
      seen.add(member.user_id);
    }
    return { credentialBinding, approvers };
  }, [organizationId, credentialApplication, credentialEnabled, approvalEnabled, canViewMembers, isCurrentBrowserEntry]);

  const binding = data?.credentialBinding;
  const child = binding && definitions.find((definition) => definition.id === binding.definition.definition_id
    && definition.version === binding.definition.version);
  const credentialValid = !credentialEnabled || (!loading && !error && applicationDraft === credentialApplication
    && binding?.enabled && !binding.oidc && isApplicationBindingFlow(child));
  const approval = approvalEnabled ? {
    schema_version: 1, approver_principal_ids: [...approverIds].sort(), expires_after_seconds: approvalLifetime,
  } : null;
  const approvers = data?.approvers || [];
  const approvalValid = !approvalEnabled || (!loading && !error && canViewMembers
    && isAuthenticationApprovalConfiguration(approval)
    && approverIds.every((principalId) => approvers.some((member) => member.user_id === principalId)));
  const valid = (credentialEnabled || approvalEnabled) && credentialValid && approvalValid && !loading && !error;
  const locked = disabled || loading;

  function create() {
    if (disabled || !valid || !isCurrentBrowserEntry()) return;
    onCreate(oidcAuthenticationCompositionDefinition(organizationId, {
      credential: credentialEnabled ? { application_id: credentialApplication, binding_revision: binding.revision } : null,
      approval,
    }));
  }

  return <Paper variant="outlined" sx={{ p: 3 }}>
    <Stack spacing={2.5}>
      <Typography component="h2" variant="h6">Create additional sign-in checks</Typography>
      <Typography variant="body2" color="text.secondary">
        Create a separate Flow draft for a credential check, an organization approval, or both. Review and activate the draft,
        then explicitly select its version in the sign-in binding. Credential verification runs before approval.
      </Typography>
      <FormControlLabel control={<Checkbox checked={credentialEnabled} disabled={disabled}
        onChange={(event) => setCredentialEnabled(event.target.checked)} />} label="Require a verified credential" />
      {credentialEnabled && <Stack spacing={2}>
        <TextField label="Credential application ID" value={applicationDraft} disabled={disabled}
          onChange={(event) => setApplicationDraft(event.target.value)} error={!isApplicationId(applicationDraft)}
          slotProps={{ htmlInput: { maxLength: 64 } }}
          helperText="Select an existing credential sign-in binding in this organization. Its current revision will be pinned." />
        <Box><Button disabled={locked || !isApplicationId(applicationDraft)} onClick={() => {
          if (!isCurrentBrowserEntry()) return;
          if (applicationDraft === credentialApplication) reload();
          else setCredentialApplication(applicationDraft);
        }}>Load credential binding</Button></Box>
        {binding && <Typography variant="body2">
          {binding.application_id} · binding revision {binding.revision} · Flow {child?.name || binding.definition.definition_id} · version {binding.definition.version}
        </Typography>}
        {!loading && !error && !credentialValid && <Alert severity="warning">
          Load an enabled binding whose pinned version is an active canonical credential verification Flow. Configure it in Managed sign-in first if needed.
        </Alert>}
      </Stack>}
      <FormControlLabel control={<Checkbox checked={approvalEnabled} disabled={disabled}
        onChange={(event) => setApprovalEnabled(event.target.checked)} />} label="Require organization approval" />
      {approvalEnabled && <Stack spacing={2}>
        {!canViewMembers && <Alert severity="info">Permission to view the organization team is required to select existing approvers.</Alert>}
        <Autocomplete multiple options={approvers} disabled={locked || !canViewMembers}
          value={approvers.filter((member) => approverIds.includes(member.user_id))}
          getOptionKey={(member) => member.user_id}
          getOptionLabel={(member) => `${member.display_name || member.name || member.email || 'Member'} · ${member.user_id}`}
          isOptionEqualToValue={(option, value) => option.user_id === value.user_id}
          onChange={(_, selected) => setApproverIds(selected.map((member) => member.user_id))}
          renderInput={(parameters) => <TextField {...parameters} label="Organization approvers"
            error={approverIds.length > 32} helperText="Select 1–32 existing active members. An approver must have permission to advance Flow instances and cannot approve their own sign-in." />} />
        <TextField type="number" label="Approval time limit (seconds)" value={approvalLifetime} disabled={disabled}
          onChange={(event) => setApprovalLifetime(Number(event.target.value))}
          error={!Number.isInteger(approvalLifetime) || approvalLifetime < 30 || approvalLifetime > 900}
          slotProps={{ htmlInput: { min: 30, max: 900, step: 1 } }}
          helperText="30–900 seconds. The sign-in attempt's remaining lifetime also limits approval." />
      </Stack>}
      {loading && <Box role="status"><CircularProgress size={22} aria-label="Loading sign-in check dependencies" /></Box>}
      {error && <Alert severity="error" action={<Button color="inherit" onClick={reload} disabled={disabled}>Reload</Button>}>
        The sign-in check dependencies could not be loaded. {error.message}
      </Alert>}
      <Box><Button variant="outlined" disabled={disabled || !valid} onClick={create}>Create sign-in composition draft</Button></Box>
    </Stack>
  </Paper>;
}
