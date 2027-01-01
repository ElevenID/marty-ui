import { loadOrganizationInventory } from '../../../services/loadScopedCatalog';
import { useAsyncActionScope } from '../../../hooks/useAsyncActionScope';
import { usePermissions } from '../../../hooks/usePermissions';
import { useTranslation } from 'react-i18next';
import { useAsyncData } from '../../../hooks/useAsyncData';
import {
  Box,
  Paper,
  Typography,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Chip,
  IconButton,
  Tooltip,
  Alert,
  LinearProgress,
  Button,
} from '@mui/material';
import EditIcon from '@mui/icons-material/Edit';
import VisibilityIcon from '@mui/icons-material/Visibility';
import QrCodeIcon from '@mui/icons-material/QrCode';
import { Link } from 'react-router';

import { ResourcePage, EmptyState, EmptyStates, StatusChip } from '../../common';
import { useConsole } from '../../../contexts/ConsoleContext';
import { listPresentationPolicies } from '../../../services/presentationPolicyApi';

const getPoliciesTabs = (t, can) => [
  { label: t('policies.presentationPolicies'), path: '/console/org/policies/presentation' },
  can('compliance-profile', 'view') && { label: t('policies.complianceProfiles'), path: '/console/org/policies/compliance' },
].filter(Boolean);

const getBreadcrumbs = (t) => [
  { label: t('policies.breadcrumbs.console'), path: '/console' },
  { label: t('policies.breadcrumbs.policies'), path: '/console/org/policies' },
  { label: t('policies.breadcrumbs.presentationPolicies'), path: '/console/org/policies/presentation' },
];

function policyTrustProfileIds(policy) {
  const requirements = [
    ...(policy.credential_requirements || []),
    ...(policy.alternative_requirements || []).flatMap((group) => group.credential_requirements || []),
  ];
  return [...new Set([policy.trust_profile_id, ...requirements.map((requirement) => requirement.trust_profile_id)].filter(Boolean))];
}

function PresentationPoliciesPage() {
  const { activeOrgId } = useConsole();
  const { can, isLoading } = usePermissions();
  if (isLoading) return <LinearProgress />;
  if (!activeOrgId || !can('presentation-policy', 'view')) {
    return <Alert severity="error">You do not have permission to view presentation policies.</Alert>;
  }
  return <PolicyInventory key={activeOrgId} organizationId={activeOrgId} can={can} />;
}

function PolicyInventory({ organizationId, can }) {
  const { t } = useTranslation('console');
  const begin = useAsyncActionScope();
  const canCreate = can('presentation-policy', 'create');
  const { data: policies, loading, error, reload } = useAsyncData(
    () => loadOrganizationInventory(listPresentationPolicies, organizationId, begin(), 'presentation policy'),
    [begin, organizationId]
  );

  return (
    <ResourcePage
      title={t('policies.presentationPolicies')}
      description={t('policies.presentationPoliciesDescription')}
      resourceName={t('policies.title')}
      buildPath={canCreate ? '/console/org/policies/presentation/new' : undefined}
      newPath={canCreate ? '/console/org/policies/presentation/new?mode=advanced' : undefined}
      tabs={getPoliciesTabs(t, can)}
      breadcrumbs={getBreadcrumbs(t)}
      actions={can('verification', 'view') &&
        <Button
          variant="outlined"
          size="small"
          startIcon={<QrCodeIcon />}
          component={Link}
          to="/console/org/operate/verify"
        >
          {t('policies.verificationSessions')}
        </Button>
      }
    >
      {error && (
        <Alert
          severity="error"
          sx={{ mb: 3 }}
          action={<Button color="inherit" size="small" onClick={reload}>{t('common.retry', { defaultValue: 'Retry' })}</Button>}
        >
          {error?.message || String(error)}
        </Alert>
      )}

      {loading ? (
        <LinearProgress />
      ) : error ? null : policies.length === 0 ? (
        <EmptyState
          {...(canCreate ? EmptyStates.policies : { title: EmptyStates.policies.title })}
          whyItMatters={t(
            'policies.prerequisites.whyItMatters',
            { defaultValue: 'Presentation policies define what credentials and claims are required during verification. They reference credential templates and are validated against trust profiles.' }
          )}
        />
      ) : (
        <TableContainer component={Paper}>
          <Table>
            <TableHead>
              <TableRow>
                <TableCell>{t('policies.tableHeaders.name')}</TableCell>
                <TableCell>{t('policies.tableHeaders.trustProfile')}</TableCell>
                <TableCell>{t('policies.tableHeaders.claimRequirements', { defaultValue: 'Claims and requirements' })}</TableCell>
                <TableCell>{t('policies.tableHeaders.freshness')}</TableCell>
                <TableCell>{t('policies.tableHeaders.holderBinding')}</TableCell>
                <TableCell>{t('policies.tableHeaders.status')}</TableCell>
                <TableCell align="right">{t('policies.tableHeaders.actions')}</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {policies.map((policy) => {
                const claims = policy.required_claims || [];
                const requirements = policy.credential_requirements || [];
                const alternatives = policy.alternative_requirements || [];
                return (
                  <TableRow key={policy.id} hover>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>
                        {policy.name}
                      </Typography>
                    </TableCell>
                    <TableCell>{policyTrustProfileIds(policy).join(', ') || '—'}</TableCell>
                    <TableCell>
                      <Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>
                        {claims.slice(0, 2).map((claim) => (
                          <Chip key={claim.claim_name} label={claim.display_name || claim.claim_name} size="small" variant="outlined" />
                        ))}
                        {claims.length > 2 && (
                          <Chip label={`+${claims.length - 2}`} size="small" />
                        )}
                        {requirements.length > 0 && <Chip size="small" variant="outlined" label={t('policies.credentialRequirementCount', {
                          count: requirements.length,
                          defaultValue: requirements.length === 1 ? '1 credential requirement' : `${requirements.length} credential requirements`,
                        })} />}
                        {alternatives.length > 0 && <Chip size="small" variant="outlined" label={t('policies.alternativeGroupCount', {
                          count: alternatives.length,
                          defaultValue: alternatives.length === 1 ? '1 alternative group' : `${alternatives.length} alternative groups`,
                        })} />}
                        {claims.length === 0 && requirements.length === 0 && alternatives.length === 0 && '—'}
                      </Box>
                    </TableCell>
                    <TableCell>{policy.freshness?.max_age_seconds == null ? '—' : `${policy.freshness.max_age_seconds.toLocaleString()} s`}</TableCell>
                    <TableCell>
                      {policy.holder_binding?.required ? (
                        <Chip label={t('policies.holderBinding.required')} size="small" color="info" />
                      ) : (
                        <Chip label={t('policies.holderBinding.optional')} size="small" variant="outlined" />
                      )}
                    </TableCell>
                    <TableCell>
                      <StatusChip status={policy.status} />
                    </TableCell>
                    <TableCell align="right">
                      <Tooltip title={t('policies.actions.viewDetails')}>
                        <IconButton
                          component={Link}
                          to={`/console/org/policies/presentation/${policy.id}`}
                          size="small"
                        >
                          <VisibilityIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                      {can('presentation-policy', 'edit') && String(policy.status).toLowerCase() === 'draft' && <Tooltip title={t('policies.actions.edit')}>
                        <IconButton
                          component={Link}
                          to={`/console/org/policies/presentation/${policy.id}/edit`}
                          size="small"
                        >
                          <EditIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </TableContainer>
      )}
    </ResourcePage>
  );
}

export default PresentationPoliciesPage;
