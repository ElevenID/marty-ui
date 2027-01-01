/**
 * Credential Templates Page
 * 
 * Manages credential templates - schema definitions for issuable credentials.
 */

import { useTranslation } from 'react-i18next';
import { useAsyncData } from '../../../hooks/useAsyncData';
import {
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
} from '@mui/material';
import EditIcon from '@mui/icons-material/Edit';
import VisibilityIcon from '@mui/icons-material/Visibility';
import AddIcon from '@mui/icons-material/Add';
import CheckCircleIcon from '@mui/icons-material/CheckCircle';
import WarningIcon from '@mui/icons-material/Warning';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';
import { Link } from 'react-router';

import { ResourcePage, EmptyState, EmptyStates, StatusChip } from '../../common';
import { useConsole } from '../../../contexts/ConsoleContext';
import { usePermissions } from '../../../hooks/usePermissions';
import { useAsyncActionScope } from '../../../hooks/useAsyncActionScope';
import { listCredentialTemplates } from '../../../services/presentationPolicyApi';
import { loadScopedCatalog } from '../../../services/loadScopedCatalog';

const inventory = '/console/org/templates/credentials';

const getBreadcrumbs = (t) => [
  { label: t('templates.breadcrumbs.console'), path: '/console' },
  { label: t('templates.breadcrumbs.templates'), path: '/console/org/templates' },
  { label: t('templates.breadcrumbs.credentialTemplates'), path: '/console/org/templates/credentials' },
];

/**
 * Public issuer-identity status indicator.
 *
 * Credential Templates deliberately expose only the issuer DID. Custody,
 * signing service, key, and certificate readiness stay behind the issuer
 * identity registry and are checked again when a template is activated.
 */
function IssuerDidStatus({ issuerDid }) {
  const { t } = useTranslation('console');

  if (!String(issuerDid || '').startsWith('did:')) {
    return (
      <Tooltip title={t('templates.issuerDidStatus.missingTooltip', {
        defaultValue: 'Select an active organization-owned issuer DID.',
      })}>
        <Chip
          icon={<WarningIcon />}
          label={t('templates.issuerDidStatus.missing', { defaultValue: 'Missing issuer DID' })}
          color="warning"
          size="small"
        />
      </Tooltip>
    );
  }

  return (
    <Tooltip title={t('templates.issuerDidStatus.configuredTooltip', {
      defaultValue: 'Signing custody is resolved internally from this issuer DID.',
    })}>
      <Chip
        icon={<CheckCircleIcon />}
        label={t('templates.issuerDidStatus.configured', { defaultValue: 'Issuer DID configured' })}
        color="success"
        size="small"
      />
    </Tooltip>
  );
}

function CredentialTemplatesPage() {
  const { activeOrgId } = useConsole();
  const { can, isLoading } = usePermissions();
  if (isLoading) return <LinearProgress />;
  if (!activeOrgId || !can('credential-template', 'view')) {
    return <Alert severity="error">You do not have permission to view credential templates.</Alert>;
  }
  return <TemplateInventory key={activeOrgId} organizationId={activeOrgId} can={can} />;
}

function TemplateInventory({ organizationId, can }) {
  const { t } = useTranslation('console');
  const begin = useAsyncActionScope();
  const canCreate = can('credential-template', 'create');
  const { data: templates, loading, error } = useAsyncData(() => {
    const action = begin();
    return loadScopedCatalog(async params => {
      const page = await action.run(listCredentialTemplates, params);
      if (!Array.isArray(page) || page.some(row => row?.organization_id !== organizationId
        || typeof row.name !== 'string' || typeof row.id !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(row.id))) {
        throw new Error('Invalid credential template inventory for the selected organization.');
      }
      return page;
    }, organizationId);
  }, [begin, organizationId]);

  const getTemplateFormatLabel = (template) => {
    const value = [template.format, template.credential_format, template.credential_payload_format, template.supported_formats?.[0]]
      .find(format => typeof format === 'string' && format.trim())?.trim().toUpperCase();
    return ({
      IETF_SD_JWT_VC: 'SD_JWT_VC',
      W3C_VCDM_V2_SD_JWT: 'SD_JWT_VC',
      ISO_MDOC: 'MDOC',
      JWT_VC: 'VC_JWT',
      LDP_VC: 'JSON_LD',
    })[value] || value || 'UNKNOWN';
  };

  const getUpdatedDateLabel = (template) => {
    const raw = template?.updatedAt || template?.updated_at || template?.createdAt || template?.created_at;
    if (!raw) {
      return '—';
    }
    const parsed = new Date(raw);
    return Number.isNaN(parsed.getTime()) ? '—' : parsed.toLocaleDateString();
  };

  const getVersionLabel = (template) => {
    const version = template.version;
    return (typeof version === 'number' && Number.isFinite(version))
      || (typeof version === 'string' && version.trim())
      ? version
      : t('templates.notReported', { defaultValue: 'Not reported' });
  };

  return (
    <ResourcePage
      title={t('templates.credentialTemplates')}
      description={t('templates.credentialTemplatesDescription')}
      resourceName={t('templates.title')}
      buildPath={canCreate ? inventory + '/new' : undefined}
      newPath={canCreate ? inventory + '/new?mode=advanced' : undefined}
      tabs={can('application-template', 'view') ? [
        { label: t('templates.credentialTemplates'), path: inventory },
        { label: t('templates.applicationTemplates'), path: '/console/org/templates/applications' },
      ] : undefined}
      breadcrumbs={getBreadcrumbs(t)}
    >
      {/* Guardrail Banner */}
      <Alert 
        severity="info" 
        icon={<InfoOutlinedIcon />}
        sx={{ mb: 3 }}
      >
        <Typography variant="body2" gutterBottom sx={{ fontWeight: 600 }}>
          {t('templates.guardrailTitle')}
        </Typography>
        <Typography variant="body2">
          {t('templates.guardrailDescription')}
        </Typography>
      </Alert>

      {error ? <Alert severity="error">{error.message}</Alert> : loading ? (
        <LinearProgress />
      ) : templates.length === 0 ? (
        <EmptyState {...EmptyStates.templates} actionPath={canCreate ? inventory + '/new' : undefined} />
      ) : (
        <TableContainer component={Paper}>
          <Table>
            <TableHead>
              <TableRow>
                <TableCell>{t('templates.tableHeaders.name')}</TableCell>
                <TableCell>{t('templates.tableHeaders.format')}</TableCell>
                <TableCell>{t('templates.tableHeaders.version')}</TableCell>
                <TableCell align="right">{t('templates.tableHeaders.claims')}</TableCell>
                <TableCell>{t('templates.tableHeaders.issuerDid', { defaultValue: 'Issuer DID' })}</TableCell>
                <TableCell>{t('templates.tableHeaders.usedBy')}</TableCell>
                <TableCell>{t('templates.tableHeaders.status')}</TableCell>
                <TableCell>{t('templates.tableHeaders.lastUpdated')}</TableCell>
                <TableCell align="right">{t('templates.tableHeaders.actions')}</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {templates.map((template) => {
                const draft = template.status?.toLowerCase() === 'draft';
                const path = inventory + '/' + template.id;
                return (
                  <TableRow key={template.id} hover>
                    <TableCell>
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>
                        {template.name}
                      </Typography>
                    </TableCell>
                    <TableCell>
                      <Chip 
                        label={getTemplateFormatLabel(template)} 
                        size="small" 
                        variant="outlined" 
                      />
                    </TableCell>
                    <TableCell>{getVersionLabel(template)}</TableCell>
                    <TableCell align="right">{template.claims?.length ?? 0}</TableCell>
                    <TableCell>
                      <IssuerDidStatus issuerDid={template.issuer_did} />
                    </TableCell>
                    <TableCell>
                      <Tooltip title={template.usedByFlowsCount == null
                        ? t('templates.flowUsageNotReported', { defaultValue: 'The service did not report how many flows use this template.' })
                        : t('templates.usedByFlowsTooltip')}>
                        <Chip 
                          label={template.usedByFlowsCount == null
                            ? t('templates.notReported', { defaultValue: 'Not reported' })
                            : t('templates.usedByFlows', { count: template.usedByFlowsCount })}
                          size="small"
                          color={template.usedByFlowsCount > 0 ? 'primary' : 'default'}
                          variant={template.usedByFlowsCount > 0 ? 'filled' : 'outlined'}
                        />
                      </Tooltip>
                    </TableCell>
                    <TableCell>
                      <StatusChip status={template.status} />
                    </TableCell>
                    <TableCell>
                      {getUpdatedDateLabel(template)}
                    </TableCell>
                    <TableCell align="right">
                      <Tooltip title={t('templates.actions.viewDetails')}>
                        <IconButton
                          component={Link}
                          to={path}
                          aria-label={t('templates.actions.viewDetails')}
                          size="small"
                        >
                          <VisibilityIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                      {can('credential-template', draft ? 'edit' : 'version') && (
                        <Tooltip title={draft ? 'Edit draft settings' : 'Create a draft version'}>
                          <IconButton component={Link} to={path + '/edit'} size="small"
                            aria-label={draft ? `Edit settings for ${template.name}` : `Create a draft version of ${template.name}`}>
                            <EditIcon fontSize="small" />
                          </IconButton>
                        </Tooltip>
                      )}
                      {can('flow-definition', 'create') && (
                        <Tooltip title={t('templates.actions.createIssuanceFlow')}>
                          <IconButton component={Link} size="small" color="primary"
                            to={`/console/org/flows/definitions/new?templateId=${template.id}`}>
                            <AddIcon fontSize="small" />
                          </IconButton>
                        </Tooltip>
                      )}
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

export default CredentialTemplatesPage;
