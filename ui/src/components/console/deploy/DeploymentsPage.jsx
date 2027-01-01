/**
 * Deployment Profiles Page
 * Use the selected Marty membership for both viewing and editing.
 */

import { useTranslation } from 'react-i18next';
import DeploymentProfileManager from '../../vendor/DeploymentProfileManager';
import { Alert, LinearProgress } from '@mui/material';
import { ResourcePage } from '../../common';
import { useConsole } from '../../../contexts/ConsoleContext';
import { usePermissions } from '../../../hooks/usePermissions';

const getDeployTabs = (t, can) => [
  { label: t('deploy.deploymentProfiles'), path: '/console/org/deploy/profiles' },
  can('api-key', 'view') && { label: t('deploy.apiKeys'), path: '/console/org/deploy/api-keys' },
  { label: t('deploy.lanesDevices'), path: '/console/org/deploy/lanes' },
  can('webhook', 'view') && { label: t('deploy.webhooks'), path: '/console/org/deploy/webhooks' },
].filter(Boolean);

const getBreadcrumbs = (t) => [
  { label: t('deploy.breadcrumbs.console'), path: '/console' },
  { label: t('deploy.breadcrumbs.deploy'), path: '/console/org/deploy' },
  { label: t('deploy.breadcrumbs.deploymentProfiles'), path: '/console/org/deploy/profiles' },
];

function DeploymentProfilesPage() {
  const { t } = useTranslation('console');
  const { activeOrgId } = useConsole();
  const { can, isLoading } = usePermissions();
  if (isLoading) return <LinearProgress />;
  if (!activeOrgId || !can('deployment-profile', 'view')) {
    return <Alert severity="error">You do not have permission to view deployment profiles.</Alert>;
  }
  const canEdit = can('deployment-profile', 'edit');
  const canDelete = can('deployment-profile', 'delete');
  return (
    <ResourcePage
      title={t('deploy.deploymentProfiles')}
      description={t('deploy.deploymentProfilesDescription')}
      tabs={getDeployTabs(t, can)}
      breadcrumbs={getBreadcrumbs(t)}
      buildPath={can('deployment-profile', 'create') ? '/console/org/deploy/profiles/new' : undefined}
      resourceName={t('deploy.deploymentProfile')}
    >
      <DeploymentProfileManager key={`${activeOrgId}:${canEdit}:${canDelete}`}
        organizationId={activeOrgId} canEdit={canEdit} canDelete={canDelete} />
    </ResourcePage>
  );
}

export default DeploymentProfilesPage;
