import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Alert, Box, Button, Card, CardActions, CardContent, Checkbox, Chip, Dialog, DialogActions,
  DialogContent, DialogTitle, FormControlLabel, Grid, LinearProgress, MenuItem, Paper,
  Stack, TextField, Typography,
} from '@mui/material';
import EditIcon from '@mui/icons-material/Edit';
import DeleteIcon from '@mui/icons-material/Delete';
import SettingsIcon from '@mui/icons-material/Settings';
import DevicesIcon from '@mui/icons-material/Devices';
import PublicIcon from '@mui/icons-material/Public';
import OfflineBoltIcon from '@mui/icons-material/OfflineBolt';
import { useAsyncActionScope } from '../../hooks/useAsyncActionScope';
import { useAsyncData } from '../../hooks/useAsyncData';
import { deleteDeploymentProfile, listDeploymentProfiles, updateDeploymentProfile } from '../../services/deploymentProfilesApi';
import { loadOrganizationInventory } from '../../services/loadScopedCatalog';
import ErrorState from '../common/ErrorState';

export default function DeploymentProfileManager({ organizationId, canEdit, canDelete }) {
  const { t } = useTranslation('vendor');
  const NETWORK_MODES = [
    { value: 'ONLINE', label: t('deploymentProfiles.networkModes.online'), description: t('deploymentProfiles.networkModes.onlineDesc'), icon: <PublicIcon /> },
    { value: 'OFFLINE', label: t('deploymentProfiles.networkModes.offline'), description: t('deploymentProfiles.networkModes.offlineDesc'), icon: <OfflineBoltIcon /> },
    { value: 'HYBRID', label: t('deploymentProfiles.networkModes.hybrid'), description: t('deploymentProfiles.networkModes.hybridDesc'), icon: <DevicesIcon /> },
  ];
  const beginLoad = useAsyncActionScope();
  const beginChange = useAsyncActionScope();
  const { data: profiles, loading, error: loadError, reload } = useAsyncData(
    () => loadOrganizationInventory(listDeploymentProfiles, organizationId, beginLoad(), 'deployment profile'),
    [beginLoad, organizationId]
  );
  const [currentProfile, setCurrentProfile] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  async function change(operation, errorKey, ...args) {
    if (busy) return;
    const action = beginChange();
    setBusy(true);
    setError(null);
    try {
      await action.run(operation, ...args);
      setCurrentProfile(null);
      await reload();
    } catch (err) {
      if (action.isCurrent()) setError(t(errorKey, { error: err.message }));
    } finally {
      if (action.isCurrent()) setBusy(false);
    }
  }

  function save() {
    if (!canEdit || !currentProfile?.name.trim()) return;
    const original = profiles.find(p => p.id === currentProfile.id);
    if (!original || original.organization_id !== organizationId) return;
    // Never send status, keys, lane bindings or other inventory fields in a metadata edit.
    const updates = {};
    for (const key of ['name', 'description', 'network_mode', 'environment_config']) {
      if (original[key] !== currentProfile[key]) updates[key] = currentProfile[key];
    }
    if (Object.keys(updates).length) change(updateDeploymentProfile, 'deploymentProfiles.saveFailed', original.id, updates);
    else setCurrentProfile(null);
  }

  function remove(id) {
    if (canDelete && window.confirm(t('deploymentProfiles.deleteConfirm'))) {
      change(deleteDeploymentProfile, 'deploymentProfiles.deleteFailed', id);
    }
  }

  if (loading) return <LinearProgress />;
  if (loadError) return <ErrorState error={loadError} onRetry={reload} variant="inline" />;

  const environment = currentProfile?.environment_config || {};
  const features = environment.accessibility_features || [];
  const configure = (key, value) => setCurrentProfile({
    ...currentProfile, environment_config: { ...environment, [key]: value },
  });
  const close = () => { if (!busy) { setError(null); setCurrentProfile(null); } };
  return (
    <Box>
      {error && !currentProfile && <Alert severity="error">{error}</Alert>}
      {profiles.length === 0 ? (
        <Paper sx={{ p: 6, textAlign: 'center', borderStyle: 'dashed', borderColor: 'divider' }}>
          <Typography color="text.secondary" gutterBottom>
            {t('deploymentProfiles.empty.title')}
          </Typography>
          <Typography variant="body2" color="text.secondary">
            {t('deploymentProfiles.empty.description')}
          </Typography>
        </Paper>
      ) : (
        <Grid container spacing={3}>
          {profiles.map((profile) => (
            <Grid size={{ xs: 12, md: 6, lg: 4 }} key={profile.id}>
              <Card>
                <CardContent>
                  <Box sx={{ display: 'flex', alignItems: 'center', mb: 1 }}>
                    <SettingsIcon sx={{ mr: 1 }} color="primary" />
                    <Typography variant="h6">{profile.name}</Typography>
                  </Box>
                  <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
                    {profile.description}
                  </Typography>
                  <Box sx={{ display: 'flex', gap: 1, mb: 1 }}>
                    {NETWORK_MODES.find(m => m.value === profile.network_mode)?.icon}
                    <Typography variant="body2">
                      {NETWORK_MODES.find(m => m.value === profile.network_mode)?.label}
                    </Typography>
                  </Box>
                  <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                    <Chip label={t('deploymentProfiles.card.templates', { count: profile.credential_template_ids?.length || 0 })} size="small" />
                    <Chip label={t('deploymentProfiles.card.policies', { count: profile.presentation_policy_ids?.length || 0 })} size="small" />
                  </Box>
                </CardContent>
                {(canEdit || canDelete) && <CardActions>
                  {canEdit && <Button size="small" disabled={busy} onClick={() => { setError(null); setCurrentProfile(profile); }}>
                    <EditIcon sx={{ mr: 0.5 }} fontSize="small" />
                    {t('deploymentProfiles.card.editButton')}
                  </Button>}
                  {canDelete && <Button size="small" color="error" disabled={busy} onClick={() => remove(profile.id)}>
                    <DeleteIcon sx={{ mr: 0.5 }} fontSize="small" />
                    {t('deploymentProfiles.card.deleteButton')}
                  </Button>}
                </CardActions>}
              </Card>
            </Grid>
          ))}
        </Grid>
      )}
      {currentProfile && canEdit && <Dialog open onClose={close} maxWidth="md" fullWidth>
        <DialogTitle>{t('deploymentProfiles.dialog.editTitle')}</DialogTitle>
        <DialogContent>
          <Stack spacing={2} sx={{ mt: 1 }}>
            {error && <Alert severity="error">{error}</Alert>}
            <TextField required disabled={busy} label={t('deploymentProfiles.dialog.nameLabel')}
              value={currentProfile.name} onChange={e => setCurrentProfile({ ...currentProfile, name: e.target.value })} />
            <TextField multiline rows={2} disabled={busy} label={t('deploymentProfiles.dialog.descriptionLabel')}
              value={currentProfile.description ?? ''} onChange={e => setCurrentProfile({ ...currentProfile, description: e.target.value })} />
            <TextField select disabled={busy} label={t('deploymentProfiles.dialog.networkModeLabel')}
              value={currentProfile.network_mode} onChange={e => setCurrentProfile({ ...currentProfile, network_mode: e.target.value })}>
              {NETWORK_MODES.map(mode => <MenuItem key={mode.value} value={mode.value}>
                {mode.icon} {mode.label} — {mode.description}
              </MenuItem>)}
            </TextField>
            <Typography>{t('deploymentProfiles.dialog.environmentConfig')}</Typography>
            <TextField select disabled={busy} label={t('deploymentProfiles.dialog.uxThemeLabel')}
              value={environment.ux_theme ?? 'default'} onChange={e => configure('ux_theme', e.target.value)}>
              <MenuItem value="default">{t('deploymentProfiles.dialog.themes.default')}</MenuItem>
              <MenuItem value="high_contrast">{t('deploymentProfiles.dialog.themes.highContrast')}</MenuItem>
              <MenuItem value="large_text">{t('deploymentProfiles.dialog.themes.largeText')}</MenuItem>
            </TextField>
            <TextField select disabled={busy} label={t('deploymentProfiles.dialog.languageLabel')}
              value={environment.language ?? 'en'} onChange={e => configure('language', e.target.value)}>
              {['en', 'es', 'fr', 'de'].map(lang => <MenuItem key={lang} value={lang}>
                {t(`deploymentProfiles.dialog.languages.${lang}`)}
              </MenuItem>)}
            </TextField>
            <Typography>{t('deploymentProfiles.dialog.accessibilityFeatures')}</Typography>
            {['screen_reader', 'voice_guidance', 'keyboard_navigation'].map(feature => (
              <FormControlLabel key={feature} disabled={busy} label={feature.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase())}
                control={<Checkbox checked={features.includes(feature)} onChange={e =>
                  configure('accessibility_features', e.target.checked ? [...features, feature] : features.filter(f => f !== feature))} />} />
            ))}
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button disabled={busy} onClick={close}>{t('deploymentProfiles.dialog.cancelButton')}</Button>
          <Button disabled={busy || !currentProfile.name.trim()} onClick={save} variant="contained">
            {t('deploymentProfiles.dialog.updateButton')}
          </Button>
        </DialogActions>
      </Dialog>}
    </Box>
  );
}
