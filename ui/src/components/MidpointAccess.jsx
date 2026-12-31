import { Alert, Button, Stack, Typography } from '@mui/material';
import { useTranslation } from 'react-i18next';
import { getMidpointConsoleUrl } from '../utils/runtimeConfig';

/** Self-service is also available before a first Marty membership exists. */
export default function MidpointAccess({ purpose = 'discovery' }) {
  const { t } = useTranslation('onboarding');
  const url = getMidpointConsoleUrl();
  if (!url) {
    return <Alert severity="warning">{t('unconfigured')}</Alert>;
  }
  return (
    <Stack spacing={2} alignItems="flex-start" sx={{ my: 2 }}>
      <Typography>{t(purpose)}</Typography>
      <Button href={url} target="_blank" rel="noopener noreferrer" variant="contained">
        {t('open')}
      </Button>
    </Stack>
  );
}
