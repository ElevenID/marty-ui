import { Alert, Button, Stack, Typography } from '@mui/material';
import { getMidpointConsoleUrl } from '../utils/runtimeConfig';

/** Self-service is also available before a first Marty membership exists. */
export default function MidpointAccess({ children }) {
  const url = getMidpointConsoleUrl();
  if (!url) {
    return <Alert severity="warning">Native organization management is not configured for this deployment. Contact your administrator for access.</Alert>;
  }
  return (
    <Stack spacing={2} alignItems="flex-start" sx={{ my: 2 }}>
      <Typography>
        {children || 'In midPoint, find your organization, request access or review invitations. Administrators can also create organizations there.'}
      </Typography>
      <Button href={url} target="_blank" rel="noopener noreferrer" variant="contained">
        Open midPoint
      </Button>
    </Stack>
  );
}
