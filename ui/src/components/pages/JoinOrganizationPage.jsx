/**
 * Join Organization Page
 *
 * Canonical join flow shell for organization membership.
 * Entry points:
 * - /organizations/join
 * - /organizations/join?orgId=<id>
 * - /organizations/join?mode=code
 */

import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router';
import { safeConsoleNavigationDestination } from '../../application/routing/safeNavigation';
import {
  Box,
  Container,
  Typography,
  Card,
  CardContent,
  CardActionArea,
  Grid,
  Button,
  Stack,
  Chip,
  Divider,
  Alert,
  CircularProgress,
  TextField,
  InputAdornment,
  Paper,
} from '@mui/material';
import BusinessIcon from '@mui/icons-material/Business';
import SearchIcon from '@mui/icons-material/Search';
import VpnKeyIcon from '@mui/icons-material/VpnKey';
import LockOpenIcon from '@mui/icons-material/LockOpen';
import CheckCircleIcon from '@mui/icons-material/CheckCircle';
import HourglassTopIcon from '@mui/icons-material/HourglassTop';
import ErrorIcon from '@mui/icons-material/Error';

import {
  acceptOrganizationInvitation,
  discoverOrganizations,
  getErrorMessage,
  getOrganization,
  joinByCode,
  joinOrganization,
  validateOrganizationInvitation,
} from '../../services/organizationsApi';
import {
  JOIN_ORGANIZATION_INVITE_STATES,
  filterDiscoverableOrganizations,
  getJoinOrganizationErrorText,
  getJoinOrganizationMethodLabel,
  getJoinOrganizationReturnTo,
  loadJoinOrganizationDiscoverableOrganizations,
  loadJoinOrganizationSelection,
  shouldRequireJoinOrganizationLogin,
  submitJoinOrganizationByCode,
  submitJoinSelectedOrganization,
  validateJoinOrganizationInvitation,
  acceptJoinOrganizationInvitation,
} from '../../application/onboarding';
import { redirectBrowser } from '../../application/routing/appHandoff';
import { useConsole } from '../../contexts/ConsoleContext';
import { getMidpointConsoleUrl } from '../../utils/runtimeConfig';
import { useAuth } from '../../hooks/useAuth';
import { useAsyncActionScope } from '../../hooks/useAsyncActionScope';

const CAPABILITY_HINTS = [
  'Access organization workspace',
  'View and manage your organization applications',
  'Use organization-specific settings and defaults',
];

function MidpointEnrollment() {
  const url = getMidpointConsoleUrl();
  if (!url) {
    return <Alert severity="warning">Contact your organization administrator for access to midPoint.</Alert>;
  }
  return (
    <>
      <Typography sx={{ mb: 2 }}>
        Sign in to midPoint to request membership or review an invitation for this organization.
      </Typography>
      <Button variant="contained" href={url} target="_blank" rel="noopener noreferrer">
        Open midPoint
      </Button>
    </>
  );
}

export default function JoinOrganizationPage(props) {
  const { user, isAuthenticated, isLoading } = useAuth();
  const location = useLocation();
  const [searchParams] = useSearchParams();
  const scope = JSON.stringify([
    user?.user_id || user?.sub || user?.id || null, isAuthenticated, isLoading,
    location.key, location.pathname, searchParams.toString(),
  ]);
  return <JoinOrganizationContent key={scope} {...props} />;
}

function JoinOrganizationContent({
  managePath = '/organizations',
  discoverPath = '/organizations/discover',
}) {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { setActiveOrgId, refreshMemberships } = useConsole();
  const { isAuthenticated, isLoading: authLoading, login } = useAuth();
  const beginAction = useAsyncActionScope();
  const redirectTimer = useRef(null);

  const orgIdFromQuery = searchParams.get('orgId');
  const modeFromQuery = searchParams.get('mode');
  const inviteToken = searchParams.get('inviteToken');
  const returnTo = safeConsoleNavigationDestination(searchParams.get('returnTo'));
  const discoverContinuationPath = returnTo
    ? `${discoverPath}?returnTo=${encodeURIComponent(returnTo)}`
    : discoverPath;

  const [organizations, setOrganizations] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadingSelection, setLoadingSelection] = useState(false);
  const [selectedOrg, setSelectedOrg] = useState(null);
  const [error, setError] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');

  const [joinCode, setJoinCode] = useState(searchParams.get('code') || '');
  const [joining, setJoining] = useState(false);

  const [successState, setSuccessState] = useState(null); // 'joined' | 'pending' | null
  const [successOrgName, setSuccessOrgName] = useState('');

  const [inviteState, setInviteState] = useState(inviteToken ? JOIN_ORGANIZATION_INVITE_STATES.LOADING : null);
  const [invitation, setInvitation] = useState(null);

  useLayoutEffect(() => () => { clearTimeout(redirectTimer.current); }, []);

  const scheduleConsoleRedirect = (action) => {
    clearTimeout(redirectTimer.current);
    redirectTimer.current = setTimeout(() => {
      if (action.isCurrent()) redirectBrowser(returnTo || '/console', { replace: false });
    }, 1200);
  };

  const showCodeMode = modeFromQuery === 'code';

  const ensureAuthenticated = () => {
    // Don't show error during auth loading - just prevent action
    if (authLoading) {
      return false;
    }

    if (shouldRequireJoinOrganizationLogin({ authLoading, isAuthenticated })) {
      login(getJoinOrganizationReturnTo({ pathname: window.location.pathname, search: window.location.search }));
      return false;
    }

    return true;
  };

  useEffect(() => {
    if (!inviteToken) return;
    let current = true;

    async function validateInvitation() {
      setInviteState(JOIN_ORGANIZATION_INVITE_STATES.LOADING);
      setError(null);

      const result = await validateJoinOrganizationInvitation({
        inviteToken,
        validateOrganizationInvitation,
        getErrorMessage,
      });

      if (!current) return;
      setInvitation(result.invitation);
      setSelectedOrg((prev) => prev || result.selectedOrg);
      setInviteState(result.inviteState);
      setError(result.error);
    }

    validateInvitation();
    return () => { current = false; };
  }, [inviteToken]);

  useEffect(() => {
    let current = true;
    async function loadDiscoverableOrgs() {
      setLoading(true);

      const result = await loadJoinOrganizationDiscoverableOrganizations({
        orgIdFromQuery,
        discoverOrganizations,
        getErrorMessage,
      });

      if (!current) return;
      setOrganizations(result.organizations);
      if (result.selectedOrg) {
        setSelectedOrg(result.selectedOrg);
      }
      setError(result.error);
      setLoading(false);
    }

    loadDiscoverableOrgs();
    return () => { current = false; };
  }, [orgIdFromQuery]);

  useEffect(() => {
    let current = true;
    async function loadSelectedFromQuery() {
      if (!orgIdFromQuery || loading) return;
      setLoadingSelection(true);

      const result = await loadJoinOrganizationSelection({
        orgIdFromQuery,
        organizations,
        isAuthenticated,
        getOrganization,
        getErrorMessage,
      });

      if (!current) return;
      setSelectedOrg(result.selectedOrg);
      setError(result.error);
      setLoadingSelection(false);
    }

    loadSelectedFromQuery();
    return () => { current = false; };
  }, [orgIdFromQuery, organizations, isAuthenticated, loading]);

  const filteredOrganizations = useMemo(() => {
    return filterDiscoverableOrganizations(organizations, searchQuery);
  }, [organizations, searchQuery]);

  const handleJoinByCode = async () => {
    if (!joinCode.trim()) {
      setError('Please enter a join code');
      return;
    }

    if (!ensureAuthenticated()) {
      return;
    }

    const action = beginAction();
    clearTimeout(redirectTimer.current);
    try {
      setJoining(true);
      setError(null);
      const result = await submitJoinOrganizationByCode({
        joinCode,
        joinByCode: (code) => action.run(joinByCode, code),
        refreshMemberships: () => action.run(refreshMemberships),
        setActiveOrgId: (id) => action.run(setActiveOrgId, id, null, { navigate: false }),
      });

      if (!action.isCurrent()) return;

      setSuccessOrgName(result.successOrgName);
      setSuccessState(result.successState);

      if (result.successState === 'joined') {
        scheduleConsoleRedirect(action);
      }
    } catch (err) {
      if (!action.isCurrent() || err?.name === 'AbortError') return;
      console.error('Failed to join by code:', err);
      setError(getJoinOrganizationErrorText(err, getErrorMessage, 'Failed to join organization using join code'));
    } finally {
      if (action.isCurrent()) setJoining(false);
    }
  };

  const handleJoinSelectedOrg = async () => {
    if (!selectedOrg || selectedOrg.midpoint_managed) return;

    if (!ensureAuthenticated()) {
      return;
    }

    if (selectedOrg.join_mechanism !== 'open') {
      setError('This organization is not open for direct join. Use a join code or invitation link.');
      return;
    }

    const action = beginAction();
    clearTimeout(redirectTimer.current);
    try {
      setJoining(true);
      setError(null);

      const result = await submitJoinSelectedOrganization({
        selectedOrg,
        joinOrganization: (id) => action.run(joinOrganization, id),
        refreshMemberships: () => action.run(refreshMemberships),
        setActiveOrgId: (id) => action.run(setActiveOrgId, id, null, { navigate: false }),
      });

      if (!action.isCurrent()) return;

      setSuccessOrgName(result.successOrgName);
      setSuccessState(result.successState);

      if (result.successState === 'joined') {
        scheduleConsoleRedirect(action);
      }
    } catch (err) {
      if (!action.isCurrent() || err?.name === 'AbortError') return;
      console.error('Failed to join organization:', err);
      setError(getJoinOrganizationErrorText(err, getErrorMessage, 'Failed to join organization'));
    } finally {
      if (action.isCurrent()) setJoining(false);
    }
  };

  const handleAcceptInvitation = async () => {
    if (!inviteToken) return;

    if (!ensureAuthenticated()) {
      return;
    }

    const action = beginAction();
    clearTimeout(redirectTimer.current);
    try {
      setInviteState(JOIN_ORGANIZATION_INVITE_STATES.ACCEPTING);
      setError(null);

      const result = await acceptJoinOrganizationInvitation({
        inviteToken,
        invitation,
        selectedOrg,
        acceptOrganizationInvitation: (token) => action.run(acceptOrganizationInvitation, token),
        refreshMemberships: () => action.run(refreshMemberships),
        setActiveOrgId: (id) => action.run(setActiveOrgId, id, null, { navigate: false }),
      });

      if (!action.isCurrent()) return;

      setSuccessOrgName(result.successOrgName);
      setInviteState(result.inviteState);
      setSuccessState(result.successState);
      scheduleConsoleRedirect(action);
    } catch (err) {
      if (!action.isCurrent() || err?.name === 'AbortError') return;
      console.error('Failed to accept invitation:', err);
      setInviteState(JOIN_ORGANIZATION_INVITE_STATES.ERROR);
      setError(getJoinOrganizationErrorText(err, getErrorMessage, 'Failed to accept invitation'));
    } finally {
      if (action.isCurrent()) {
        setInviteState((state) => state === JOIN_ORGANIZATION_INVITE_STATES.ACCEPTING
          ? JOIN_ORGANIZATION_INVITE_STATES.VALID : state);
      }
    }
  };

  if (inviteToken && successState !== 'joined') {
    return (
      <Container maxWidth="md" sx={{ py: 6 }}>
        <Paper sx={{ p: 4 }}>
          {inviteState === JOIN_ORGANIZATION_INVITE_STATES.LOADING && (
            <Box sx={{ textAlign: 'center', py: 4 }}>
              <CircularProgress sx={{ mb: 2 }} />
              <Typography variant="h6">Validating invitation…</Typography>
            </Box>
          )}

          {inviteState === JOIN_ORGANIZATION_INVITE_STATES.VALID && (
            <>
              <Typography variant="h4" sx={{ fontWeight: 700 }} gutterBottom>
                Join {invitation?.organization_name || selectedOrg?.name}
              </Typography>
              <Typography variant="body1" color="text.secondary" sx={{ mb: 3 }}>
                You were invited to join this organization. Accept the invitation to activate your organization context.
              </Typography>

              <Card variant="outlined" sx={{ mb: 3 }}>
                <CardContent>
                  <Typography variant="subtitle1" sx={{ fontWeight: 600 }} gutterBottom>
                    Invitation details
                  </Typography>
                  <Stack spacing={1}>
                    <Typography variant="body2" color="text.secondary">
                      Organization: {invitation?.organization_name || 'N/A'}
                    </Typography>
                    {invitation?.email && (
                      <Typography variant="body2" color="text.secondary">
                        Invited email: {invitation.email}
                      </Typography>
                    )}
                    {invitation?.expires_at && (
                      <Typography variant="body2" color="text.secondary">
                        Expires: {new Date(invitation.expires_at).toLocaleString()}
                      </Typography>
                    )}
                  </Stack>
                </CardContent>
              </Card>

              <Button variant="contained" onClick={handleAcceptInvitation}>
                Accept invitation
              </Button>
            </>
          )}

          {inviteState === JOIN_ORGANIZATION_INVITE_STATES.ACCEPTING && (
            <Box sx={{ textAlign: 'center', py: 4 }}>
              <CircularProgress sx={{ mb: 2 }} />
              <Typography variant="h6">Accepting invitation…</Typography>
            </Box>
          )}

          {inviteState === JOIN_ORGANIZATION_INVITE_STATES.ERROR && (
            <Box sx={{ textAlign: 'center', py: 4 }}>
              <ErrorIcon color="error" sx={{ fontSize: 56, mb: 2 }} />
              <Typography variant="h6" gutterBottom>
                Unable to process invitation
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
                {error || 'Please contact your organization administrator for a new invitation.'}
              </Typography>
              <Button variant="outlined" onClick={() => navigate(discoverContinuationPath)}>
                Discover Organizations
              </Button>
            </Box>
          )}
        </Paper>
      </Container>
    );
  }

  if (successState === 'joined') {
    return (
      <Container maxWidth="md" sx={{ py: 6 }}>
        <Card>
          <CardContent sx={{ textAlign: 'center', py: 6 }}>
            <CheckCircleIcon color="success" sx={{ fontSize: 64, mb: 2 }} />
            <Typography variant="h4" sx={{ fontWeight: 700 }} gutterBottom>
              You joined {successOrgName}
            </Typography>
            <Typography variant="body1" color="text.secondary" sx={{ mb: 3 }}>
              Your organization context is now active. Redirecting to your workspace…
            </Typography>
            <Button variant="contained" onClick={() => redirectBrowser(returnTo || '/console', { replace: false })}>
              Go to Organization Console
            </Button>
          </CardContent>
        </Card>
      </Container>
    );
  }

  if (successState === 'pending') {
    return (
      <Container maxWidth="md" sx={{ py: 6 }}>
        <Card>
          <CardContent sx={{ textAlign: 'center', py: 6 }}>
            <HourglassTopIcon color="warning" sx={{ fontSize: 64, mb: 2 }} />
            <Typography variant="h4" sx={{ fontWeight: 700 }} gutterBottom>
              Request submitted to {successOrgName}
            </Typography>
            <Typography variant="body1" color="text.secondary" sx={{ mb: 3 }}>
              An administrator must approve your membership before access is granted.
            </Typography>
            <Stack direction="row" spacing={2} sx={{ justifyContent: 'center' }}>
              <Button variant="outlined" onClick={() => navigate(managePath)}>
                View My Organizations
              </Button>
              <Button variant="contained" onClick={() => navigate(discoverContinuationPath)}>
                Discover More Organizations
              </Button>
            </Stack>
          </CardContent>
        </Card>
      </Container>
    );
  }

  return (
    <Container maxWidth="lg" sx={{ py: 4 }}>
      <Box sx={{ mb: 4 }}>
        <Typography variant="h4" gutterBottom sx={{ fontWeight: 700 }}>
          Join an Organization
        </Typography>
        <Typography variant="body1" color="text.secondary">
          Preview organizations, understand what you’ll unlock, and join with confidence.
        </Typography>
      </Box>
      {error && (
        <Alert severity="error" sx={{ mb: 3 }}>
          {error}
        </Alert>
      )}
      <Grid container spacing={3}>
        {/* Left side: discovery list + join code */}
        <Grid size={{ xs: 12, md: 6 }}>
          <Card sx={{ mb: 3 }}>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Use a Join Code
              </Typography>
              <TextField
                fullWidth
                placeholder="Enter 8-character join code"
                value={joinCode}
                onChange={(e) => setJoinCode(e.target.value.toUpperCase())}
                sx={{ mb: 2 }}
                slotProps={{
                  input: {
                    startAdornment: (
                      <InputAdornment position="start">
                        <VpnKeyIcon />
                      </InputAdornment>
                    ),
                  }
                }}
              />
              <Button
                variant="contained"
                onClick={handleJoinByCode}
                disabled={authLoading || joining || !joinCode.trim()}
              >
                {joining ? <CircularProgress size={20} color="inherit" /> : authLoading ? 'Loading...' : 'Join via Code'}
              </Button>
            </CardContent>
          </Card>

          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Discover Organizations
              </Typography>
              <TextField
                fullWidth
                size="small"
                placeholder="Search organizations..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                sx={{ mb: 2 }}
                slotProps={{
                  input: {
                    startAdornment: (
                      <InputAdornment position="start">
                        <SearchIcon />
                      </InputAdornment>
                    ),
                  }
                }}
              />

              {loading ? (
                <Box sx={{ py: 4, textAlign: 'center' }}>
                  <CircularProgress size={24} />
                </Box>
              ) : filteredOrganizations.length === 0 ? (
                <Alert severity="info">No discoverable organizations found.</Alert>
              ) : (
                <Stack spacing={1.5}>
                  {filteredOrganizations.map((org) => (
                    <Card
                      key={org.id}
                      variant="outlined"
                      sx={{
                        borderColor: selectedOrg?.id === org.id ? 'primary.main' : 'divider',
                        boxShadow: selectedOrg?.id === org.id ? (theme) => `0 0 0 1px ${theme.palette.primary.main}` : 'none',
                      }}
                    >
                      <CardActionArea onClick={() => {
                        setSelectedOrg(org);
                        setError(null);
                      }}>
                        <CardContent sx={{ pb: 1.5 }}>
                          <Typography sx={{ fontWeight: 600 }}>{org.name || org.display_name}</Typography>
                          {org.description && (
                            <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
                              {org.description}
                            </Typography>
                          )}
                          <Stack direction="row" spacing={1} sx={{ mt: 1.5, flexWrap: 'wrap' }}>
                            <Chip size="small" label={org.midpoint_managed ? 'midPoint' : getJoinOrganizationMethodLabel(org.join_mechanism)} icon={<LockOpenIcon fontSize="small" />} />
                            {!org.midpoint_managed && org.requires_approval && (
                              <Chip size="small" label="Approval Required" color="warning" variant="outlined" />
                            )}
                          </Stack>
                        </CardContent>
                      </CardActionArea>
                    </Card>
                  ))}
                </Stack>
              )}
            </CardContent>
          </Card>
        </Grid>

        {/* Right side: org preview and action */}
        <Grid size={{ xs: 12, md: 6 }}>
          <Card sx={{ minHeight: 480 }}>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Organization Preview
              </Typography>

              {loadingSelection ? (
                <Box sx={{ py: 6, textAlign: 'center' }}>
                  <CircularProgress size={24} />
                </Box>
              ) : !selectedOrg ? (
                <Box sx={{ py: 8, textAlign: 'center' }}>
                  <BusinessIcon color="action" sx={{ fontSize: 56, mb: 2 }} />
                  <Typography color="text.secondary">
                    Select an organization from the list to preview details and join options.
                  </Typography>
                </Box>
              ) : (
                <>
                  <Typography variant="h5" sx={{ fontWeight: 700 }} gutterBottom>
                    {selectedOrg.name || selectedOrg.display_name}
                  </Typography>

                  {selectedOrg.description && (
                    <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
                      {selectedOrg.description}
                    </Typography>
                  )}

                  {selectedOrg.midpoint_managed ? <MidpointEnrollment /> : (
                    <>
                      <Stack direction="row" spacing={1} sx={{ mb: 2, flexWrap: 'wrap' }}>
                        {selectedOrg.org_type && (
                          <Chip size="small" label={selectedOrg.org_type} variant="outlined" sx={{ textTransform: 'capitalize' }} />
                        )}
                        <Chip
                          size="small"
                          label={getJoinOrganizationMethodLabel(selectedOrg.join_mechanism)}
                          color={selectedOrg.join_mechanism === 'open' ? 'success' : 'default'}
                        />
                        {selectedOrg.requires_approval && (
                          <Chip size="small" label="Approval Required" color="warning" variant="outlined" />
                        )}
                      </Stack>

                      <Divider sx={{ my: 2 }} />

                      <Typography variant="subtitle2" gutterBottom>
                        You will be able to:
                      </Typography>
                      <Stack spacing={1} sx={{ mb: 3 }}>
                        {CAPABILITY_HINTS.map((item) => (
                          <Typography key={item} variant="body2" color="text.secondary">
                            • {item}
                          </Typography>
                        ))}
                      </Stack>

                      <Alert severity="info" sx={{ mb: 2 }}>
                        You will join as a member. Additional permissions depend on organization role assignments.
                      </Alert>

                      <Button
                        variant="contained"
                        fullWidth
                        onClick={handleJoinSelectedOrg}
                        disabled={authLoading || joining || selectedOrg.join_mechanism !== 'open'}
                      >
                        {authLoading
                          ? 'Loading...'
                          : joining
                            ? <CircularProgress size={20} color="inherit" />
                            : selectedOrg.requires_approval
                              ? 'Request to Join'
                              : 'Join Organization'}
                      </Button>

                      {selectedOrg.join_mechanism !== 'open' && (
                        <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1.5 }}>
                          This organization is not open for direct join. Use a join code or invitation link.
                        </Typography>
                      )}
                    </>
                  )}
                </>
              )}
            </CardContent>
          </Card>
        </Grid>
      </Grid>
      {showCodeMode && (
        <Alert severity="info" sx={{ mt: 3 }}>
          You opened the join flow in code mode. Enter your join code above to continue.
        </Alert>
      )}
    </Container>
  );
}
