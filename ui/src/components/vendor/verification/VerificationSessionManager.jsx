import { useState, useEffect, useCallback, useRef } from 'react';
import {
  Box,
  Paper,
  Typography,
  Button,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  IconButton,
  Chip,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  Alert,
  CircularProgress,
  Tabs,
  Tab,
  Tooltip,
} from '@mui/material';
import RefreshIcon from '@mui/icons-material/Refresh';
import QrCode2Icon from '@mui/icons-material/QrCode2';
import VisibilityIcon from '@mui/icons-material/Visibility';
import CheckCircleIcon from '@mui/icons-material/CheckCircle';
import ErrorIcon from '@mui/icons-material/Error';
import HourglassTopIcon from '@mui/icons-material/HourglassTop';
import { getVerificationFlowResult } from '../../../services/zkVerificationApi';
import { listFlowExecutions } from '../../../services/flowsApi';
import QRDisplayStep from './steps/QRDisplayStep';
import VerificationResultSummary from './VerificationResultSummary';
import { formatOfficialReference } from '../../../utils/officialReferences';

const STATUS_CHIP = {
  pending:   { label: 'Pending',   color: 'warning', icon: <HourglassTopIcon sx={{ fontSize: 14 }} /> },
  completed: { label: 'Verified',  color: 'success', icon: <CheckCircleIcon  sx={{ fontSize: 14 }} /> },
  failed:    { label: 'Failed',    color: 'error',   icon: <ErrorIcon        sx={{ fontSize: 14 }} /> },
  expired:   { label: 'Expired',   color: 'default', icon: <ErrorIcon        sx={{ fontSize: 14 }} /> },
  cancelled: { label: 'Cancelled', color: 'default', icon: <ErrorIcon        sx={{ fontSize: 14 }} /> },
};

const ACTIVE_STATUSES   = ['pending'];
const HISTORY_STATUSES  = ['completed', 'failed', 'expired', 'cancelled'];

function normalizeSessionStatus(status) {
  const value = String(status || '').toLowerCase();
  if (['passed', 'completed', 'verified'].includes(value)) return 'completed';
  if (['failed', 'denied'].includes(value)) return 'failed';
  if (value === 'expired') return 'expired';
  if (['cancelled', 'canceled'].includes(value)) return 'cancelled';
  return 'pending';
}

function normalizeFlowSession(session) {
  const sessionId = session?.instance_id || session?.id || session?.session_id;
  if (!sessionId) return session;
  const context = session.context_data || session.context || {};
  return {
    ...session,
    session_id: sessionId,
    status: normalizeSessionStatus(session.status === 'awaiting_wallet' ? 'pending' : session.status),
    purpose: session.purpose || session.external_reference || context.purpose || context.external_reference || 'Credential verification',
    qr_code_data: session.qr_code_data || context.qr_code_data,
    request_uri: session.request_uri || context.request_uri,
    dc_api_request_url: session.dc_api_request_url || `/v1/flows/instances/${encodeURIComponent(sessionId)}/request?transport=dc_api`,
    dc_api_submit_url: session.dc_api_submit_url || `/v1/flows/instances/${encodeURIComponent(sessionId)}/submit/dc-api`,
  };
}

function isVerificationFlowInstance(session = {}) {
  const metadata = session.metadata || {};
  const context = session.context_data || session.context || {};
  const values = [
    session.flow_type,
    metadata.flow_type,
    metadata.flow_definition_reference,
    context.flow_type,
    context.protocol_flow_type,
    context.flow_definition_reference,
  ].map((value) => String(value || '').toLowerCase());

  return values.some((value) => (
    value.includes('verification')
    || value.includes('oid4vp')
    || value.includes('presentation')
    || value === '__verification__'
  ));
}

// â”€â”€â”€ Helpers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

function StatusChip({ status }) {
  const normalized = normalizeSessionStatus(status);
  const cfg = STATUS_CHIP[normalized] || { label: status, color: 'default' };
  return (
    <Chip
      size="small"
      label={cfg.label}
      color={cfg.color}
      icon={cfg.icon}
    />
  );
}

function TabPanel({ children, value, index }) {
  return (
    <div role="tabpanel" hidden={value !== index}>
      {value === index && <Box>{children}</Box>}
    </div>
  );
}

function formatDate(iso) {
  if (!iso) return 'â€”';
  return new Date(iso).toLocaleString();
}

const formatSessionReference = (id) => formatOfficialReference(id, 'record');

function VerificationSessionManager({ organizationId }) {
  // Sessions state
  const [sessions, setSessions] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [tabIndex, setTabIndex] = useState(0);
  const sessionsRequest = useRef(0);

  // Detail drawer state
  const [detailSession, setDetailSession] = useState(null);
  const [detailOpen, setDetailOpen] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState(null);
  const detailRequest = useRef(0);

  useEffect(() => {
    detailRequest.current += 1;
    setDetailOpen(false);
    setDetailSession(null);
    return () => { detailRequest.current += 1; };
  }, [organizationId]);

  // â”€â”€ Data fetching â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  const fetchSessions = useCallback(async () => {
    const request = ++sessionsRequest.current;
    if (!organizationId) {
      setSessions([]);
      setError(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const flowData = await listFlowExecutions(null, { organization_id: organizationId });
      if (sessionsRequest.current !== request) return;
      const flowSessions = flowData
        .filter(isVerificationFlowInstance)
        .map(normalizeFlowSession);
      setSessions(flowSessions);
    } catch (err) {
      if (sessionsRequest.current === request) {
        setSessions([]);
        setError(err.message || 'Failed to load verification sessions');
      }
    } finally {
      if (sessionsRequest.current === request) setLoading(false);
    }
  }, [organizationId]);

  useEffect(() => {
    setSessions([]);
    fetchSessions();
    return () => { sessionsRequest.current += 1; };
  }, [fetchSessions]);

  // â”€â”€ Filtered session lists â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  const activeSessions  = sessions.filter((s) => ACTIVE_STATUSES.includes(normalizeSessionStatus(s.status)));
  const historySessions = sessions.filter((s) => HISTORY_STATUSES.includes(normalizeSessionStatus(s.status)));

  // â”€â”€ Detail handlers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  const openDetail = async (session) => {
    const request = ++detailRequest.current;
    setDetailSession(session);
    setDetailOpen(true);
    setDetailError(null);
    const needsResult = ['completed', 'failed'].includes(normalizeSessionStatus(session.status));
    setDetailLoading(needsResult);
    if (!needsResult) return;
    try {
      const result = await getVerificationFlowResult(session.session_id);
      if (result?.instance_id !== session.session_id) {
        throw new Error('Verification result belongs to a different session');
      }
      if (detailRequest.current !== request) return;
      setDetailSession({ ...session, result });
    } catch (err) {
      if (detailRequest.current === request) {
        setDetailError(err.message || 'Failed to load the verification result');
      }
    } finally {
      if (detailRequest.current === request) setDetailLoading(false);
    }
  };

  const closeDetail = () => {
    detailRequest.current += 1;
    setDetailOpen(false);
    setDetailSession(null);
  };

  // â”€â”€ Render â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  const renderSessionTable = (rows) => (
    <TableContainer>
      <Table size="small">
        <TableHead>
          <TableRow>
            <TableCell>Session Reference</TableCell>
            <TableCell>Purpose</TableCell>
            <TableCell>Status</TableCell>
            <TableCell>Created</TableCell>
            <TableCell>Updated</TableCell>
            <TableCell align="right">Actions</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {rows.length === 0 ? (
            <TableRow>
              <TableCell colSpan={6} align="center" sx={{ py: 4 }}>
                <Typography variant="body2" color="text.secondary">
                  No sessions
                </Typography>
              </TableCell>
            </TableRow>
          ) : (
            rows.map((session) => (
              <TableRow key={session.session_id} data-flow-instance-id={session.session_id} hover>
                <TableCell>
                  <Tooltip title={formatSessionReference(session.session_id)}>
                    <Typography variant="body2" sx={{ fontFamily: 'monospace' }}>
                      {formatSessionReference(session.session_id)}
                    </Typography>
                  </Tooltip>
                </TableCell>
                <TableCell>{session.purpose || 'â€”'}</TableCell>
                <TableCell><StatusChip status={session.status} /></TableCell>
                <TableCell>{formatDate(session.created_at)}</TableCell>
                <TableCell>{formatDate(session.updated_at)}</TableCell>
                <TableCell align="right">
                  {normalizeSessionStatus(session.status) === 'pending' && (session.qr_code_data || session.request_uri) && (
                    <Tooltip title="Show QR code">
                      <IconButton
                        size="small"
                        aria-label="Show QR code"
                        onClick={() => openDetail(session)}
                      >
                        <QrCode2Icon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                  )}
                  {normalizeSessionStatus(session.status) !== 'pending' && (
                    <Tooltip title="View details">
                      <IconButton
                        size="small"
                        aria-label="View session details"
                        onClick={() => openDetail(session)}
                      >
                        <VisibilityIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                  )}
                </TableCell>
              </TableRow>
            ))
          )}
        </TableBody>
      </Table>
    </TableContainer>
  );

  return (
    <Box>
      {/* Header */}
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
        <Typography variant="h5">Verification Sessions</Typography>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <Tooltip title="Refresh">
            <span>
              <IconButton
                onClick={fetchSessions}
                disabled={loading}
              >
                <RefreshIcon />
              </IconButton>
            </span>
          </Tooltip>
        </Box>
      </Box>

      <Typography variant="body2" color="text.secondary" sx={{ mb: 3 }}>
        Start new verifications from the application configured for the Flow. You can review existing sessions here.
      </Typography>

      {error && (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError(null)}>
          {error}
        </Alert>
      )}

      {/* Session Tabs */}
      <Paper>
        <Tabs
          value={tabIndex}
          onChange={(_, v) => setTabIndex(v)}
          sx={{ borderBottom: 1, borderColor: 'divider', px: 2 }}
        >
          <Tab label={`Active (${activeSessions.length})`} />
          <Tab label={`History (${historySessions.length})`} />
        </Tabs>

        {loading ? (
          <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}>
            <CircularProgress />
          </Box>
        ) : (
          <>
            <TabPanel value={tabIndex} index={0}>
              {renderSessionTable(activeSessions)}
            </TabPanel>
            <TabPanel value={tabIndex} index={1}>
              {renderSessionTable(historySessions)}
            </TabPanel>
          </>
        )}
      </Paper>

      <Dialog
        open={detailOpen}
        onClose={closeDetail}
        maxWidth="sm"
        fullWidth
      >
        <DialogTitle>
          Session Details
        </DialogTitle>
        <DialogContent>
          {detailSession && (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              <Box sx={{ display: 'flex', gap: 1 }}>
                <StatusChip status={detailSession.status} />
                {detailSession.purpose && (
                  <Typography variant="body2">{detailSession.purpose}</Typography>
                )}
              </Box>

              {normalizeSessionStatus(detailSession.status) === 'pending' && (detailSession.qr_code_data || detailSession.request_uri) && (
                <QRDisplayStep session={detailSession} onComplete={(completed) => {
                  if (completed.instance_id !== detailSession.session_id) return;
                  setDetailSession({ ...normalizeFlowSession(completed), result: completed });
                  fetchSessions();
                }} />
              )}

              {detailLoading && <CircularProgress size={24} aria-label="Loading verification result" />}
              {detailError && <Alert severity="error">{detailError}</Alert>}
              {!detailLoading && !detailError && normalizeSessionStatus(detailSession.status) !== 'pending' && (
                <VerificationResultSummary session={detailSession} />
              )}

              <Box>
                <Typography variant="caption" color="text.secondary">
                  Created: {formatDate(detailSession.created_at)}
                </Typography>
                <br />
                <Typography variant="caption" color="text.secondary">
                  Updated: {formatDate(detailSession.updated_at)}
                </Typography>
              </Box>
              <Box component="details">
                <Box component="summary" sx={{ cursor: 'pointer', typography: 'body2', color: 'text.secondary' }}>
                  Session reference
                </Box>
                <Typography component="p" variant="caption" color="text.secondary" sx={{ mt: 1, overflowWrap: 'anywhere' }}>
                  Session ID: {detailSession.session_id}
                </Typography>
              </Box>
            </Box>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={closeDetail}>Close</Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}

export default VerificationSessionManager;
