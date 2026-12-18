/**
 * Validation Rules Step - Trust Profile Wizard
 * 
 * Configure cryptographic and validation requirements.
 * This step is optional with sensible defaults.
 */

import { useEffect, useMemo, useState } from 'react';
import {
  Box,
  Typography,
  FormControl,
  FormGroup,
  FormControlLabel,
  Checkbox,
  InputLabel,
  Select,
  MenuItem,
  FormHelperText,
  Alert,
  Divider,
  Button,
  Chip,
  Collapse,
  TextField,
} from '@mui/material';
import SecurityIcon from '@mui/icons-material/Security';
import RestartAltIcon from '@mui/icons-material/RestartAlt';
import ExpandMoreIcon from '@mui/icons-material/ExpandMore';
import ExpandLessIcon from '@mui/icons-material/ExpandLess';
import { useTranslation } from 'react-i18next';
import CertificatePolicyFields from '../CertificatePolicyFields';

import {
  TRUST_PROFILE_ALLOWED_ALGORITHMS as ALGORITHMS,
  getAllowedAlgorithmsForFramework,
  isFrameworkAlgorithmSelectionLocked,
  normalizeTrustProfileAllowedAlgorithms,
} from '../trustProfileFormatCatalog';

const KEY_SIZES = [
  { value: 2048, label: '2048 bits' },
  { value: 3072, label: '3072 bits' },
  { value: 4096, label: '4096 bits' },
];

const REVOCATION_MODES = [
  { value: 'HARD_FAIL', label: 'Hard fail if revocation cannot be checked' },
  { value: 'SOFT_FAIL', label: 'Allow temporary degradation if revocation is unavailable' },
  { value: 'OFF', label: 'Skip revocation checks' },
];

const CLOCK_SKEW_OPTIONS = [
  { value: 0, label: 'No clock skew' },
  { value: 60, label: '1 minute' },
  { value: 300, label: '5 minutes' },
  { value: 900, label: '15 minutes' },
];

const FRESHNESS_WINDOW_OPTIONS = [
  { value: 3600, label: '1 hour' },
  { value: 21600, label: '6 hours' },
  { value: 86400, label: '24 hours' },
  { value: 604800, label: '7 days' },
];

function haveSameValues(left = [], right = []) {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

const ValidationRulesStep = ({ data, onChange, preserveStoredRules = false }) => {
  const { t } = useTranslation('console');
  const [showAdvanced, setShowAdvanced] = useState(false);

  const frameworkType = data.framework_type || 'custom';
  const algorithmSelectionLocked = isFrameworkAlgorithmSelectionLocked(frameworkType);
  const defaultRules = useMemo(() => ({
    allowed_algorithms: getAllowedAlgorithmsForFramework(frameworkType),
    allow_self_signed: false,
    min_key_size: 2048,
    min_key_size_rsa: 2048,
    min_key_size_ec: 256,
    max_chain_depth: 5,
    require_key_usage: true,
  }), [frameworkType]);
  const rules = {
    ...defaultRules,
    ...(data.validation_rules || {}),
    allowed_algorithms: preserveStoredRules ? (data.validation_rules?.allowed_algorithms || []) : getAllowedAlgorithmsForFramework(
      frameworkType,
      data.validation_rules?.allowed_algorithms,
    ),
  };
  const revocationPolicy = { check_mode: 'HARD_FAIL', check_crl: false, check_ocsp: false, check_status_list: true, ...(data.revocation_policy || {}) };
  const timePolicy = {
    require_not_before: true,
    require_expiration: true,
    clock_skew_seconds: 300,
    require_freshness: false,
    freshness_window_seconds: 86400,
    ...(data.time_policy || {}),
  };
  useEffect(() => {
    if (preserveStoredRules || !algorithmSelectionLocked) {
      return;
    }

    const currentAlgorithms = normalizeTrustProfileAllowedAlgorithms(data.validation_rules?.allowed_algorithms);
    const frameworkAlgorithms = getAllowedAlgorithmsForFramework(frameworkType);

    if (haveSameValues(currentAlgorithms, frameworkAlgorithms)) {
      return;
    }

    onChange({
      validation_rules: {
        ...defaultRules,
        ...(data.validation_rules || {}),
        allowed_algorithms: frameworkAlgorithms,
      },
    });
  }, [algorithmSelectionLocked, data.validation_rules, defaultRules, frameworkType, onChange, preserveStoredRules]);

  const handleAlgorithmToggle = (algorithm) => {
    if (algorithmSelectionLocked) {
      return;
    }

    const current = rules.allowed_algorithms || [];
    const updated = current.includes(algorithm)
      ? current.filter((a) => a !== algorithm)
      : [...current, algorithm];
    onChange({ validation_rules: { ...rules, allowed_algorithms: updated } });
  };

  const handleRuleChange = (key, value) => {
    onChange({ validation_rules: { ...rules, [key]: value } });
  };

  const handleResetDefaults = () => {
    onChange({ validation_rules: defaultRules });
  };

  const handleRevocationChange = (event) => {
    onChange({
      revocation_policy: {
        ...revocationPolicy,
        check_mode: event.target.value,
      },
    });
  };

  const handleTimePolicyChange = (updates) => {
    onChange({
      time_policy: {
        ...timePolicy,
        ...updates,
        ...(updates.require_freshness === false || updates.freshness_window_seconds !== undefined ? { max_credential_age_seconds: undefined } : {}),
      },
    });
  };

  return (
    <Box>
      <CertificatePolicyFields value={data.certificate_policy} onChange={(certificate_policy) => onChange({ certificate_policy })} />
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1 }}>
        <SecurityIcon />
        <Typography variant="h6">
          {t('wizards.trustProfile.validationRulesStep.title')}
        </Typography>
        <Chip
          label={t('wizards.trustProfile.validationRulesStep.optionalChip')}
          size="small"
          color="default"
          variant="outlined"
        />
      </Box>
      <Typography color="text.secondary" component="p" sx={{ marginBottom: '16px' }}>
        {t('wizards.trustProfile.validationRulesStep.description')}
      </Typography>

      {algorithmSelectionLocked ? (
        <Alert severity="info" sx={{ mb: 3 }}>
          <Typography variant="body2" gutterBottom>
            <strong>
              {t('wizards.trustProfile.validationRulesStep.frameworkLockedAlert.title', {
                framework: t(`wizards.trustProfile.frameworkLabels.${frameworkType}`),
              })}
            </strong>
          </Typography>
          <Typography variant="caption" color="text.secondary">
            {t('wizards.trustProfile.validationRulesStep.frameworkLockedAlert.description')}
          </Typography>
        </Alert>
      ) : (
        <Alert severity="success" sx={{ mb: 3 }}>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <Box>
              <Typography variant="body2" gutterBottom>
                <strong>{t('wizards.trustProfile.validationRulesStep.defaultsAlert.title')}</strong>
              </Typography>
              <Typography variant="caption" color="text.secondary">
                {t('wizards.trustProfile.validationRulesStep.defaultsAlert.description')}
              </Typography>
            </Box>
            <Button
              size="small"
              startIcon={<RestartAltIcon />}
              onClick={handleResetDefaults}
            >
              {t('wizards.trustProfile.validationRulesStep.resetDefaults')}
            </Button>
          </Box>
        </Alert>
      )}

      {/* Allowed Algorithms */}
      <FormControl component="fieldset" fullWidth sx={{ mb: 3 }}>
        <Typography variant="subtitle2" gutterBottom>
          {t('wizards.trustProfile.validationRulesStep.allowedAlgorithms.title')}
        </Typography>
        <FormHelperText sx={{ mt: 0, mb: 1 }}>
          {algorithmSelectionLocked
            ? t('wizards.trustProfile.validationRulesStep.allowedAlgorithms.helperLocked', {
                defaultValue: 'This framework restricts signing algorithms. Choose Custom to edit them.',
              })
            : t('wizards.trustProfile.validationRulesStep.allowedAlgorithms.helper')}
        </FormHelperText>
        <FormGroup>
          <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 1 }}>
            {ALGORITHMS.map((alg) => (
              <FormControlLabel
                key={alg.value}
                control={
                  <Checkbox
                    checked={(rules.allowed_algorithms || []).includes(alg.value)}
                    onChange={() => handleAlgorithmToggle(alg.value)}
                    disabled={algorithmSelectionLocked}
                    slotProps={{ input: { 'data-testid': `wizard.trustProfile.algorithm.${alg.value}` } }}
                  />
                }
                label={alg.label}
              />
            ))}
          </Box>
        </FormGroup>
      </FormControl>

      {/* Advanced Options Toggle */}
      <Box sx={{ mt: 3 }}>
        <Button
          fullWidth
          variant="outlined"
          onClick={() => setShowAdvanced(!showAdvanced)}
          endIcon={showAdvanced ? <ExpandLessIcon /> : <ExpandMoreIcon />}
        >
          {t('wizards.trustProfile.validationRulesStep.advanced.toggle', {
            action: showAdvanced
              ? t('wizards.trustProfile.validationRulesStep.advanced.hide')
              : t('wizards.trustProfile.validationRulesStep.advanced.show'),
          })}
        </Button>

        <Collapse in={showAdvanced}>
          <Box sx={{ mt: 2 }}>
            <Divider sx={{ my: 3 }} />

            {/* Key Size Constraints */}
            <FormControl fullWidth sx={{ mb: 3 }}>
              <InputLabel>{t('wizards.trustProfile.validationRulesStep.keySize.label')}</InputLabel>
              <Select
                value={rules.min_key_size_rsa ?? rules.min_key_size ?? 2048}
                onChange={(e) => handleRuleChange('min_key_size_rsa', Number(e.target.value))}
                label={t('wizards.trustProfile.validationRulesStep.keySize.label')}
              >
                {KEY_SIZES.map((size) => (
                  <MenuItem key={size.value} value={size.value}>
                    {size.label}
                  </MenuItem>
                ))}
              </Select>
              <FormHelperText>
                {t('wizards.trustProfile.validationRulesStep.keySize.helper')}
              </FormHelperText>
            </FormControl>

            <Divider sx={{ my: 3 }} />

            <TextField fullWidth type="number" label="Minimum EC key size" value={rules.min_key_size_ec ?? 256} onChange={(event) => handleRuleChange('min_key_size_ec', Number(event.target.value))} slotProps={{ htmlInput: { min: 1, max: 65535 } }} sx={{ mb: 2 }} />
            <TextField fullWidth type="number" label="Maximum certificate chain depth" helperText="Includes the signer, intermediates, and approved root." value={rules.max_chain_depth ?? 5} onChange={(event) => handleRuleChange('max_chain_depth', Number(event.target.value))} slotProps={{ htmlInput: { min: 1, max: 255 } }} sx={{ mb: 3 }} />
            <FormControl fullWidth sx={{ mb: 3 }}>
              <InputLabel>{t(
                'wizards.trustProfile.validationRulesStep.revocation.label',
                { defaultValue: 'Revocation strategy' },
              )}</InputLabel>
              <Select
                value={revocationPolicy.check_mode || 'HARD_FAIL'}
                onChange={handleRevocationChange}
                label={t(
                  'wizards.trustProfile.validationRulesStep.revocation.label',
                  { defaultValue: 'Revocation strategy' },
                )}
                data-testid="wizard.trustProfile.revocationStrategy"
              >
                {REVOCATION_MODES.map((mode) => (
                  <MenuItem key={mode.value} value={mode.value}>
                    {mode.label}
                  </MenuItem>
                ))}
              </Select>
              <FormGroup>
                {[
                  ['check_crl', 'Require certificate CRL evidence'],
                  ['check_ocsp', 'Require certificate OCSP evidence'],
                  ['check_status_list', 'Require authenticated credential status'],
                ].map(([field, label]) => <FormControlLabel key={field} label={label} control={<Checkbox checked={revocationPolicy[field]} onChange={(event) => onChange({ revocation_policy: { ...revocationPolicy, [field]: event.target.checked } })} />} />)}
              </FormGroup>
              <TextField
                type="number" label="Status cache lifetime (seconds)"
                value={revocationPolicy.cache_ttl_seconds ?? 3600}
                inputProps={{ min: 0, step: 1 }}
                onChange={(event) => onChange({ revocation_policy: { ...revocationPolicy, cache_ttl_seconds: Number(event.target.value) } })}
                helperText="A zero lifetime requires a current lookup; cached clear status cannot extend authenticated evidence expiry."
                sx={{ my: 2 }}
              />
              {(revocationPolicy.check_crl || revocationPolicy.check_ocsp) && <Alert severity="info">The selected verifier must provide certificate revocation evidence. The current mdoc Flow consumer cannot satisfy required CRL or OCSP checks.</Alert>}
              <FormHelperText>
                {t(
                  'wizards.trustProfile.validationRulesStep.revocation.helper',
                  { defaultValue: 'Define how strictly verification should react when revocation information is missing or stale.' },
                )}
              </FormHelperText>
            </FormControl>

            <FormControl fullWidth sx={{ mb: 3 }}>
              <InputLabel>{t(
                'wizards.trustProfile.validationRulesStep.timePolicy.clockSkewLabel',
                { defaultValue: 'Clock skew tolerance' },
              )}</InputLabel>
              <Select
                value={timePolicy.clock_skew_seconds ?? 300}
                onChange={(event) => handleTimePolicyChange({ clock_skew_seconds: Number(event.target.value) })}
                label={t(
                  'wizards.trustProfile.validationRulesStep.timePolicy.clockSkewLabel',
                  { defaultValue: 'Clock skew tolerance' },
                )}
                data-testid="wizard.trustProfile.clockSkew"
              >
                {CLOCK_SKEW_OPTIONS.map((option) => (
                  <MenuItem key={option.value} value={option.value}>
                    {option.label}
                  </MenuItem>
                ))}
              </Select>
              <FormHelperText>
                {t(
                  'wizards.trustProfile.validationRulesStep.timePolicy.clockSkewHelper',
                  { defaultValue: 'Allow bounded time drift between issuers, wallets, and verifier systems.' },
                )}
              </FormHelperText>
            </FormControl>

            {/* Additional Options */}
            <Typography variant="subtitle2" gutterBottom>
              {t('wizards.trustProfile.validationRulesStep.additionalSecurity.title')}
            </Typography>
            
            <FormGroup>
              {[
                ['require_not_before', 'Require credential validity start'],
                ['require_expiration', 'Require credential expiration'],
              ].map(([field, label]) => <FormControlLabel key={field} label={label} control={<Checkbox checked={timePolicy[field]} onChange={(event) => handleTimePolicyChange({ [field]: event.target.checked })} />} />)}
              <FormControlLabel
                control={
                  <Checkbox
                    checked={rules.allow_self_signed || false}
                    onChange={(e) => handleRuleChange('allow_self_signed', e.target.checked)}
                  />
                }
                label={t('wizards.trustProfile.validationRulesStep.additionalSecurity.allowSelfSigned.label')}
              />
              <FormHelperText sx={{ ml: 4, mt: -1, mb: 2 }}>
                {t('wizards.trustProfile.validationRulesStep.additionalSecurity.allowSelfSigned.helper')}
              </FormHelperText>

              <FormControlLabel
                control={
                  <Checkbox
                    checked={rules.require_key_usage !== false}
                    onChange={(e) => handleRuleChange('require_key_usage', e.target.checked)}
                  />
                }
                label={t('wizards.trustProfile.validationRulesStep.additionalSecurity.requireKeyUsage.label')}
              />
              <FormHelperText sx={{ ml: 4, mt: -1 }}>
                {t('wizards.trustProfile.validationRulesStep.additionalSecurity.requireKeyUsage.helper')}
              </FormHelperText>

              <FormControlLabel
                control={
                  <Checkbox
                    checked={timePolicy.require_freshness || false}
                    onChange={(event) => handleTimePolicyChange({ require_freshness: event.target.checked })}
                    data-testid="wizard.trustProfile.requireFreshness"
                  />
                }
                label={t(
                  'wizards.trustProfile.validationRulesStep.timePolicy.requireFreshnessLabel',
                  { defaultValue: 'Require credential freshness' },
                )}
              />
              <FormHelperText sx={{ ml: 4, mt: -1, mb: 2 }}>
                {t(
                  'wizards.trustProfile.validationRulesStep.timePolicy.requireFreshnessHelper',
                  { defaultValue: 'Reject credentials that are valid but older than your freshness window.' },
                )}
              </FormHelperText>

              <FormControl fullWidth sx={{ ml: 4 }} disabled={!timePolicy.require_freshness}>
                <InputLabel>{t(
                  'wizards.trustProfile.validationRulesStep.timePolicy.freshnessWindowLabel',
                  { defaultValue: 'Freshness window' },
                )}</InputLabel>
                <Select
                  value={timePolicy.freshness_window_seconds ?? 86400}
                  onChange={(event) => handleTimePolicyChange({ freshness_window_seconds: Number(event.target.value) })}
                  label={t(
                    'wizards.trustProfile.validationRulesStep.timePolicy.freshnessWindowLabel',
                    { defaultValue: 'Freshness window' },
                  )}
                  data-testid="wizard.trustProfile.freshnessWindow"
                >
                  {!FRESHNESS_WINDOW_OPTIONS.some((option) => option.value === timePolicy.freshness_window_seconds) && timePolicy.freshness_window_seconds !== undefined && <MenuItem value={timePolicy.freshness_window_seconds}>{timePolicy.freshness_window_seconds} seconds</MenuItem>}
                  {FRESHNESS_WINDOW_OPTIONS.map((option) => (
                    <MenuItem key={option.value} value={option.value}>
                      {option.label}
                    </MenuItem>
                  ))}
                </Select>
                <TextField type="number" label="Exact freshness window (seconds)"
                  value={timePolicy.freshness_window_seconds ?? 86400}
                  inputProps={{ min: 1, step: 1 }}
                  onChange={(event) => handleTimePolicyChange({ freshness_window_seconds: Number(event.target.value) })}
                  sx={{ mt: 2 }} />
                <FormHelperText>
                  {t(
                    'wizards.trustProfile.validationRulesStep.timePolicy.freshnessWindowHelper',
                    { defaultValue: 'How recent a credential must be when freshness is enforced.' },
                  )}
                </FormHelperText>
              </FormControl>
            </FormGroup>
          </Box>
        </Collapse>
      </Box>
    </Box>
  );
};

export default ValidationRulesStep;
