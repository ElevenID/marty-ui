import { Alert, Box, Button, FormControl, InputLabel, MenuItem, Select, Typography } from '@mui/material';

// A user must save this explicit selection. The verifier never supplies it for
// an old profile whose certificate policy is absent.
export const COMPATIBLE_CERTIFICATE_POLICY = Object.freeze({
  trust_anchor_validity: 'SUPPLIED_ONLY',
  trust_anchor_constraints: 'SUPPLIED_ONLY',
  direct_pin_self_signature: 'NOT_REQUIRED',
});

export default function CertificatePolicyFields({ value, onChange, disabled = false }) {
  return <Box sx={{ my: 3 }}>
    <Typography variant="subtitle2" gutterBottom>Certificate trust rules</Typography>
    {!value ? <Alert severity="warning" action={<Button disabled={disabled} onClick={() => onChange({ ...COMPATIBLE_CERTIFICATE_POLICY })}>Choose rules</Button>}>
      Certificate verification requires explicit anchor and pinned issuer rules. Review and save them to enable this profile.
    </Alert> : <>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>These rules apply only to certificates approved by this trust profile. Document signatures and certificate constraints remain verified.</Typography>
      {[
        ['trust_anchor_validity', 'Root certificate validity'],
        ['trust_anchor_constraints', 'Root certificate constraints'],
      ].map(([field, label]) => <FormControl fullWidth sx={{ mb: 2 }} key={field} disabled={disabled}>
        <InputLabel>{label}</InputLabel>
        <Select label={label} value={value[field]} onChange={(event) => onChange({ ...value, [field]: event.target.value })} data-testid={`certificatePolicy.${field}`}>
          <MenuItem value="SUPPLIED_ONLY">Check when included in the presented chain</MenuItem>
          <MenuItem value="ALWAYS">Always check the approved root</MenuItem>
        </Select>
      </FormControl>)}
      <FormControl fullWidth disabled={disabled}>
        <InputLabel>Pinned certificate self-signature</InputLabel>
        <Select label="Pinned certificate self-signature" value={value.direct_pin_self_signature} onChange={(event) => onChange({ ...value, direct_pin_self_signature: event.target.value })} data-testid="certificatePolicy.direct_pin_self_signature">
          <MenuItem value="NOT_REQUIRED">Exact approved certificate identity is sufficient</MenuItem>
          <MenuItem value="REQUIRE">Also require a valid self-signature</MenuItem>
        </Select>
      </FormControl>
    </>}
  </Box>;
}
