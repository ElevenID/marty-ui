/** @param {URLSearchParams} params */
export function getInviteAcceptJoinUrl(params) {
  const tokens = params.getAll('token');
  const token = tokens.length === 1 && tokens[0].trim();
  return token ? `/organizations/join?inviteToken=${encodeURIComponent(token)}` : null;
}

export const JOIN_ORGANIZATION_INVITE_STATES = {
  LOADING: 'loading',
  VALID: 'valid',
  ERROR: 'error',
};
