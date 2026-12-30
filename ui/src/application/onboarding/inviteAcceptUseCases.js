import { JOIN_ORGANIZATION_INVITE_STATES } from './inviteAcceptFlow';
import { getJoinOrganizationErrorText } from './joinOrganizationFlow';

export async function validateJoinOrganizationInvitation({ inviteToken, validateJoinCode, getErrorMessage }) {
  try {
    const invitation = await validateJoinCode(inviteToken);
    if (invitation?.valid !== true || invitation.expired || !invitation.organization_id) {
      throw new Error(invitation?.message || 'Invitation is invalid or expired');
    }
    return { inviteState: JOIN_ORGANIZATION_INVITE_STATES.VALID, invitation, error: null };
  } catch (error) {
    return {
      inviteState: JOIN_ORGANIZATION_INVITE_STATES.ERROR,
      invitation: null,
      error: getJoinOrganizationErrorText(error, getErrorMessage, 'Failed to validate invitation'),
    };
  }
}
