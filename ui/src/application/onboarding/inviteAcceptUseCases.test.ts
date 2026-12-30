import { expect, it, vi } from 'vitest';
import { validateJoinOrganizationInvitation } from './inviteAcceptUseCases';

it('shows a preview for one valid invitation without assuming membership', async () => {
  const invitation = { valid: true, organization_id: 'org-1', organization_name: 'Acme' };
  const validateJoinCode = vi.fn().mockResolvedValue(invitation);
  const result = await validateJoinOrganizationInvitation({ inviteToken: 'ABCD1234', validateJoinCode, getErrorMessage: vi.fn() });
  expect(validateJoinCode).toHaveBeenCalledExactlyOnceWith('ABCD1234');
  expect(result).toEqual({ inviteState: 'valid', invitation, error: null });
});

it.each([{ valid: false }, { valid: true }, { valid: true, expired: true, organization_id: 'org' }])(
  'rejects an invalid, incomplete or expired preview %o',
  async response => {
    const result = await validateJoinOrganizationInvitation({
      inviteToken: 'ABCD1234',
      validateJoinCode: vi.fn().mockResolvedValue(response),
      getErrorMessage: (error: Error) => error.message,
    });
    expect(result).toMatchObject({ inviteState: 'error', invitation: null });
  },
);
