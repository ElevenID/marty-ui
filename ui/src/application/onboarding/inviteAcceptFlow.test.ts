import { expect, it } from 'vitest';
import { getInviteAcceptJoinUrl } from './inviteAcceptFlow';

it('keeps encoded separators inside the invitation value', () => {
  const params = new URLSearchParams({ token: 'a+b&orgId=other' });
  expect(getInviteAcceptJoinUrl(params)).toBe('/organizations/join?inviteToken=a%2Bb%26orgId%3Dother');
  expect(getInviteAcceptJoinUrl(new URLSearchParams('token=+'))).toBeNull();
});
