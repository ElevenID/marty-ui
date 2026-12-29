import { describe, expect, it } from 'vitest';
import { http, HttpResponse } from 'msw';
import { server } from '@test/mocks/server';
import { getMyPermissions } from '../rbacApi';

describe('current member permissions', () => {
  it('requests the active organization and preserves the effective grants', async () => {
    const grants = { permissions: ['team:view'], roles: [{ id: 'staff', name: 'Staff' }] };
    server.use(http.get('*/v1/organizations/org-current/members/me/permissions', () => HttpResponse.json(grants)));
    expect(await getMyPermissions(' org-current ')).toEqual(grants);
  });

  it('propagates a denied permission read to the console guard', async () => {
    server.use(http.get('*/v1/organizations/org-denied/members/me/permissions', () =>
      HttpResponse.json({ message: 'Forbidden' }, { status: 403 })));
    await expect(getMyPermissions('org-denied')).rejects.toMatchObject({ status: 403 });
  });
});
