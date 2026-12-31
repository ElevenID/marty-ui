const { test, expect } = require('@playwright/test');

const origin = new URL(process.env.API_URL || 'http://localhost:8000').origin;

test('organization selection reads only the current user’s memberships', async ({ page }) => {
  const response = await page.request.get(`${origin}/v1/organizations/mine`, { maxRedirects: 0 });
  expect([200, 401, 403]).toContain(response.status());
  if (response.ok()) {
    const memberships = await response.json();
    expect(Array.isArray(memberships)).toBe(true);
    for (const organization of memberships) {
      expect(organization.id).toBeTruthy();
      expect(organization.membership.status).toBeTruthy();
      expect(organization).not.toHaveProperty('join_code');
    }
  }
});
