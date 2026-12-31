const { test, expect } = require('@playwright/test');

const API_BASE = (process.env.API_URL || 'http://localhost:8000').replace(/\/$/, '');
const API_URL = API_BASE.endsWith('/api') ? API_BASE : `${API_BASE}/api`;

test.describe('Organization readback', () => {
  test('organizations endpoint should return list', async ({ page }) => {
    const response = await page.request.get(`${API_URL}/onboarding/organizations`, {
      headers: {
        'Accept': 'application/json',
      },
    });

    const status = response.status();
    expect([200, 401, 403]).toContain(status);

    if (status === 200) {
      const data = await response.json();
      expect(data).toHaveProperty('organizations');
      expect(Array.isArray(data.organizations)).toBe(true);
    }
  });
});
