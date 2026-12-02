const { test, expect } = require('@playwright/test');

const API_BASE = (process.env.API_URL || 'http://localhost:8000').replace(/\/$/, '');
const API_URL = API_BASE.endsWith('/api') ? API_BASE : `${API_BASE}/api`;

test.describe('Onboarding API Integration', () => {
  test('onboarding status endpoint should return proper structure', async ({ page }) => {
    // Test the API endpoint directly
    const response = await page.request.get(`${API_URL}/onboarding/status`, {
      headers: {
        'Accept': 'application/json',
      },
    });

    // Should return 401 without auth or 200 with proper structure
    const status = response.status();
    expect([200, 401, 403]).toContain(status);

    if (status === 200) {
      const data = await response.json();
      expect(data).toHaveProperty('needs_onboarding');
    }
  });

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
