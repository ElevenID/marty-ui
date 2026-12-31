/**
 * Trust Profile creation coverage.
 *
 * These tests exercise the trust profile wizard end to end from the browser,
 * They do not call live external registry endpoints. Registry synchronization
 * is exercised through the same organization-scoped product API used by the UI.
 */
const { test, expect } = require('@playwright/test');

const SAMPLE_CERT_PEM = [
  '-----BEGIN CERTIFICATE-----',
  'MIIBszCCAVmgAwIBAgIUQ0VSVDEyMzQ1Njc4OTBBQkNERUZHSEkwCgYIKoZIzj0EAwIw',
  'EzERMA8GA1UEAwwIVGVzdCBSb290MB4XDTI2MDQxNDAwMDAwMFoXDTM2MDQxNDAwMDAw',
  'MFowEzERMA8GA1UEAwwIVGVzdCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE',
  'dGVzdGNlcnRpZmljYXRlYnl0ZXNmb3JwbGF5d3JpZ2h0Y292ZXJhZ2UxMjM0NTY3ODkw',
  'b2FhMEkwRwYDVR0RBEAwPoIQdHJ1c3Qtcm9vdC5leGFtcGxlhhB0cnVzdC5leGFtcGxl',
  'LmNvbYcEfwAAATAKBggqhkjOPQQDAgNIADBFAiEA1m1aR2dnVXlZZVZTdFJvb3QxMjM0',
  'NTY3ODkwQUJDRCICIDJ0ZXN0cm9vdGJ5dGVzZm9yZTI2MDE0cGxheXdyaWdodA==',
  '-----END CERTIFICATE-----',
].join('\n');

const SECOND_CERT_PEM = SAMPLE_CERT_PEM.replace('Q0VSVDEyMzQ1Njc4OTBBQkNERUZHSEkw', 'QU5PVEhFUkNFUlQxMjM0NTY3ODkwQUJD');
const THIRD_CERT_PEM = SAMPLE_CERT_PEM.replace('Q0VSVDEyMzQ1Njc4OTBBQkNERUZHSEkw', 'VEhJUkRDRVJUMTIzNDU2Nzg5MEFCQ0RF');

function uniqueProfileName(prefix) {
  return `${prefix} ${Date.now()}-${Math.floor(Math.random() * 1000)}`;
}

async function bootstrapVendorSession(page) {
  const organization = {
    id: 'org-playwright', name: 'Playwright Org',
    membership: { status: 'active', roles: [{ name: 'vendor' }], has_org_console_access: true },
  };

  await page.addInitScript((orgId) => {
    window.localStorage.setItem('activeOrgId', orgId);
  }, organization.id);

  await page.route('**/v1/auth/me', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        authenticated: true,
        user: {
          user_id: 'user-playwright-vendor',
          email: 'vendor@example.test',
          given_name: 'Playwright',
          family_name: 'Vendor',
          roles: ['vendor'],
          organization_id: organization.id,
          organization_name: organization.name,
          organization: {
            [organization.id]: { name: organization.name },
          },
        },
      }),
    });
  });

  await page.route('**/v1/organizations/mine', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify([organization]),
    });
  });

  await page.route('**/v1/me/preferences', async (route) => {
    const method = route.request().method();
    if (method === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          last_view_mode: 'org_admin',
          last_active_org_id: organization.id,
        }),
      });
      return;
    }

    if (method === 'PUT') {
      const payload = route.request().postDataJSON();
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(payload),
      });
      return;
    }

    await route.continue();
  });
}

async function loginAndOpenWizard(page) {
  await bootstrapVendorSession(page);
  await page.goto('/console/org/trust/profiles/new');
  await expect(page.getByText('Build Trust Profile')).toBeVisible();
}

async function completeBasics(page, profileName, description = 'Playwright trust profile coverage') {
  await page.getByTestId('wizard.trustProfile.name').fill(profileName);
  await page.getByTestId('wizard.trustProfile.description').fill(description);
  await page.getByTestId('wizard.trustProfile.next').click();
  await expect(page.getByRole('heading', { name: 'Trust Sources' })).toBeVisible();
}

async function goToReview(page) {
  await page.getByTestId('wizard.trustProfile.next').click();
  await expect(page.getByRole('heading', { name: 'Cryptographic Policy' })).toBeVisible();
  await page.getByTestId('wizard.trustProfile.skip').click();
  await expect(page.getByRole('heading', { name: 'Review & Activate' })).toBeVisible();
}

async function submitWizard(page) {
  await page.getByTestId('wizard.trustProfile.submit').click();
  await expect(page.getByTestId('wizard.trustProfile.success')).toBeVisible();
}

async function configureSubmissionMocks(page) {
  const createdProfiles = [];
  const linkedIssuers = [];
  const syncedProfiles = [];

  await page.route('**/v1/trust-profiles', async (route) => {
    if (route.request().method() !== 'POST') {
      await route.continue();
      return;
    }

    const payload = route.request().postDataJSON();
    createdProfiles.push(payload);
    await route.fulfill({
      status: 201,
      contentType: 'application/json',
      body: JSON.stringify({
        id: `tp-${createdProfiles.length}`,
        name: payload.name,
        status: payload.status || 'active',
        ...payload,
      }),
    });
  });

  await page.route('**/v1/trust-profiles/*/issuers', async (route) => {
    if (route.request().method() !== 'POST') {
      await route.continue();
      return;
    }

    const payload = route.request().postDataJSON();
    linkedIssuers.push(payload);
    await route.fulfill({
      status: 201,
      contentType: 'application/json',
      body: JSON.stringify({ id: `issuer-${linkedIssuers.length}`, ...payload }),
    });
  });

  await page.route('**/v1/trust-profiles/*/registry-sync', async (route) => {
    if (route.request().method() !== 'POST') {
      await route.continue();
      return;
    }
    const profileId = new URL(route.request().url()).pathname.split('/').at(-2);
    syncedProfiles.push(profileId);
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        trust_profile_id: profileId,
        sources: [{
          url: 'https://registry.example.test/v1/trust-registry/sync',
          protocol: 'MARTY_TRUST_REGISTRY_SYNC_V1',
          sequence: 1,
          csca_entries: 1,
          dsc_entries: 0,
          synchronized_at: '2026-08-07T12:00:00Z',
        }],
        synchronized_at: '2026-08-07T12:00:00Z',
      }),
    });
  });

  return { createdProfiles, linkedIssuers, syncedProfiles };
}

test.describe('Trust Profile Wizard', () => {
  test('creates a trust profile with a DID issuer and custom cryptographic policy', async ({ page }) => {
    const { createdProfiles, linkedIssuers } = await configureSubmissionMocks(page);
    const profileName = uniqueProfileName('Playwright DID Trust');

    await loginAndOpenWizard(page);
    await completeBasics(page, profileName, 'Covers manual DID issuer entry');

    await page.getByTestId('wizard.trustProfile.issuerDid').fill('did:web:issuer.example.com');
    await page.getByLabel('Name').fill('Issuer Example');
    await page.getByLabel('Country').fill('US');
    await page.getByLabel('Credential Types').fill('MDOC|SD_JWT_VC');
    await page.getByTestId('wizard.trustProfile.addIssuer').click();
    await expect(page.getByText('did:web:issuer.example.com', { exact: true })).toBeVisible();

    await page.getByTestId('wizard.trustProfile.next').click();
    await expect(page.getByRole('heading', { name: 'Cryptographic Policy' })).toBeVisible();

    await page.getByRole('button', { name: /show advanced options/i }).click();
    await page.getByRole('checkbox', { name: /allow self-signed/i }).check();
    await page.getByRole('checkbox', { name: /require.*key usage/i }).uncheck();

    await page.getByTestId('wizard.trustProfile.next').click();
    await expect(page.getByRole('heading', { name: 'Review & Activate' })).toBeVisible();
    await expect(page.getByText(profileName)).toBeVisible();
    await expect(page.getByText('did:web:issuer.example.com')).toBeVisible();

    await submitWizard(page);

    expect(createdProfiles).toHaveLength(1);
    expect(createdProfiles[0]).toMatchObject({
      name: profileName,
      supported_formats: ['VC_JWT', 'SD_JWT_VC', 'MDOC'],
      validation_rules: expect.objectContaining({
        allow_self_signed: true,
        require_key_usage: false,
      }),
    });

    expect(linkedIssuers).toEqual([
      expect.objectContaining({
        issuer_did: 'did:web:issuer.example.com',
        name: 'Issuer Example',
      }),
    ]);
  });

  test('creates a trust profile with X.509 sources from manual, file, and mocked URL imports', async ({ page }) => {
    const { createdProfiles, linkedIssuers } = await configureSubmissionMocks(page);
    const profileName = uniqueProfileName('Playwright X509 Trust');

    await page.route('https://example.test/trust-roots.pem', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/x-pem-file',
        body: THIRD_CERT_PEM,
      });
    });

    await loginAndOpenWizard(page);
    await completeBasics(page, profileName, 'Covers X.509 manual and bulk imports');

    await page.locator('main').getByRole('combobox').first().click();
    await page.getByRole('option', { name: 'X.509 Certificate' }).click();

    await page.getByTestId('wizard.trustProfile.certPem').fill(SAMPLE_CERT_PEM);
    await page.getByLabel('Name').fill('Manual Root CA');
    await page.getByLabel('Country').fill('US');
    await page.getByLabel('Credential Types').fill('MDOC');
    await page.getByTestId('wizard.trustProfile.addIssuer').click();

    await page.locator('input[type="file"]').setInputFiles({
      name: 'roots.pem',
      mimeType: 'application/x-pem-file',
      buffer: Buffer.from(SECOND_CERT_PEM),
    });

    await page.getByPlaceholder('https://example.com/trusted-issuers.csv').fill('https://example.test/trust-roots.pem');
    await page.getByRole('button', { name: 'Import URL' }).click();

    await expect(page.getByText('Imported 1 issuer(s).')).toBeVisible();
    await expect(page.getByText('Manual Root CA')).toBeVisible();
    await expect(page.getByText('X.509').first()).toBeVisible();

    await goToReview(page);
    await submitWizard(page);

    expect(linkedIssuers).toHaveLength(0);
    expect(createdProfiles).toHaveLength(1);
    expect(createdProfiles[0].trust_sources).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          source_type: 'ROOT_CA',
          certificate_pem: SAMPLE_CERT_PEM,
          description: 'Manual Root CA',
        }),
        expect.objectContaining({
          source_type: 'ROOT_CA',
          certificate_pem: SECOND_CERT_PEM,
        }),
        expect.objectContaining({
          source_type: 'ROOT_CA',
          certificate_pem: THIRD_CERT_PEM,
        }),
      ])
    );
  });

  test('synchronizes a compatible registry through the production API without browser-side fetching', async ({ page }) => {
    const { createdProfiles, syncedProfiles } = await configureSubmissionMocks(page);
    const profileName = uniqueProfileName('Playwright Registry Trust');
    const externalRegistryRequests = [];
    const registryUrl = 'https://registry.example.test/v1/trust-registry/sync';

    page.on('request', (request) => {
      if (request.url() === registryUrl) {
        externalRegistryRequests.push(request.url());
      }
    });

    await loginAndOpenWizard(page);
    await completeBasics(page, profileName, 'Covers real registry synchronization');

    await page.getByRole('tab', { name: 'Import from Registries' }).click();
    await page.getByTestId('wizard.trustProfile.addRegistry').click();
    const registryDialog = page.getByRole('dialog', { name: 'Connect Registry Feed' });
    await expect(registryDialog).toBeVisible();

    await registryDialog.getByLabel('Registry sync endpoint').fill(registryUrl);
    await registryDialog.getByLabel('Description').fill('External registry test');
    await registryDialog.getByRole('button', { name: 'Add' }).click();

    await expect(page.getByText('External registry test')).toBeVisible();
    await expect(page.getByText('Marty Sync v1 • refresh required every 24h', { exact: true })).toBeVisible();

    await page.getByRole('tab', { name: 'Manual Issuers' }).click();
    await page.getByTestId('wizard.trustProfile.issuerDid').fill('did:web:registry-proof.example');
    await page.getByTestId('wizard.trustProfile.addIssuer').click();

    await goToReview(page);
    await submitWizard(page);

    expect(externalRegistryRequests).toEqual([]);
    expect(createdProfiles).toHaveLength(1);
    expect(createdProfiles[0]).not.toHaveProperty('registry_imports');
    expect(createdProfiles[0].trust_sources).toEqual(expect.arrayContaining([
      expect.objectContaining({
        source_type: 'TRUST_LIST',
        url: registryUrl,
        description: 'External registry test',
        registry_sync: {
          protocol: 'MARTY_TRUST_REGISTRY_SYNC_V1',
          refresh_interval_hours: 24,
        },
      }),
    ]));
    expect(syncedProfiles).toEqual(['tp-1']);
  });
});
