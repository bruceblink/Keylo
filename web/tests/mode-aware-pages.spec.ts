import { expect, test } from '@playwright/test';

const modes = [
  {
    mode: 'standalone-admin',
    label: 'Standalone Admin',
    unavailable: '租户自助',
    reason: 'Not part of this standalone mode'
  },
  {
    mode: 'standalone-iam',
    label: 'Standalone IAM',
    unavailable: '组织管理',
    reason: 'Disabled in standalone-iam'
  },
  {
    mode: 'saas-platform',
    label: 'SaaS Platform',
    unavailable: '租户自助',
    reason: 'SaaS tenant self-service is not implemented'
  }
] as const;

function manifest(mode: string, tenantMessage: string) {
  const standaloneIam = mode === 'standalone-iam';
  return {
    mode,
    modules: [
      { key: 'authentication', state: 'enabled', enabled: true, message: 'Authentication routes are available' },
      { key: 'authorization', state: 'enabled', enabled: true, message: 'RBAC and authorization routes are available' },
      { key: 'administration', state: 'enabled', enabled: true, message: 'Administration routes are available' },
      { key: 'account-center', state: 'enabled', enabled: true, message: 'Account center routes are available' },
      { key: 'applications', state: 'enabled', enabled: true, message: 'Application and service client routes are available' },
      {
        key: 'organization-management',
        state: standaloneIam ? 'unavailable' : 'enabled',
        enabled: !standaloneIam,
        message: standaloneIam ? 'Disabled in standalone-iam' : 'Organization management routes are available'
      },
      {
        key: 'resources',
        state: standaloneIam ? 'unavailable' : 'enabled',
        enabled: !standaloneIam,
        message: standaloneIam ? 'Disabled in standalone-iam' : 'Resource management routes are available'
      },
      {
        key: 'customer-support',
        state: standaloneIam ? 'unavailable' : 'enabled',
        enabled: !standaloneIam,
        message: standaloneIam ? 'Disabled in standalone-iam' : 'Customer support routes are available'
      },
      {
        key: 'tenant-self-service',
        state: 'unavailable',
        enabled: false,
        message: tenantMessage
      },
      { key: 'scheduler', state: 'unavailable', enabled: false, message: 'distributed scheduler catalog is not implemented' },
      { key: 'entitlements', state: 'unavailable', enabled: false, message: 'entitlement engine is not implemented' },
      { key: 'quota', state: 'unavailable', enabled: false, message: 'quota store is not implemented' }
    ],
    dependencies: [
      { key: 'postgresql', available: true, message: 'PostgreSQL-backed runtime is implemented' },
      { key: 'scheduler-catalog', available: false, message: 'distributed scheduler catalog is not implemented' },
      { key: 'entitlement-engine', available: false, message: 'entitlement engine is not implemented' },
      { key: 'quota-store', available: false, message: 'quota store is not implemented' }
    ]
  };
}

async function mockMode(page: import('@playwright/test').Page, mode: (typeof modes)[number]) {
  await page.route('**/v1/platform/mode', async (route) => {
    await route.fulfill({ json: manifest(mode.mode, mode.reason) });
  });
}

for (const mode of modes) {
  test(`admin console displays ${mode.mode} boundaries`, async ({ page }) => {
    await mockMode(page, mode);
    await page.goto('/setup/admin/');

    await expect(page.getByRole('heading', { name: '管理控制台' })).toBeVisible();
    await expect(page.getByLabel('当前运行模式')).toHaveText(mode.label);
    await expect(page.getByRole('button', { name: `${mode.unavailable}模块不可用` })).toBeDisabled();
    expect(await page.getByTitle(mode.reason).count()).toBeGreaterThan(0);
  });

  test(`account center displays ${mode.mode} boundaries`, async ({ page }) => {
    await mockMode(page, mode);
    await page.goto('/setup/account/');

    await expect(page.getByRole('heading', { name: '账户中心' })).toBeVisible();
    await expect(page.getByLabel('当前运行模式')).toHaveText(mode.label);
    await expect(page.getByRole('button', { name: `${mode.unavailable}模块不可用` })).toBeDisabled();
    expect(await page.getByTitle(mode.reason).count()).toBeGreaterThan(0);
  });
}

test('admin console exposes a loading state while the mode manifest is pending', async ({ page }) => {
  let release!: () => void;
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route('**/v1/platform/mode', async (route) => {
    await pending;
    await route.fulfill({ json: manifest('standalone-admin', 'Not part of this standalone mode') });
  });

  await page.goto('/setup/admin/');
  await expect(page.getByText('正在读取运行模式...')).toBeVisible();
  release();
  await expect(page.getByLabel('当前运行模式')).toHaveText('Standalone Admin');
});

test('account center reports a mode read error and retries the manifest request', async ({ page }) => {
  let requests = 0;
  await page.route('**/v1/platform/mode', async (route) => {
    requests += 1;
    if (requests === 1) {
      await route.fulfill({ status: 503, json: { message: 'Temporary mode service failure' } });
      return;
    }
    await route.fulfill({ json: manifest('saas-platform', 'SaaS tenant self-service is not implemented') });
  });

  await page.goto('/setup/account/');
  await expect(page.getByText('运行模式读取失败：Temporary mode service failure')).toBeVisible();
  await page.getByRole('button', { name: '重试运行模式' }).click();
  await expect(page.getByLabel('当前运行模式')).toHaveText('SaaS Platform');
  expect(requests).toBe(2);
});
