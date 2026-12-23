import { expect, test, type Page, type Route } from '@playwright/test';

const adminRoute = '/setup/admin/';

function manifest(mode = 'standalone-pki') {
  return {
    mode,
    modules: [
      { key: 'authentication', state: 'enabled', enabled: true, message: 'Authentication routes are available' },
      { key: 'authorization', state: 'enabled', enabled: true, message: 'Authorization routes are available' },
      { key: 'administration', state: 'enabled', enabled: true, message: 'Administration routes are available' },
      { key: 'account-center', state: 'enabled', enabled: true, message: 'Account routes are available' },
      { key: 'applications', state: 'unavailable', enabled: false, message: 'Not part of standalone-pki' },
      { key: 'private-ca', state: 'enabled', enabled: true, message: 'Private CA management routes are available' },
      { key: 'organization-management', state: 'unavailable', enabled: false, message: 'Disabled in standalone-pki' },
      { key: 'resources', state: 'unavailable', enabled: false, message: 'Disabled in standalone-pki' },
      { key: 'customer-support', state: 'unavailable', enabled: false, message: 'Disabled in standalone-pki' },
      { key: 'tenant-self-service', state: 'unavailable', enabled: false, message: 'Not part of this standalone mode' },
      { key: 'scheduler', state: 'unavailable', enabled: false, message: 'Not part of this standalone mode' },
      { key: 'entitlements', state: 'unavailable', enabled: false, message: 'Not part of this standalone mode' },
      { key: 'quota', state: 'unavailable', enabled: false, message: 'Not part of this standalone mode' }
    ],
    dependencies: [
      { key: 'postgresql', available: true, message: 'PostgreSQL is required for standalone-pki' },
      { key: 'scheduler-catalog', available: false, message: 'Not part of standalone-pki first slice' },
      { key: 'entitlement-engine', available: false, message: 'Not part of standalone-pki' },
      { key: 'quota-store', available: false, message: 'Not part of standalone-pki' }
    ]
  };
}

async function mockHumanLogin(page: Page) {
  await page.route('**/v1/platform/mode', (route) => route.fulfill({ json: manifest() }));
  await page.route('**/v1/auth/token', (route) => route.fulfill({ json: { access_token: 'named-admin-token' } }));
  await page.route('**/v1/user/mfa/verify', (route) => route.fulfill({
    json: { success: true, data: { method: 'totp', verified_until: 1_900_000_000 } }
  }));
  await page.route('**/v1/auth/me', (route) => route.fulfill({
    json: { sub: 'user:operator', uid: 'operator-1', principal_type: 'user', role: ['admin'] }
  }));
}

async function signIn(page: Page) {
  await page.goto(adminRoute);
  await expect(page.getByRole('heading', { name: '私有 CA 控制台' })).toBeVisible();
  await page.getByLabel('具名管理员用户名').fill('operator');
  await page.getByLabel('具名管理员密码').fill('synthetic-password');
  await page.getByRole('button', { name: '登录具名管理员' }).click();
  await page.getByLabel('TOTP 验证码').fill('123456');
  await page.getByRole('button', { name: '验证并进入 PKI 控制台' }).click();
  await expect(page.getByText('user:operator')).toBeVisible();
}

async function json(route: Route, body: unknown) {
  await route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify(body)
  });
}

test('Standalone PKI uses named login and a complete metadata workflow', async ({ page }) => {
  await mockHumanLogin(page);
  const requests: Array<{ method: string; path: string; body: Record<string, unknown> }> = [];
  let certificateStatus = 'issued';
  await page.route('**/v1/admin/private-ca/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const body = request.postDataJSON() as Record<string, unknown> | undefined ?? {};
    requests.push({ method: request.method(), path, body });
    if (path === '/v1/admin/private-ca/trust-domains' && request.method() === 'POST') {
      await json(route, { id: 'domain-1', name: body.name, status: 'active' });
    } else if (path === '/v1/admin/private-ca/trust-domains/domain-1') {
      await json(route, { id: 'domain-1', name: 'console.test', status: 'active' });
    } else if (path === '/v1/admin/private-ca/profiles' && request.method() === 'POST') {
      await json(route, { id: 'profile-1', name: body.name, status: 'draft' });
    } else if (path === '/v1/admin/private-ca/profiles/profile-1/activate') {
      await json(route, { id: 'profile-1', name: 'console-profile', status: 'active' });
    } else if (path === '/v1/admin/private-ca/profiles/profile-1') {
      await json(route, { id: 'profile-1', name: 'console-profile', status: 'active' });
    } else if (path === '/v1/admin/private-ca/issuers' && request.method() === 'POST') {
      await json(route, { id: 'issuer-1', name: body.name, status: 'active' });
    } else if (path === '/v1/admin/private-ca/issuers/issuer-1') {
      await json(route, { id: 'issuer-1', name: 'console-issuer', status: 'active' });
    } else if (path === '/v1/admin/private-ca/enrollments' && request.method() === 'POST') {
      await json(route, { id: 'enrollment-1', status: 'created' });
    } else if (path === '/v1/admin/private-ca/enrollments/enrollment-1') {
      await json(route, { id: 'enrollment-1', status: 'created' });
    } else if (path === '/v1/admin/private-ca/orders' && request.method() === 'POST') {
      await json(route, { id: 'order-1', status: 'ready' });
    } else if (path === '/v1/admin/private-ca/orders/order-1') {
      await json(route, { id: 'order-1', status: 'ready' });
    } else if (path === '/v1/admin/private-ca/certificates' && request.method() === 'POST') {
      await json(route, { id: 'certificate-1', serial_number: body.serial_number, status: 'issued' });
    } else if (path === '/v1/admin/private-ca/certificates/certificate-1/revoke') {
      certificateStatus = 'revoked';
      await json(route, { id: 'revocation-1', certificate_id: 'certificate-1' });
    } else if (path === '/v1/admin/private-ca/certificates/certificate-1') {
      await json(route, { id: 'certificate-1', serial_number: 'serial-1', status: certificateStatus });
    } else {
      await route.fulfill({ status: 404, json: { error: 'not_found' } });
    }
  });

  let genericAdminRequests = 0;
  let profileRequests = 0;
  await page.route('**/v1/admin/users/**', async (route) => {
    genericAdminRequests += 1;
    await route.fulfill({ status: 404 });
  });
  await page.route('**/v1/admin/services**', async (route) => {
    genericAdminRequests += 1;
    await route.fulfill({ status: 404 });
  });
  await page.route('**/v1/admin/token', async (route) => {
    genericAdminRequests += 1;
    await route.fulfill({ status: 404 });
  });
  await page.route('**/v1/user/profile', async (route) => {
    profileRequests += 1;
    await route.fulfill({ status: 403 });
  });

  await signIn(page);
  await expect(page.getByLabel('当前运行模式')).toHaveText('Standalone PKI');
  await expect(page.getByText('私有 CA', { exact: true })).toBeVisible();
  await expect(page.getByText('服务器会在每个 Private CA 请求中核验账号当前权限。')).toBeVisible();
  await page.getByLabel('名称', { exact: true }).first().fill('console.test');
  await page.getByRole('button', { name: '创建信任域' }).click();
  await expect(page.getByLabel('信任域 ID')).toHaveValue('domain-1');
  await page.getByRole('button', { name: '读取信任域' }).click();

  await page.getByLabel('名称', { exact: true }).nth(1).fill('console-profile');
  await page.getByRole('button', { name: '创建证书配置' }).click();
  await expect(page.getByLabel('证书配置 ID')).toHaveValue('profile-1');
  await page.getByRole('button', { name: '读取配置' }).click();
  await page.getByRole('button', { name: '启用配置' }).click();

  await page.getByLabel('名称', { exact: true }).nth(2).fill('console-issuer');
  await page.getByRole('button', { name: '登记签发方' }).click();
  await expect(page.getByLabel('签发方 ID')).toHaveValue('issuer-1');
  await page.getByRole('button', { name: '读取签发方' }).click();

  await page.getByLabel('主题').fill('spiffe://console.test/workload/one');
  await page.getByRole('button', { name: '创建证书申请' }).click();
  await expect(page.getByLabel('申请 ID')).toHaveValue('enrollment-1');
  await page.getByRole('button', { name: '读取申请' }).click();

  await page.getByLabel('请求摘要（64 位十六进制）').fill('1'.repeat(64));
  await page.getByRole('button', { name: '创建证书订单' }).click();
  await expect(page.getByLabel('订单 ID')).toHaveValue('order-1');
  await page.getByRole('button', { name: '读取订单' }).click();

  await page.getByLabel('序列号').fill('serial-1');
  await page.getByLabel('证书 SHA-256（64 位十六进制）').fill('a'.repeat(64));
  await page.getByRole('button', { name: '记录签发证书' }).click();
  await expect(page.getByLabel('证书 ID')).toHaveValue('certificate-1');
  await page.getByRole('button', { name: '读取证书' }).click();
  await page.getByRole('button', { name: '撤销证书' }).click();
  await expect(page.getByLabel('签发证书结果').getByText('revoked')).toBeVisible();

  expect(genericAdminRequests).toBe(0);
  expect(profileRequests).toBe(0);
  expect(requests.map(({ method, path }) => `${method} ${path}`)).toEqual([
    'POST /v1/admin/private-ca/trust-domains',
    'GET /v1/admin/private-ca/trust-domains/domain-1',
    'POST /v1/admin/private-ca/profiles',
    'GET /v1/admin/private-ca/profiles/profile-1',
    'POST /v1/admin/private-ca/profiles/profile-1/activate',
    'POST /v1/admin/private-ca/issuers',
    'GET /v1/admin/private-ca/issuers/issuer-1',
    'POST /v1/admin/private-ca/enrollments',
    'GET /v1/admin/private-ca/enrollments/enrollment-1',
    'POST /v1/admin/private-ca/orders',
    'GET /v1/admin/private-ca/orders/order-1',
    'POST /v1/admin/private-ca/certificates',
    'GET /v1/admin/private-ca/certificates/certificate-1',
    'POST /v1/admin/private-ca/certificates/certificate-1/revoke',
    'GET /v1/admin/private-ca/certificates/certificate-1'
  ]);
  await page.setViewportSize({ width: 390, height: 844 });
  const dimensions = await page.evaluate(() => ({
    viewport: document.documentElement.clientWidth,
    content: document.documentElement.scrollWidth
  }));
  expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport);
});

test('Standalone PKI reports a live authorization rejection without showing records', async ({ page }) => {
  await mockHumanLogin(page);
  await page.route('**/v1/admin/private-ca/trust-domains', (route) => route.fulfill({
    status: 403,
    contentType: 'application/json',
    body: JSON.stringify({ success: false, error: 'insufficient_role' })
  }));
  await signIn(page);
  await page.getByLabel('名称', { exact: true }).first().fill('denied.test');
  await page.getByRole('button', { name: '创建信任域' }).click();
  await expect(page.getByRole('alert')).toContainText('服务器拒绝了此操作');
  await expect(page.getByRole('heading', { name: '服务器拒绝 Private CA 访问' })).toBeVisible();
  await expect(page.getByLabel('信任域 ID')).toHaveCount(0);
  await expect(page.getByLabel('信任域结果')).toHaveCount(0);
  await expect(page.getByText('信任域已创建。')).toHaveCount(0);
});

test('other admin modes keep the machine read-only login and do not mount PKI console', async ({ page }) => {
  await page.route('**/v1/platform/mode', (route) => route.fulfill({ json: manifest('standalone-admin') }));
  await page.goto(adminRoute);
  await expect(page.getByRole('heading', { name: '管理控制台' })).toBeVisible();
  await expect(page.getByLabel('Admin Client ID')).toBeVisible();
  await expect(page.getByRole('heading', { name: '私有 CA 控制台' })).toHaveCount(0);
});
