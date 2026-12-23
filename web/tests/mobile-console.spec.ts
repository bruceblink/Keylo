import { expect, test } from '@playwright/test';

const adminRoute = '/setup/admin/';
const accountRoute = '/setup/account/';

test.use({ viewport: { width: 390, height: 844 }, trace: 'off', screenshot: 'off', video: 'off' });

async function assertNoHorizontalOverflow(page: import('@playwright/test').Page) {
  const dimensions = await page.evaluate(() => ({
    documentViewport: document.documentElement.clientWidth,
    documentContent: document.documentElement.scrollWidth,
    bodyContent: document.body.scrollWidth
  }));

  expect(dimensions.documentContent).toBeLessThanOrEqual(dimensions.documentViewport);
  expect(dimensions.bodyContent).toBeLessThanOrEqual(dimensions.documentViewport);
}

async function mockAdminApi(page: import('@playwright/test').Page) {
  await page.route('**/v1/admin/token', async (route) => {
    await route.fulfill({ json: { access_token: 'admin-access-token' } });
  });
  await page.route('**/v1/auth/token', async (route) => {
    await route.fulfill({ json: { access_token: 'named-admin-access-token' } });
  });
  await page.route('**/v1/auth/me', async (route) => {
    const namedAdmin = route.request().headers().authorization === 'Bearer named-admin-access-token';
    await route.fulfill({
      json: namedAdmin
        ? { sub: 'user:operator', uid: 'user-1', principal_type: 'user', scope: ['admin'], role: ['admin'] }
        : { sub: 'client:admin-root', principal_type: 'client', scope: ['admin'], role: ['admin'] }
    });
  });
  await page.route('**/v1/user/profile', async (route) => {
    await route.fulfill({ json: { success: true, data: { user_class: 'internal_employee' } } });
  });
  await page.route('**/v1/user/mfa/verify', async (route) => {
    await route.fulfill({ json: { success: true, data: { method: 'totp', verified_until: 1_900_000_000 } } });
  });
  await page.route('**/v1/admin/services?limit=1', async (route) => {
    await route.fulfill({ json: { services: [] } });
  });
  await page.route('**/v1/admin/users?limit=50', async (route) => {
    await route.fulfill({ json: { data: [] } });
  });
  await page.route('**/v1/admin/users/user-1', async (route) => {
    await route.fulfill({
      json: {
        success: true,
        data: { id: 'user-1', user_class: 'internal_employee', active: true }
      }
    });
  });
  await page.route('**/v1/admin/clients?limit=50', async (route) => {
    await route.fulfill({ json: { data: [] } });
  });
  await page.route('**/v1/admin/services?limit=50', async (route) => {
    await route.fulfill({ json: { services: [] } });
  });
  await page.route('**/api/rbac/roles?limit=50', async (route) => {
    await route.fulfill({ json: { data: [] } });
  });
  await page.route('**/api/rbac/permissions?limit=50', async (route) => {
    await route.fulfill({ json: { data: [] } });
  });
  await page.route('**/v1/admin/refresh-sessions?limit=50', async (route) => {
    await route.fulfill({ json: { data: [] } });
  });
  await page.route('**/v1/admin/identity-sources?limit=50', async (route) => {
    await route.fulfill({ json: { identity_sources: [] } });
  });
}

async function mockAccountApi(page: import('@playwright/test').Page) {
  await page.route('**/v1/auth/token', async (route) => {
    await route.fulfill({ json: { access_token: 'user-access-token' } });
  });
  await page.route('**/v1/auth/me', async (route) => {
    await route.fulfill({
      json: {
        sub: 'user:alice',
        uid: 'user-1',
        principal_type: 'user',
        organization_id: 'org-1',
        tenant_id: 'tenant-1',
        role: ['member'],
        scope: ['openid', 'profile'],
        password_change_required: false
      }
    });
  });
  await page.route('**/v1/user/identity-sources/links', async (route) => {
    await route.fulfill({ json: { identity_sources: [] } });
  });
}

async function loginAdmin(page: import('@playwright/test').Page) {
  await page.getByLabel('Admin Client ID').fill('admin-root');
  await page.getByLabel('Admin Client Secret').fill('test-secret');
  await page.getByRole('button', { name: '登录', exact: true }).click();
}

async function loginNamedAdmin(page: import('@playwright/test').Page) {
  await page.getByLabel('具名管理员用户名').fill('platform-operator');
  await page.getByLabel('具名管理员密码').fill('synthetic-password');
  await page.getByRole('button', { name: '登录具名管理员' }).click();
  await page.getByLabel('TOTP 验证码').fill('123456');
  await page.getByRole('button', { name: '验证并进入管理控制台' }).click();
  await expect(page.getByText('数据已更新。')).toBeVisible();
}

async function loginAccount(page: import('@playwright/test').Page) {
  await page.getByLabel('用户名').fill('alice');
  await page.getByLabel('密码').fill('current-password');
  await page.getByRole('button', { name: '登录账户中心' }).click();
}

test('admin console remains usable at 390px and navigation has no page overflow', async ({ page }) => {
  await mockAdminApi(page);
  await page.goto(adminRoute);

  await expect(page.getByRole('heading', { name: '管理控制台' })).toBeVisible();
  await expect(page.getByLabel('Admin Client ID')).toBeVisible();
  await expect(page.getByLabel('Admin Client Secret')).toBeVisible();
  await expect(page.getByRole('button', { name: '登录', exact: true })).toBeVisible();
  await assertNoHorizontalOverflow(page);

  await loginAdmin(page);
  await expect(page.getByText('数据已更新。')).toBeVisible();
  for (const label of ['用户', '客户端', '应用', '角色与权限', '会话', '身份源']) {
    const tab = page.getByRole('button', { name: label, exact: true });
    await tab.scrollIntoViewIfNeeded();
    await expect(tab).toBeVisible();
  }

  await page.getByRole('button', { name: '身份源', exact: true }).click();
  await expect(page.getByRole('heading', { name: '身份源' })).toBeVisible();
  await expect(page.getByText('暂无身份源数据。')).toBeVisible();
  await assertNoHorizontalOverflow(page);
});

test('named administrator can create an application at 390px without machine credentials', async ({ page }) => {
  await mockAdminApi(page);
  let writeAuthorization = '';
  await page.route('**/v1/admin/services', async (route) => {
    if (route.request().method() !== 'POST') {
      await route.fallback();
      return;
    }
    writeAuthorization = route.request().headers().authorization ?? '';
    await route.fulfill({ json: { service_id: 'mobile-inventory', name: 'Mobile Inventory' } });
  });

  await page.goto(adminRoute);
  await loginNamedAdmin(page);
  await expect(page.getByLabel('Admin Client ID')).toHaveCount(0);
  await page.getByRole('button', { name: '应用', exact: true }).click();
  await page.getByLabel('服务 ID').fill('mobile-inventory');
  await page.getByLabel('服务密钥').fill('mobile-test-secret');
  await page.getByLabel('应用名称').fill('Mobile Inventory');
  await assertNoHorizontalOverflow(page);
  await page.getByRole('button', { name: '创建应用' }).click();

  await expect(page.getByRole('status', { name: '应用管理状态' })).toHaveText('应用已创建。');
  expect(writeAuthorization).toBe('Bearer named-admin-access-token');
  await assertNoHorizontalOverflow(page);
});

test('account center login and profile remain usable at 390px', async ({ page }) => {
  await mockAccountApi(page);
  await page.goto(accountRoute);

  await expect(page.getByRole('heading', { name: '账户中心' })).toBeVisible();
  await expect(page.getByLabel('用户名')).toBeVisible();
  await expect(page.getByLabel('密码')).toBeVisible();
  await expect(page.getByRole('button', { name: '登录账户中心' })).toBeVisible();
  await assertNoHorizontalOverflow(page);

  await loginAccount(page);
  await expect(page.getByRole('heading', { name: '账户资料' })).toBeVisible();
  await expect(page.getByRole('button', { name: '刷新' })).toBeVisible();
  await expect(page.getByRole('button', { name: '退出' })).toBeVisible();
  await assertNoHorizontalOverflow(page);
});
