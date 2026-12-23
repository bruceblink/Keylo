import { expect, test } from '@playwright/test';

const adminRoute = '/setup/admin/';
const accountRoute = '/setup/account/';

async function mockAdminBase(page: import('@playwright/test').Page) {
  await page.route('**/v1/admin/token', async (route) => route.fulfill({ json: { access_token: 'admin-access-token' } }));
  await page.route('**/v1/auth/me', async (route) => route.fulfill({ json: { sub: 'client:admin-root', scope: ['admin'], role: ['admin'] } }));
  await page.route('**/v1/admin/users?limit=50', async (route) => route.fulfill({ json: { data: [] } }));
  await page.route('**/v1/admin/clients?limit=50', async (route) => route.fulfill({ json: { data: [] } }));
  await page.route('**/v1/admin/services?limit=50', async (route) => route.fulfill({ json: { services: [] } }));
  await page.route('**/api/rbac/roles?limit=50', async (route) => route.fulfill({ json: { data: [] } }));
  await page.route('**/api/rbac/permissions?limit=50', async (route) => route.fulfill({ json: { data: [] } }));
  await page.route('**/v1/admin/refresh-sessions?limit=50', async (route) => route.fulfill({ json: { data: [] } }));
  await page.route('**/v1/admin/identity-sources?limit=50', async (route) => route.fulfill({ json: { identity_sources: [] } }));
}

async function loginAdmin(page: import('@playwright/test').Page) {
  await page.getByLabel('Admin Client ID').fill('admin-root');
  await page.getByLabel('Admin Client Secret').fill('secret');
  await page.getByRole('button', { name: '登录', exact: true }).click();
}

async function mockAccountBase(page: import('@playwright/test').Page) {
  await page.route('**/v1/auth/token', async (route) => route.fulfill({ json: { access_token: 'user-access-token' } }));
  await page.route('**/v1/auth/me', async (route) => route.fulfill({ json: { sub: 'user:alice', uid: 'user-1', principal_id: 'principal-1', principal_type: 'user', scope: ['openid'] } }));
  await page.route('**/v1/user/profile', async (route) => route.fulfill({ json: { success: true, data: { id: 'user-1', username: 'alice', email: 'alice@example.test', email_verified: true, user_class: 'external_customer', active: true } } }));
  await page.route('**/v1/user/identity-sources/links', async (route) => route.fulfill({ json: { identity_sources: [] } }));
}

async function loginAccount(page: import('@playwright/test').Page) {
  await page.getByLabel('用户名').fill('alice');
  await page.getByLabel('密码').fill('password');
  await page.getByRole('button', { name: '登录账户中心' }).click();
}

test('admin enterprise panel loads notice file and monitoring APIs with a retryable error', async ({ page }) => {
  await mockAdminBase(page);
  let summaryAttempts = 0;
  await page.route('**/v1/admin/notices?limit=20', async (route) => route.fulfill({ json: { data: [{ id: 'notice-1', title: 'Maintenance', status: 'published', version: 2 }] } }));
  await page.route('**/v1/admin/files?limit=20', async (route) => route.fulfill({ json: { data: [{ id: 'file-1', file_name: 'export.csv', content_type: 'text/csv', size_bytes: 2048, sha256: 'abc123' }] } }));
  await page.route('**/v1/admin/monitoring/summary', async (route) => {
    summaryAttempts += 1;
    if (summaryAttempts === 1) {
      await route.fulfill({ status: 503, json: { message: 'monitoring unavailable' } });
      return;
    }
    await route.fulfill({ json: { database: { audit_events_24h: 4, authorization_events_24h: 2 }, runtime_metrics: {} } });
  });

  await page.goto(adminRoute);
  await loginAdmin(page);
  await page.getByRole('button', { name: '企业管理', exact: true }).click();
  await page.getByRole('button', { name: '读取企业数据' }).click();
  await expect(page.getByRole('alert')).toHaveText('读取失败：monitoring unavailable');
  await page.getByRole('button', { name: '读取企业数据' }).click();
  await expect(page.getByRole('heading', { name: '公告 (1)' })).toBeVisible();
  await expect(page.getByText('Maintenance', { exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: '平台文件 (1)' })).toBeVisible();
  await expect(page.getByText('export.csv', { exact: true })).toBeVisible();
  await expect(page.getByText('4', { exact: true })).toBeVisible();
});

test('account enterprise panel reads menus notifications and passkey status and marks notification read', async ({ page }) => {
  await mockAccountBase(page);
  await page.route('**/v1/user/menus', async (route) => route.fulfill({ json: { data: [{ resource: { id: 'menu-1', code: 'dashboard', name: 'Dashboard' } }] } }));
  await page.route('**/v1/user/notifications?limit=20', async (route) => route.fulfill({ json: { data: [{ notice_id: 'notice-1', title: 'Maintenance', read_at: null }] } }));
  await page.route('**/v1/user/passkeys', async (route) => route.fulfill({ json: { data: [{ id: 'passkey-1', name: 'Security key', enabled: true }] } }));
  await page.route('**/v1/user/notifications/notice-1/read', async (route) => {
    expect(route.request().method()).toBe('POST');
    await route.fulfill({ json: { success: true } });
  });

  await page.goto(accountRoute);
  await loginAccount(page);
  await page.getByRole('button', { name: '读取自助数据' }).click();
  await expect(page.getByRole('heading', { name: '当前菜单 (1)' })).toBeVisible();
  await expect(page.getByText('Dashboard', { exact: true })).toBeVisible();
  await expect(page.getByText('Maintenance', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: '标记已读' }).click();
  await expect(page.getByText('已读', { exact: true })).toBeVisible();
  await expect(page.getByText('Security key', { exact: true })).toBeVisible();
  await expect(page.getByText('Passkey 注册与认证需要真实浏览器和硬件凭据；当前页面只读取状态，不伪造硬件验收。')).toBeVisible();
});
