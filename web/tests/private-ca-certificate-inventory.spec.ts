import { expect, test, type Page } from '@playwright/test';

const base = '/v1/admin/private-ca/certificates';
const first = {
  id: 'cert-2', tenant_id: null, organization_id: null, order_id: 'order-2',
  trust_domain_id: 'domain-1', profile_id: 'profile-1', serial_number: 'serial-2',
  certificate_sha256: 'a'.repeat(64), subject: 'service-2', status: 'revoked',
  not_before: '2026-12-01T00:00:00', not_after: '2027-12-01T00:00:00',
  created_at: '2026-12-26T10:00:00.123456', updated_at: '2026-12-26T10:00:00'
};
const second = { ...first, id: 'cert-1', subject: 'service-1', serial_number: 'serial-1' };

async function login(page: Page) {
  await page.route('**/v1/platform/mode', (route) => route.fulfill({
    json: { mode: 'standalone-pki', modules: [], dependencies: [] }
  }));
  await page.route('**/v1/auth/token', (route) => route.fulfill({ json: { access_token: 'test-token' } }));
  await page.route('**/v1/user/mfa/verify', (route) => route.fulfill({ json: { success: true } }));
  await page.route('**/v1/auth/me', (route) => route.fulfill({
    json: { sub: 'user:operator', uid: 'operator', principal_type: 'user' }
  }));
  await page.goto('/setup/admin/');
  await page.getByLabel('具名管理员用户名').fill('operator');
  await page.getByLabel('具名管理员密码').fill('synthetic-password');
  await page.getByRole('button', { name: '登录具名管理员' }).click();
  await page.getByLabel('TOTP 验证码').fill('123456');
  await page.getByRole('button', { name: '验证并进入 PKI 控制台' }).click();
  await expect(page.getByText('user:operator')).toBeVisible();
}

test('inventory filters, pages and returns from public metadata details', async ({ page }) => {
  const queries: URL[] = [];
  await page.route(/\/v1\/admin\/private-ca\/certificates(?:\/[^?]+)?(?:\?.*)?$/, async (route) => {
    const url = new URL(route.request().url());
    expect(route.request().headers().authorization).toBe('Bearer test-token');
    if (url.pathname === `${base}/cert-1`) {
      await route.fulfill({ json: second });
    } else {
      queries.push(url);
      await route.fulfill({ json: { success: true, data: url.searchParams.has('after_id')
        ? { items: [second], next_cursor: null }
        : { items: [first], next_cursor: { created_at: first.created_at, id: first.id } } } });
    }
  });
  await login(page);
  const panel = page.getByRole('region', { name: '证书库存' });
  await panel.getByLabel('证书状态').selectOption('revoked');
  await panel.getByLabel('信任域筛选 ID').fill('domain-1');
  await panel.getByLabel('每页数量').selectOption('10');
  await panel.getByRole('button', { name: '查询证书' }).click();
  await expect(panel.getByText('service-2')).toBeVisible();
  expect(queries[0].searchParams.get('status')).toBe('revoked');
  expect(queries[0].searchParams.get('trust_domain_id')).toBe('domain-1');
  expect(queries[0].searchParams.get('limit')).toBe('10');
  await panel.getByLabel('证书状态').selectOption('issued');
  await expect(panel.getByRole('status')).toContainText('当前显示上次查询结果');
  await expect(panel.getByRole('button', { name: '下一页' })).toBeDisabled();
  await panel.getByLabel('证书状态').selectOption('revoked');
  await panel.getByRole('button', { name: '下一页' }).click();
  await expect(panel.getByText('service-1')).toBeVisible();
  expect(queries[1].searchParams.get('after_created_at')).toBe(first.created_at);
  expect(queries[1].searchParams.get('after_id')).toBe(first.id);
  await panel.getByRole('button', { name: '查看证书 cert-1' }).click();
  await expect(panel.getByRole('heading', { name: '证书详情' })).toBeVisible();
  await expect(panel.getByText('serial-1')).toBeVisible();
  await expect(panel.getByText('a'.repeat(64))).toBeVisible();
  await expect(panel.locator('time')).toHaveCount(4);
  await panel.getByRole('button', { name: '返回列表' }).click();
  await expect(panel.getByText('service-1')).toBeVisible();
  await expect(panel.getByLabel('证书状态')).toHaveValue('revoked');
  await expect(panel.getByLabel('信任域筛选 ID')).toHaveValue('domain-1');
  await panel.getByRole('button', { name: '上一页' }).click();
  await expect(panel.getByText('service-2')).toBeVisible();
  expect(queries[2].searchParams.has('after_id')).toBe(false);
});

test('inventory handles errors, clears denied data and expires the session', async ({ page }) => {
  let status = 500;
  await page.route(`**${base}*`, (route) => route.fulfill({
    status, json: status === 200
      ? { success: true, data: { items: [first], next_cursor: null } }
      : { success: false }
  }));
  await login(page);
  const panel = page.getByRole('region', { name: '证书库存' });
  await panel.getByRole('button', { name: '查询证书' }).click();
  await expect(panel.getByRole('alert')).toContainText('服务暂时无法处理');
  status = 200;
  await panel.getByRole('button', { name: '重试查询' }).click();
  await expect(panel.getByText('service-2')).toBeVisible();
  status = 403;
  await panel.getByRole('button', { name: '查询证书' }).click();
  await expect(panel.getByRole('alert')).toContainText('没有读取证书的权限');
  await expect(panel.getByText('service-2')).toHaveCount(0);
  status = 401;
  await panel.getByRole('button', { name: '重试查询' }).click();
  await expect(page.getByLabel('具名管理员用户名')).toBeVisible();
  await expect(page.getByRole('alert')).toContainText('登录会话已失效');
});

test('inventory displays an empty result and allows new filters', async ({ page }) => {
  await page.route(`**${base}*`, (route) => route.fulfill({
    json: { success: true, data: { items: [], next_cursor: null } }
  }));
  await login(page);
  const panel = page.getByRole('region', { name: '证书库存' });
  await panel.getByLabel('证书状态').selectOption('expired');
  await panel.getByRole('button', { name: '查询证书' }).click();
  await expect(panel.getByText('没有符合条件的证书。')).toBeVisible();
  await expect(panel.getByRole('button', { name: '下一页' })).toBeDisabled();
});
