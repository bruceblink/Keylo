import { expect, test, type Page } from '@playwright/test';

const alertsPath = '/v1/admin/private-ca/renewals/alerts';
const alert = {
  certificate_id: 'cert-1', tenant_id: null, organization_id: null,
  trust_domain_id: 'domain-1', profile_id: 'profile-1', subject: 'service.example.test',
  not_after: '2026-12-25T12:00:00', severity: 'expired',
  renewal_task_id: 'renewal-1', renewal_status: 'failed', renewal_error_code: 'timeout',
  recovery_task_id: null, recovery_status: null, recovery_error_code: null
};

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

test('renewal alerts paginate and retry the same recovery request', async ({ page }) => {
  const queries: URL[] = [];
  const requestIds: string[] = [];
  await page.route(`**${alertsPath}*`, async (route) => {
    const url = new URL(route.request().url());
    queries.push(url);
    await route.fulfill({ json: { success: true, data: url.searchParams.has('after_id')
      ? { items: [{ ...alert, certificate_id: 'cert-2', severity: 'expiring', renewal_task_id: null }], next_cursor: null }
      : { items: [alert], next_cursor: { not_after: alert.not_after, id: alert.certificate_id } } } });
  });
  await page.route('**/v1/admin/private-ca/renewals/renewal-1/recover', async (route) => {
    requestIds.push((route.request().postDataJSON() as { request_id: string }).request_id);
    if (requestIds.length === 1) await route.abort();
    else await route.fulfill({ json: { success: true, data: { task: { id: 'recovery-1', status: 'queued' }, idempotent: true } } });
  });
  await login(page);
  const panel = page.getByRole('region', { name: '证书续期告警' });
  await panel.getByLabel('告警时间范围').selectOption('604800');
  await panel.getByRole('button', { name: '查询续期告警' }).click();
  await expect(panel.getByText('已过期', { exact: true })).toBeVisible();
  await panel.getByRole('button', { name: '查询恢复结果' }).click();
  await expect(panel.getByRole('alert')).toContainText('连接服务失败');
  await panel.getByRole('button', { name: '重试恢复请求' }).click();
  await expect(panel.getByText(/恢复任务已入队/)).toBeVisible();
  expect(requestIds).toHaveLength(2);
  expect(requestIds[0]).toMatch(/^[0-9a-f-]{36}$/);
  expect(requestIds[1]).toBe(requestIds[0]);
  await panel.getByRole('button', { name: '下一页' }).click();
  await expect(panel.getByText('即将到期', { exact: true })).toBeVisible();
  expect(queries[1].searchParams.get('after_id')).toBe('cert-1');
  expect(queries[1].searchParams.get('after_not_after')).toBe(alert.not_after);
  expect(queries[0].searchParams.get('within_seconds')).toBe('604800');
  expect(queries[1].searchParams.get('within_seconds')).toBe('604800');
  await expect(panel.getByRole('button', { name: '查询恢复结果' })).toHaveCount(0);
  await panel.getByRole('button', { name: '上一页' }).click();
  await expect(panel.getByText('已过期', { exact: true })).toBeVisible();
});

test('renewal alerts distinguish empty, conflict and access errors', async ({ page }) => {
  let status = 500;
  await page.route(`**${alertsPath}*`, (route) => route.fulfill({
    status, json: status === 200 ? { success: true, data: { items: [], next_cursor: null } } : { error: 'failed' }
  }));
  await login(page);
  const panel = page.getByRole('region', { name: '证书续期告警' });
  await panel.getByRole('button', { name: '查询续期告警' }).click();
  await expect(panel.getByRole('alert')).toContainText('服务暂时无法处理');
  status = 200;
  await panel.getByRole('button', { name: '重试查询' }).click();
  await expect(panel.getByText('当前范围内没有续期告警。')).toBeVisible();
  status = 403;
  await panel.getByRole('button', { name: '刷新告警' }).click();
  await expect(panel.getByRole('alert')).toContainText('没有读取告警的权限');
  status = 401;
  await panel.getByRole('button', { name: '重试查询' }).click();
  await expect(page.getByLabel('具名管理员用户名')).toBeVisible();
});

test('recovery conflict never claims issuance and requires a failed renewal', async ({ page }) => {
  await page.route(`**${alertsPath}*`, (route) => route.fulfill({
    json: { success: true, data: { items: [
      { ...alert, recovery_task_id: 'r', recovery_status: 'running' },
      { ...alert, certificate_id: 'cert-2', renewal_task_id: 'renewal-2', recovery_task_id: 'r2', recovery_status: 'failed' }
    ], next_cursor: null } }
  }));
  await page.route('**/v1/admin/private-ca/renewals/renewal-2/recover', (route) => route.fulfill({ status: 409 }));
  await login(page);
  const panel = page.getByRole('region', { name: '证书续期告警' });
  await panel.getByRole('button', { name: '查询续期告警' }).click();
  await expect(panel.getByRole('button', { name: '查询恢复结果' })).toHaveCount(1);
  await panel.getByRole('button', { name: '查询恢复结果' }).click();
  await expect(panel.getByRole('alert')).toContainText('没有可恢复的签发记录');
  await expect(panel.getByText(/证书已签发/)).toHaveCount(0);
});

test('recovery status and permission errors do not imply issuance', async ({ page }) => {
  await page.route(`**${alertsPath}*`, (route) => route.fulfill({
    json: { success: true, data: { items: [
      { ...alert, recovery_task_id: 'r1', recovery_status: 'queued' },
      { ...alert, certificate_id: 'cert-2', recovery_task_id: 'r2', recovery_status: 'succeeded' },
      { ...alert, certificate_id: 'cert-3', renewal_task_id: 'renewal-3', recovery_task_id: 'r3',
        recovery_status: 'failed', recovery_error_code: 'unknown' }
    ], next_cursor: null } }
  }));
  await page.route('**/v1/admin/private-ca/renewals/renewal-3/recover', (route) => route.fulfill({ status: 403 }));
  await login(page);
  const panel = page.getByRole('region', { name: '证书续期告警' });
  await panel.getByRole('button', { name: '查询续期告警' }).click();
  await expect(panel.getByText('排队中')).toBeVisible();
  await expect(panel.getByText('任务已完成')).toBeVisible();
  await expect(panel.getByText('unknown')).toBeVisible();
  await expect(panel.getByRole('button', { name: '查询恢复结果' })).toHaveCount(1);
  await panel.getByRole('button', { name: '查询恢复结果' }).click();
  await expect(panel.getByRole('alert')).toContainText('没有提交恢复请求的权限');
  await expect(panel.getByText('service.example.test').first()).toBeVisible();
  await expect(panel.getByText(/证书已签发/)).toHaveCount(0);
});

test('changing the range requires applying it before paging', async ({ page }) => {
  const queries: URL[] = [];
  await page.route(`**${alertsPath}*`, async (route) => {
    const url = new URL(route.request().url());
    queries.push(url);
    await route.fulfill({ json: { success: true, data: {
      items: [alert], next_cursor: { not_after: alert.not_after, id: alert.certificate_id }
    } } });
  });
  await login(page);
  const panel = page.getByRole('region', { name: '证书续期告警' });
  await panel.getByRole('button', { name: '查询续期告警' }).click();
  await expect(panel.getByText('已过期', { exact: true })).toBeVisible();
  await panel.getByLabel('告警时间范围').selectOption('31536000');
  await expect(panel.getByText('当前显示范围：未来 1 天')).toBeVisible();
  await expect(panel.getByRole('button', { name: '下一页' })).toBeDisabled();
  await panel.getByRole('button', { name: '刷新告警' }).click();
  await expect(panel.getByText('当前显示范围：未来 365 天')).toBeVisible();
  await panel.getByRole('button', { name: '下一页' }).click();
  await expect.poll(() => queries.length).toBe(3);
  expect(queries[1].searchParams.get('within_seconds')).toBe('31536000');
  expect(queries[1].searchParams.has('after_id')).toBe(false);
  expect(queries[2].searchParams.get('within_seconds')).toBe('31536000');
  expect(queries[2].searchParams.get('after_id')).toBe(alert.certificate_id);
});

test('expired session explains the return to login', async ({ page }) => {
  await page.route(`**${alertsPath}*`, (route) => route.fulfill({ status: 401 }));
  await login(page);
  await page.getByRole('button', { name: '查询续期告警' }).click();
  await expect(page.getByLabel('具名管理员用户名')).toBeVisible();
  await expect(page.getByRole('alert')).toContainText('登录会话已失效');
});

test('read permission loss clears previously visible alerts', async ({ page }) => {
  let permitted = true;
  await page.route(`**${alertsPath}*`, (route) => permitted
    ? route.fulfill({ json: { success: true, data: { items: [alert], next_cursor: null } } })
    : route.fulfill({ status: 403 }));
  await login(page);
  const panel = page.getByRole('region', { name: '证书续期告警' });
  await panel.getByRole('button', { name: '查询续期告警' }).click();
  await expect(panel.getByText('service.example.test')).toBeVisible();
  permitted = false;
  await panel.getByRole('button', { name: '刷新告警' }).click();
  await expect(panel.getByRole('alert')).toContainText('没有读取告警的权限');
  await expect(panel.getByText('service.example.test')).toHaveCount(0);
});

test('manual logout shows a different notice from session expiry', async ({ page }) => {
  await login(page);
  await page.getByRole('button', { name: '退出', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('已退出 PKI 控制台');
  await expect(page.getByRole('alert')).toHaveCount(0);
});

test('recovery without secure UUID support sends no request', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(globalThis.crypto, 'randomUUID', { value: undefined, configurable: true });
  });
  await page.route(`**${alertsPath}*`, (route) => route.fulfill({
    json: { success: true, data: { items: [alert], next_cursor: null } }
  }));
  let recoveryRequests = 0;
  await page.route('**/v1/admin/private-ca/renewals/*/recover', (route) => {
    recoveryRequests += 1;
    return route.fulfill({ status: 500 });
  });
  await login(page);
  const panel = page.getByRole('region', { name: '证书续期告警' });
  await panel.getByRole('button', { name: '查询续期告警' }).click();
  await panel.getByRole('button', { name: '查询恢复结果' }).click();
  await expect(panel.getByRole('alert')).toContainText('无法生成安全请求 ID');
  expect(recoveryRequests).toBe(0);
});
