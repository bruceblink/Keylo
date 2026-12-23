import { expect, test, type Page } from '@playwright/test';
import { randomUUID } from 'node:crypto';

const adminClientId = process.env.KEYLO_REAL_ADMIN_ID;
const adminClientSecret = process.env.KEYLO_REAL_ADMIN_SECRET;

if (!adminClientId || !adminClientSecret) {
  throw new Error('KEYLO_REAL_ADMIN_ID and KEYLO_REAL_ADMIN_SECRET are required');
}

async function assertPageFitsViewport(page: Page) {
  const dimensions = await page.evaluate(() => ({
    viewport: document.documentElement.clientWidth,
    content: document.documentElement.scrollWidth,
    body: document.body.scrollWidth
  }));
  expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport);
  expect(dimensions.body).toBeLessThanOrEqual(dimensions.viewport);
}

async function waitForApiResponses(page: Page, paths: string[]) {
  const responses = paths.map((path) => page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.pathname === path && response.request().method() === 'GET';
  }));
  await Promise.all(responses);
}

test('Enterprise panels load against the Rust service', async ({ page, request }) => {
  await page.goto('/setup/admin/');
  await expect(page.getByRole('heading', { name: '管理控制台' })).toBeVisible();
  await page.getByLabel('Admin Client ID').fill(adminClientId);
  await page.getByLabel('Admin Client Secret').fill(adminClientSecret);
  const adminToken = page.waitForResponse((response) =>
    response.url().endsWith('/v1/admin/token') && response.request().method() === 'POST'
  );
  await page.getByRole('button', { name: '登录', exact: true }).click();
  expect((await adminToken).ok()).toBe(true);
  await expect(page.getByText('数据已更新。')).toBeVisible({ timeout: 20_000 });
  await page.getByRole('button', { name: '企业管理', exact: true }).click();
  await expect(page.getByRole('heading', { name: '企业管理' })).toBeVisible();
  const adminRequests = waitForApiResponses(page, [
    '/v1/admin/notices',
    '/v1/admin/files',
    '/v1/admin/monitoring/summary'
  ]);
  await page.getByRole('button', { name: '读取企业数据' }).click();
  await adminRequests;
  await expect(page.getByText(/公告 \(/)).toBeVisible();
  await expect(page.getByText(/平台文件 \(/)).toBeVisible();
  await expect(page.getByRole('heading', { name: '监控摘要' })).toBeVisible();
  await assertPageFitsViewport(page);

  const username = `enterprise-real-${randomUUID()}`;
  const password = `EnterpriseReal#${randomUUID()}aA1`;
  const registration = await request.post('/v1/auth/register', {
    data: { username, email: `${username}@example.test`, password }
  });
  expect(registration.ok()).toBe(true);

  await page.goto('/setup/account/');
  await expect(page.getByRole('heading', { name: '账户登录' })).toBeVisible();
  await page.getByLabel('用户名').fill(username);
  await page.getByLabel('密码').fill(password);
  const userToken = page.waitForResponse((response) =>
    response.url().endsWith('/v1/auth/token') && response.request().method() === 'POST'
  );
  await page.getByRole('button', { name: '登录账户中心' }).click();
  expect((await userToken).ok()).toBe(true);
  await expect(page.getByRole('heading', { name: '账户中心' })).toBeVisible();
  await expect(page.getByRole('heading', { name: '企业自助服务' })).toBeVisible();
  const userRequests = waitForApiResponses(page, [
    '/v1/user/menus',
    '/v1/user/notifications',
    '/v1/user/passkeys'
  ]);
  await page.getByRole('button', { name: '读取自助数据' }).click();
  await userRequests;
  await expect(page.getByText(/当前菜单 \(/)).toBeVisible();
  await expect(page.getByText(/通知 \(/)).toBeVisible();
  await expect(page.getByText(/Passkey \(/)).toBeVisible();
  await assertPageFitsViewport(page);
});
