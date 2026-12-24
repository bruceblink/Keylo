import { expect, test } from '@playwright/test';
import { nextUnusedTotp } from './support/totp';

// The runner provisions a real administrator and a PostgreSQL-backed Keylo.
const mode = process.env.KEYLO_REAL_PRODUCT_MODE;
const username = process.env.KEYLO_REAL_HUMAN_ADMIN_USERNAME;
const password = process.env.KEYLO_REAL_HUMAN_ADMIN_PASSWORD;
const totpSeed = process.env.KEYLO_REAL_HUMAN_ADMIN_TOTP_SEED;
const totpLastStep = Number(process.env.KEYLO_REAL_HUMAN_ADMIN_TOTP_LAST_STEP);

test('Product mode console enforces live module boundaries', async ({ page, request }, testInfo) => {
  let stage = 'configuration';
  try {
    if ((mode !== 'standalone-iam' && mode !== 'saas-platform') || !username || !password
      || !totpSeed || !Number.isSafeInteger(totpLastStep)) {
      throw new Error('Missing product mode test inputs');
    }
    const iam = mode === 'standalone-iam';
    stage = 'mode_manifest';
    const manifestResponse = await request.get('/v1/platform/mode');
    expect(manifestResponse.ok()).toBe(true);
    const manifest = await manifestResponse.json() as {
      mode: string; modules: { key: string; enabled: boolean }[];
      dependencies: { key: string; available: boolean }[];
    };
    expect(manifest.mode).toBe(mode);
    for (const key of ['organization-management', 'resources', 'customer-support']) {
      expect(manifest.modules.find((module) => module.key === key)?.enabled).toBe(!iam);
    }
    for (const key of ['tenant-self-service', 'scheduler', 'entitlements', 'quota']) {
      expect(manifest.modules.find((module) => module.key === key)?.enabled).toBe(!iam);
    }
    expect(manifest.dependencies.find((dependency) => dependency.key === 'postgresql')?.available).toBe(true);

    stage = 'console_boundaries';
    expect((await page.goto('/setup/admin/'))?.ok()).toBe(true);
    await expect(page.getByRole('heading', { name: '管理控制台' })).toBeVisible();
    await expect(page.getByLabel('当前运行模式')).toHaveText(iam ? 'Standalone IAM' : 'SaaS Platform');
    for (const label of ['组织管理', '资源管理', '客户支持']) {
      if (iam) await expect(page.getByRole('button', { name: `${label}模块不可用` })).toBeDisabled();
      else await expect(page.getByLabel(`${label}状态`)).toHaveText('已启用');
    }
    for (const label of ['租户自助', '持久任务', '产品权益', '用量配额']) {
      if (iam) await expect(page.getByRole('button', { name: `${label}模块不可用` })).toBeDisabled();
      else await expect(page.getByLabel(`${label}状态`)).toHaveText('已启用');
    }
    if (iam) {
      for (const label of ['租户自助', '持久任务', '产品权益', '用量配额']) {
        const row = page.getByRole('listitem').filter({ has: page.getByText(label, { exact: true }) });
        await expect(row.getByText('兼容 API 仍按身份和权限处理请求。')).toBeVisible();
      }
    }
    const dimensions = await page.evaluate(() => ({
      width: document.documentElement.clientWidth,
      content: document.documentElement.scrollWidth
    }));
    expect(dimensions.content).toBeLessThanOrEqual(dimensions.width);

    stage = 'named_admin_login';
    await page.getByLabel('具名管理员用户名').fill(username);
    await page.getByLabel('具名管理员密码').fill(password);
    const tokenPromise = page.waitForResponse((response) =>
      response.url().endsWith('/v1/auth/token') && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: '登录具名管理员' }).click();
    const tokenResponse = await tokenPromise;
    expect(tokenResponse.ok()).toBe(true);
    const { access_token: token } = await tokenResponse.json() as { access_token?: string };
    expect(typeof token === 'string' && token.length > 0).toBe(true);

    stage = 'recent_mfa';
    const offset = testInfo.project.name === 'real-mobile' ? 2 : 1;
    const code = await nextUnusedTotp(totpSeed, totpLastStep, totpLastStep + offset);
    await page.getByLabel('TOTP 验证码').fill(code.code);
    const mfaPromise = page.waitForResponse((response) =>
      response.url().endsWith('/v1/user/mfa/verify') && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: '验证并进入管理控制台' }).click();
    expect((await mfaPromise).ok()).toBe(true);
    await expect(page.getByText('数据已更新。')).toBeVisible();

    stage = 'live_route_boundaries';
    const headers = { Authorization: `Bearer ${token}` };
    const organizationRoutes = [
      '/v1/admin/organizations', '/v1/admin/resources', '/v1/admin/customer-support-grants'
    ];
    for (const path of organizationRoutes) {
      const response = await request.get(path, { headers });
      expect(response.status()).toBe(iam ? 404 : 200);
      if (!iam) expect((await response.json()).success).toBe(true);
    }
    for (const path of ['/v1/admin/scheduler/catalog', '/v1/admin/entitlements', '/v1/admin/quotas']) {
      const anonymous = await request.get(path);
      expect(anonymous.status()).toBe(401);
      const response = await request.get(path, { headers });
      expect(response.status()).toBe(200);
      expect((await response.json()).success).toBe(true);
    }
    expect((await request.get('/v1/tenant/self')).status()).toBe(401);
    expect((await request.get('/v1/tenant/self', { headers })).status()).toBe(403);
    if (!iam) {
      // Platform identity has no signed tenant context for tenant-local data.
      const tenant = await request.get('/v1/tenant/quotas', { headers });
      expect(tenant.status()).toBe(403);
    }
    await page.getByRole('button', { name: '退出' }).click();
    await expect(page.getByLabel('具名管理员用户名')).toBeVisible();
  } catch {
    throw new Error(`Real-service check failed: Product mode console at ${stage}. Sensitive diagnostics suppressed.`);
  }
});
