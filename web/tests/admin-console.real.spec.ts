import { expect, test, type Page } from '@playwright/test';
import { nextUnusedTotp } from './support/totp';

const adminClientId = process.env.KEYLO_REAL_ADMIN_ID;
const adminClientSecret = process.env.KEYLO_REAL_ADMIN_SECRET;
const humanAdminUsername = process.env.KEYLO_REAL_HUMAN_ADMIN_USERNAME;
const humanAdminPassword = process.env.KEYLO_REAL_HUMAN_ADMIN_PASSWORD;
const humanAdminTotpSeed = process.env.KEYLO_REAL_HUMAN_ADMIN_TOTP_SEED;
const humanAdminTotpLastStep = Number(process.env.KEYLO_REAL_HUMAN_ADMIN_TOTP_LAST_STEP);

if (
  !adminClientId
  || !adminClientSecret
  || !humanAdminUsername
  || !humanAdminPassword
  || !humanAdminTotpSeed
  || !Number.isSafeInteger(humanAdminTotpLastStep)
) {
  throw new Error('Real admin credentials are required from the isolated runner.');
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

async function realBrowserFlow(page: Page, action: (setStage: (stage: string) => void) => Promise<void>) {
  let stage = 'initialization';
  try {
    await action((nextStage) => {
      stage = nextStage;
    });
  } catch {
    throw new Error(`Real-service check failed: Admin console at ${stage}. Sensitive diagnostics suppressed.`);
  }
}

test('Admin console loads against the Rust service', async ({ page, request }, testInfo) => {
  await realBrowserFlow(page, async (setStage) => {
    const failedDashboardRoutes = new Set<string>();
    const dashboardRouteLabels: Record<string, string> = {
      '/v1/auth/me': 'auth_me',
      '/v1/admin/users': 'users',
      '/v1/admin/clients': 'clients',
      '/v1/admin/services': 'services',
      '/api/rbac/roles': 'roles',
      '/api/rbac/permissions': 'permissions',
      '/v1/admin/refresh-sessions': 'sessions',
      '/v1/admin/identity-sources': 'identity_sources'
    };
    page.on('response', (response) => {
      if (response.status() < 400) return;
      const label = dashboardRouteLabels[new URL(response.url()).pathname];
      if (label) failedDashboardRoutes.add(`${label}_${response.status()}`);
    });
    setStage('open_admin_login');
    const loginResponse = await page.goto('/setup/admin/');
    expect(loginResponse?.ok()).toBe(true);
    await expect(page.getByRole('heading', { name: '管理控制台' })).toBeVisible();
    await expect(page.getByLabel('Admin Client ID')).toBeVisible();
    await assertPageFitsViewport(page);

    setStage('submit_admin_credentials');
    await page.getByLabel('Admin Client ID').fill(adminClientId);
    await page.getByLabel('Admin Client Secret').fill(adminClientSecret);
    const tokenResponsePromise = page.waitForResponse((response) =>
      response.url().endsWith('/v1/admin/token') && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: '登录', exact: true }).click();
    const tokenResponse = await tokenResponsePromise;
    setStage(`admin_token_${tokenResponse.status()}`);
    expect(tokenResponse.ok()).toBe(true);
    const tokenBody = await tokenResponse.json() as { access_token?: string };
    const dashboardProbes = [
      ['/v1/auth/me', 'auth_me'],
      ['/v1/admin/users?limit=50', 'users'],
      ['/v1/admin/clients?limit=50', 'clients'],
      ['/v1/admin/services?limit=50', 'services'],
      ['/api/rbac/roles?limit=50', 'roles'],
      ['/api/rbac/permissions?limit=50', 'permissions'],
      ['/v1/admin/refresh-sessions?limit=50', 'sessions'],
      ['/v1/admin/identity-sources?limit=50', 'identity_sources']
    ] as const;
    for (const [path, label] of dashboardProbes) {
      const probe = await request.get(path, {
        headers: { Authorization: `Bearer ${tokenBody.access_token ?? ''}` },
        timeout: 10_000
      });
      if (!probe.ok()) {
        let body: { error?: string; code?: number } = {};
        let jsonBody = true;
        try {
          body = await probe.json();
        } catch {
          jsonBody = false;
        }
        const errorText = typeof body.error === 'string' ? body.error.toLowerCase() : '';
        const reason = errorText.includes('admin_permission_required')
          ? 'admin_permission'
          : errorText.includes('administrator context') || errorText === 'forbidden'
            ? 'admin_context'
          : errorText.includes('operation_not_registered')
              ? 'operation_not_registered'
              : errorText.includes('insufficient_role')
                ? 'insufficient_role'
                : errorText.includes('insufficient_scope')
                  ? 'insufficient_scope'
                  : body.code === 1009
                    ? 'code_1009'
                    : body.code === 1014
                      ? 'code_1014'
                      : jsonBody
                        ? (errorText.replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80) || 'json_other')
                        : 'non_json';
        setStage(`probe_${label}_${probe.status()}_${reason}`);
        throw new Error('Dashboard probe failed');
      }
    }
    setStage('load_dashboard');
    try {
      await expect(page.getByText('数据已更新。')).toBeVisible({ timeout: 20_000 });
    } catch (error) {
      setStage(`dashboard_${[...failedDashboardRoutes].join('_') || 'unknown'}`);
      throw error;
    }
    await expect(page.getByRole('button', { name: '退出' })).toBeVisible();
    await assertPageFitsViewport(page);

    setStage('check_management_tabs');
    const tabs = [
      ['用户', '用户'],
      ['客户端', '客户端'],
      ['应用', '应用'],
      ['角色与权限', '角色'],
      ['会话', '会话'],
      ['身份源', '身份源']
    ] as const;
    for (const [tabLabel, heading] of tabs) {
      await page.getByRole('button', { name: tabLabel, exact: true }).click();
      await expect(page.getByRole('heading', { name: heading, exact: true })).toBeVisible();
      await assertPageFitsViewport(page);
    }

    const suffix = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    const machineServiceId = `machine-denied-${suffix}`;
    await page.getByRole('button', { name: '应用', exact: true }).click();
    await expect(page.getByRole('button', { name: '创建应用' })).toBeDisabled();
    const machineWrite = await request.post('/v1/admin/services', {
      headers: { Authorization: `Bearer ${tokenBody.access_token ?? ''}` },
      data: {
        service_id: machineServiceId,
        service_secret: `secret-${suffix}`,
        name: 'Machine denied application',
        allowed_scopes: ['read'],
        allowed_audiences: ['admin-backend']
      }
    });
    setStage(`machine_application_write_http_${machineWrite.status()}`);
    expect(machineWrite.status()).toBe(403);
    const machineLookup = await request.get(`/v1/admin/services/${encodeURIComponent(machineServiceId)}`, {
      headers: { Authorization: `Bearer ${tokenBody.access_token ?? ''}` }
    });
    setStage(`machine_application_lookup_http_${machineLookup.status()}`);
    expect(machineLookup.status()).toBe(404);

    setStage('switch_to_named_admin_login');
    await page.getByRole('button', { name: '退出' }).click();
    await expect(page.getByLabel('具名管理员用户名')).toBeVisible();
    await page.getByLabel('具名管理员用户名').fill(humanAdminUsername);
    await page.getByLabel('具名管理员密码').fill(humanAdminPassword);
    const humanTokenResponsePromise = page.waitForResponse((response) =>
      response.url().endsWith('/v1/auth/token') && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: '登录具名管理员' }).click();
    const humanTokenResponse = await humanTokenResponsePromise;
    setStage(`human_admin_login_http_${humanTokenResponse.status()}`);
    expect(humanTokenResponse.ok()).toBe(true);

    const serviceId = `real-ui-${suffix}`;
    setStage('prepare_human_admin_recent_mfa');
    const projectStepOffset = testInfo.project.name === 'real-mobile' ? 2 : 1;
    const humanTotp = await nextUnusedTotp(
      humanAdminTotpSeed,
      humanAdminTotpLastStep,
      humanAdminTotpLastStep + projectStepOffset
    );
    await page.getByLabel('TOTP 验证码').fill(humanTotp.code);
    const humanMfaResponsePromise = page.waitForResponse((response) =>
      response.url().endsWith('/v1/user/mfa/verify') && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: '验证并进入管理控制台' }).click();
    const humanMfaResponse = await humanMfaResponsePromise;
    setStage(`human_admin_mfa_http_${humanMfaResponse.status()}`);
    expect(humanMfaResponse.ok()).toBe(true);
    await expect(page.getByText('数据已更新。')).toBeVisible();

    setStage('create_application');
    await page.getByRole('button', { name: '应用', exact: true }).click();
    await page.getByLabel('服务 ID').fill(serviceId);
    await page.getByLabel('服务密钥').fill(`secret-${suffix}`);
    await page.getByLabel('应用名称').fill(`Real UI ${suffix}`);
    await page.getByLabel('描述（可选）').fill('Rust browser acceptance');
    const applicationResponsePromise = page.waitForResponse((response) =>
      response.url().endsWith('/v1/admin/services') && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: '创建应用' }).click();
    const applicationResponse = await applicationResponsePromise;
    setStage(`create_application_http_${applicationResponse.status()}`);
    expect(applicationResponse.ok()).toBe(true);
    await expect(page.getByRole('status', { name: '应用管理状态' })).toHaveText('应用已创建。');
    await expect(page.getByText(serviceId, { exact: true })).toBeVisible();
    await expect(page.getByLabel('服务密钥')).toHaveValue('');
    await assertPageFitsViewport(page);

    const roleName = `real_ui_${suffix.replaceAll('-', '_')}`;
    setStage('create_role');
    await page.getByRole('button', { name: '角色与权限', exact: true }).click();
    await page.getByLabel('角色名称').fill(roleName);
    await page.getByLabel('可分配给').selectOption('user');
    const roleResponsePromise = page.waitForResponse((response) =>
      response.url().endsWith('/api/rbac/roles') && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: '创建角色' }).click();
    const roleResponse = await roleResponsePromise;
    expect(roleResponse.ok()).toBe(true);
    await expect(page.getByRole('status', { name: '角色管理状态' })).toHaveText('角色已创建。');
    await expect(page.getByText(roleName, { exact: true })).toBeVisible();
    await assertPageFitsViewport(page);

    setStage('logout');
    await page.getByRole('button', { name: '退出' }).click();
    await expect(page.getByRole('button', { name: '登录', exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: '用户', exact: true })).toHaveCount(0);
    await assertPageFitsViewport(page);
  });
});
