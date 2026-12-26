import { expect, test, type Page } from '@playwright/test';
import { nextUnusedTotp } from './support/totp';
import { exercisePrivateCaLifecycle } from './support/private-ca-browser-lifecycle';
import { exerciseRenewalAlerts } from './support/private-ca-renewal-alerts';
import { exerciseCertificateInventory } from './support/private-ca-certificate-inventory';

const humanAdminUsername = process.env.KEYLO_REAL_HUMAN_ADMIN_USERNAME;
const humanAdminPassword = process.env.KEYLO_REAL_HUMAN_ADMIN_PASSWORD;
const humanAdminTotpSeed = process.env.KEYLO_REAL_HUMAN_ADMIN_TOTP_SEED;
const humanAdminTotpLastStep = Number(process.env.KEYLO_REAL_HUMAN_ADMIN_TOTP_LAST_STEP);

if (
  !humanAdminUsername
  || !humanAdminPassword
  || !humanAdminTotpSeed
  || !Number.isSafeInteger(humanAdminTotpLastStep)
) {
  throw new Error('Real PKI administrator inputs are required from the isolated runner.');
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

test('Standalone PKI console completes a live configuration and certificate-state flow', async ({ page, request }, testInfo) => {
  let stage = 'initialization';
  try {
    const unrelatedRequests = new Set<string>();
    page.on('request', (requestEvent) => {
      const path = new URL(requestEvent.url()).pathname;
      if (path.startsWith('/v1/admin/users') || path.startsWith('/v1/admin/services') || path === '/v1/user/profile') {
        unrelatedRequests.add(path);
      }
    });

    stage = 'open_pki_console';
    const shell = await page.goto('/setup/admin/');
    expect(shell?.ok()).toBe(true);
    await expect(page.getByRole('heading', { name: '私有 CA 控制台' })).toBeVisible();
    await expect(page.getByLabel('Admin Client ID')).toHaveCount(0);
    await expect(page.getByLabel('当前运行模式')).toHaveText('Standalone PKI');
    await expect(page.getByText('兼容 API 仍按身份和权限处理请求。')).toHaveCount(0);
    await assertPageFitsViewport(page);

    for (const path of ['/v1/admin/scheduler/catalog', '/v1/admin/entitlements', '/v1/admin/quotas', '/v1/tenant/self']) {
      expect((await request.get(path)).status()).toBe(404);
    }

    stage = 'reject_unauthenticated_private_ca_write';
    const unauthenticated = await request.post('/v1/admin/private-ca/trust-domains', {
      data: { name: `unauthorized-${Date.now()}.test` }
    });
    expect(unauthenticated.status()).toBe(401);

    stage = 'reject_machine_admin_token_route';
    const machineTokenRoute = await request.post('/v1/admin/token', { data: {} });
    expect(machineTokenRoute.status()).toBe(404);

    stage = 'named_admin_login';
    await page.getByLabel('具名管理员用户名').fill(humanAdminUsername);
    await page.getByLabel('具名管理员密码').fill(humanAdminPassword);
    const tokenResponsePromise = page.waitForResponse((response) =>
      response.url().endsWith('/v1/auth/token') && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: '登录具名管理员' }).click();
    const tokenResponse = await tokenResponsePromise;
    expect(tokenResponse.ok()).toBe(true);
    const token = (await tokenResponse.json() as { access_token: string }).access_token;

    stage = 'recent_totp_verification';
    const projectStepOffset = testInfo.project.name === 'real-mobile' ? 2 : 1;
    const humanTotp = await nextUnusedTotp(
      humanAdminTotpSeed,
      humanAdminTotpLastStep,
      humanAdminTotpLastStep + projectStepOffset
    );
    await page.getByLabel('TOTP 验证码').fill(humanTotp.code);
    const mfaResponsePromise = page.waitForResponse((response) =>
      response.url().endsWith('/v1/user/mfa/verify') && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: '验证并进入 PKI 控制台' }).click();
    const mfaResponse = await mfaResponsePromise;
    expect(mfaResponse.ok()).toBe(true);
    await expect(page.getByText(/服务器会在每个 Private CA 请求中核验账号当前权限/)).toBeVisible();

    const suffix = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    const domainName = `real-pki-${suffix}.test`;
    stage = 'create_trust_domain';
    await page.getByLabel('名称', { exact: true }).first().fill(domainName);
    const domainResponsePromise = page.waitForResponse((response) =>
      response.url().endsWith('/v1/admin/private-ca/trust-domains')
      && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: '创建信任域' }).click();
    const domainResponse = await domainResponsePromise;
    expect(domainResponse.ok()).toBe(true);
    const domain = await domainResponse.json() as { id: string };
    await expect(page.getByLabel('信任域 ID')).toHaveValue(domain.id);

    stage = 'read_trust_domain';
    const domainReadPromise = page.waitForResponse((response) =>
      response.url().endsWith(`/v1/admin/private-ca/trust-domains/${encodeURIComponent(domain.id)}`)
      && response.request().method() === 'GET'
    );
    await page.getByRole('button', { name: '读取信任域' }).click();
    const domainRead = await domainReadPromise;
    expect(domainRead.ok()).toBe(true);
    expect((await domainRead.json()).name).toBe(domainName);

    stage = 'create_and_activate_profile';
    await page.getByLabel('名称', { exact: true }).nth(1).fill(`profile-${suffix}`);
    const profileCreatePromise = page.waitForResponse((response) =>
      response.url().endsWith('/v1/admin/private-ca/profiles')
      && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: '创建证书配置' }).click();
    const profileCreate = await profileCreatePromise;
    expect(profileCreate.ok()).toBe(true);
    const profile = await profileCreate.json() as { id: string };
    await expect(page.getByLabel('证书配置 ID')).toHaveValue(profile.id);
    const activatePromise = page.waitForResponse((response) =>
      response.url().endsWith(`/v1/admin/private-ca/profiles/${encodeURIComponent(profile.id)}/activate`)
      && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: '启用配置' }).click();
    const activated = await activatePromise;
    expect(activated.ok()).toBe(true);
    expect((await activated.json()).status).toBe('active');

    stage = 'read_profile';
    const profileReadPromise = page.waitForResponse((response) =>
      response.url().endsWith(`/v1/admin/private-ca/profiles/${encodeURIComponent(profile.id)}`)
      && response.request().method() === 'GET'
    );
    await page.getByRole('button', { name: '读取配置' }).click();
    const profileRead = await profileReadPromise;
    expect(profileRead.ok()).toBe(true);
    expect((await profileRead.json()).id).toBe(profile.id);
    await exercisePrivateCaLifecycle(page, suffix, (next) => { stage = next; });
    stage = 'renewal_alerts';
    await exerciseRenewalAlerts(page, request, { domainId: domain.id, profileId: profile.id, suffix, token });
    stage = 'certificate_inventory';
    await exerciseCertificateInventory(
      page, request, { domainId: domain.id, profileId: profile.id, suffix, token }, (next) => { stage = next; }
    );
    await assertPageFitsViewport(page);

    stage = 'check_no_general_admin_probes';
    expect([...unrelatedRequests]).toEqual([]);
  } catch {
    throw new Error(`Real-service check failed: Standalone PKI console at ${stage}. Sensitive diagnostics suppressed.`);
  }
});
