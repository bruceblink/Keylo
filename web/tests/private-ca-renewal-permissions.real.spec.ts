import { randomBytes } from 'node:crypto';
import { expect, test, type APIRequestContext, type Page } from '@playwright/test';
import { pkiReaderFixture } from './support/pki-reader-fixture';
import { exerciseRenewalAlerts } from './support/private-ca-renewal-alerts';
import { exerciseRecoveryRetry } from './support/private-ca-recovery-retry';
import { nextUnusedTotp } from './support/totp';

async function login(page: Page, username: string, password: string, seed: string, lastStep: number) {
  await page.getByLabel('具名管理员用户名').fill(username);
  await page.getByLabel('具名管理员密码').fill(password);
  const tokenResponse = page.waitForResponse((r) => r.url().endsWith('/v1/auth/token') && r.request().method() === 'POST');
  await page.getByRole('button', { name: '登录具名管理员' }).click();
  const response = await tokenResponse;
  expect(response.ok()).toBe(true);
  const token = (await response.json() as { access_token: string }).access_token;
  const code = await nextUnusedTotp(seed, lastStep, lastStep + 1);
  await page.getByLabel('TOTP 验证码').fill(code.code);
  const verified = page.waitForResponse((r) => r.url().endsWith('/v1/user/mfa/verify') && r.request().method() === 'POST');
  await page.getByRole('button', { name: '验证并进入 PKI 控制台' }).click();
  expect((await verified).ok()).toBe(true);
  await expect(page.getByText(/服务器会在每个 Private CA 请求中核验账号当前权限/)).toBeVisible();
  return token;
}

async function enrollTotp(request: APIRequestContext, username: string, password: string) {
  const loginResponse = await request.post('/v1/auth/token', { data: { client_id: username, client_secret: password } });
  expect(loginResponse.ok()).toBe(true);
  const token = (await loginResponse.json() as { access_token: string }).access_token;
  const headers = { Authorization: `Bearer ${token}` };
  const enrolled = await request.post('/v1/user/mfa/totp/enroll', { headers });
  expect(enrolled.ok()).toBe(true);
  const seed = (await enrolled.json() as { data: { manual_entry_key: string } }).data.manual_entry_key;
  const step = Math.floor(Date.now() / 30_000);
  const code = await nextUnusedTotp(seed, step - 1, step);
  const verified = await request.post('/v1/user/mfa/totp/verify', { headers, data: { code: code.code } });
  expect(verified.ok()).toBe(true);
  return { seed, step: code.step };
}

async function createDomainAndProfile(request: APIRequestContext, token: string, suffix: string) {
  const headers = { Authorization: `Bearer ${token}` };
  const domain = await request.post('/v1/admin/private-ca/trust-domains', { headers, data: { name: `permissions-${suffix}.test` } });
  expect(domain.ok()).toBe(true);
  const domainId = (await domain.json() as { id: string }).id;
  const profile = await request.post('/v1/admin/private-ca/profiles', {
    headers, data: { trust_domain_id: domainId, name: `profile-${suffix}`, version: 1, profile_type: 'server' }
  });
  expect(profile.ok()).toBe(true);
  const profileId = (await profile.json() as { id: string }).id;
  expect((await request.post(`/v1/admin/private-ca/profiles/${profileId}/activate`, { headers })).ok()).toBe(true);
  return { domainId, profileId };
}

test('Standalone PKI renewal permissions use live authorization', async ({ page, request }, testInfo) => {
  test.setTimeout(240_000);
  let stage = 'bootstrap_login';
  try {
    const username = process.env.KEYLO_REAL_HUMAN_ADMIN_USERNAME!;
    const password = process.env.KEYLO_REAL_HUMAN_ADMIN_PASSWORD!;
    const seed = process.env.KEYLO_REAL_HUMAN_ADMIN_TOTP_SEED!;
    const step = Number(process.env.KEYLO_REAL_HUMAN_ADMIN_TOTP_LAST_STEP);
    const suffix = randomBytes(8).toString('hex');
    const reader = `reader-${suffix}`;
    const readerPassword = `Reader#${randomBytes(24).toString('hex')}A9!`;
    await page.goto('/setup/admin/');
    const adminToken = await login(page, username, password, seed, step + (testInfo.project.name === 'real-mobile' ? 1 : 0));

    stage = 'seed_metadata';
    const { domainId, profileId } = await createDomainAndProfile(request, adminToken, suffix);
    const { certificateId, subject } = await exerciseRenewalAlerts(page, request, {
      domainId, profileId, suffix, token: adminToken
    });
    await pkiReaderFixture('fail_task', { KEYLO_REAL_FIXTURE_CERTIFICATE_ID: certificateId });
    stage = 'recover_with_lost_response';
    await exerciseRecoveryRetry(page, suffix);
    stage = 'create_reader';
    await pkiReaderFixture('create_reader', {
      KEYLO_REAL_FIXTURE_USERNAME: reader, KEYLO_REAL_FIXTURE_USER_PASSWORD: readerPassword
    });
    const readerTotp = await enrollTotp(request, reader, readerPassword);
    await page.getByRole('button', { name: '退出', exact: true }).click();
    stage = 'reader_login';
    const readerToken = await login(page, reader, readerPassword, readerTotp.seed, readerTotp.step);
    const panel = page.getByRole('region', { name: '证书续期告警' });
    stage = 'read_alerts';
    const read = page.waitForResponse((r) => new URL(r.url()).pathname === '/v1/admin/private-ca/renewals/alerts');
    await panel.getByRole('button', { name: '查询续期告警' }).click();
    expect((await read).status()).toBe(200);
    await expect(panel.getByRole('heading', { name: subject })).toBeVisible();
    stage = 'read_certificate_inventory';
    const inventory = page.getByRole('region', { name: '证书库存' });
    await inventory.getByLabel('信任域筛选 ID').fill(domainId);
    const inventoryRead = page.waitForResponse((r) => new URL(r.url()).pathname === '/v1/admin/private-ca/certificates');
    await inventory.getByRole('button', { name: '查询证书' }).click();
    expect((await inventoryRead).status()).toBe(200);
    await expect(inventory.getByText(subject)).toBeVisible();
    const card = panel.getByRole('listitem').filter({ has: page.getByRole('heading', { name: subject, exact: true }) });
    stage = 'reject_recovery_write';
    const write = page.waitForResponse((r) => /\/v1\/admin\/private-ca\/renewals\/[^/]+\/recover$/.test(new URL(r.url()).pathname));
    await card.getByRole('button', { name: '查询恢复结果' }).click();
    expect((await write).status()).toBe(403);
    await expect(panel.getByRole('alert')).toContainText('没有提交恢复请求的权限');
    await expect(panel.getByRole('heading', { name: subject })).toBeVisible();
    stage = 'revoke_reader';
    await pkiReaderFixture('revoke_reader', { KEYLO_REAL_FIXTURE_USERNAME: reader });
    const inventoryDenied = page.waitForResponse((r) => new URL(r.url()).pathname === '/v1/admin/private-ca/certificates');
    await inventory.getByRole('button', { name: '查询证书' }).click();
    expect((await inventoryDenied).status()).toBe(403);
    await expect(inventory.getByRole('alert')).toContainText('没有读取证书的权限');
    await expect(inventory.getByText(subject)).toHaveCount(0);
    const denied = page.waitForResponse((r) => new URL(r.url()).pathname === '/v1/admin/private-ca/renewals/alerts');
    await panel.getByRole('button', { name: '刷新告警' }).click();
    expect((await denied).status()).toBe(403);
    await expect(panel.getByRole('alert')).toContainText('没有读取告警的权限');
    await expect(panel.getByRole('heading', { name: subject })).toHaveCount(0);
    stage = 'expire_session';
    if (testInfo.project.name === 'real-mobile') {
      expect((await request.post('/v1/auth/logout', { headers: { Authorization: `Bearer ${readerToken}` } })).ok()).toBe(true);
    } else {
      const claims = JSON.parse(Buffer.from(readerToken.split('.')[1], 'base64url').toString('utf8')) as { exp: number };
      expect(Number.isSafeInteger(claims.exp)).toBe(true);
      // The test service uses a 90-second token lifetime. JWT validation allows 60 seconds of clock skew.
      const remaining = (claims.exp + 65) * 1000 - Date.now();
      expect(remaining).toBeLessThanOrEqual(155_000);
      if (remaining > 0) await new Promise((resolve) => setTimeout(resolve, remaining));
    }
    const expired = page.waitForResponse((r) => new URL(r.url()).pathname === '/v1/admin/private-ca/renewals/alerts');
    await panel.getByRole('button', { name: '重试查询' }).click();
    expect((await expired).status()).toBe(401);
    await expect(page.getByRole('alert')).toContainText('登录会话已失效');
  } catch {
    throw new Error(`Real-service check failed: Standalone PKI renewal permissions at ${stage}. Sensitive diagnostics suppressed.`);
  }
});
