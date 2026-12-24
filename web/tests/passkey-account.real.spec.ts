import { expect, test, type APIRequestContext, type CDPSession, type Page } from '@playwright/test';
import { randomUUID } from 'node:crypto';
import { nextUnusedTotp } from './support/totp';

async function login(page: Page, username: string, password: string): Promise<string> {
  await page.goto('/setup/account/');
  await expect(page.getByRole('heading', { name: '账户登录' })).toBeVisible();
  await page.getByLabel('用户名').fill(username);
  await page.getByLabel('密码').fill(password);
  const responsePromise = page.waitForResponse((response) =>
    response.url().endsWith('/v1/auth/token') && response.request().method() === 'POST'
  );
  await page.getByRole('button', { name: '登录账户中心' }).click();
  const response = await responsePromise;
  expect(response.ok()).toBe(true);
  const body = await response.json() as { access_token?: string };
  expect(body.access_token).toBeTruthy();
  await expect(page.getByRole('heading', { name: '账户中心' })).toBeVisible();
  return body.access_token!;
}

async function loadSelfService(page: Page) {
  const expected = ['/v1/user/menus', '/v1/user/notifications', '/v1/user/passkeys'].map((path) =>
    page.waitForResponse((response) => new URL(response.url()).pathname === path && response.request().method() === 'GET')
  );
  await page.getByRole('button', { name: '读取自助数据' }).click();
  await Promise.all(expected);
}

async function enrollTotp(request: APIRequestContext, token: string): Promise<{ seed: string; usedStep: number }> {
  const headers = { authorization: `Bearer ${token}` };
  const enrollment = await request.post('/v1/user/mfa/totp/enroll', { headers });
  expect(enrollment.ok()).toBe(true);
  const enrollmentBody = await enrollment.json() as { data?: { manual_entry_key?: string } };
  const seed = enrollmentBody.data?.manual_entry_key;
  expect(seed).toBeTruthy();
  const code = await nextUnusedTotp(seed!, -1, Math.floor(Date.now() / 30_000));
  const activation = await request.post('/v1/user/mfa/totp/verify', {
    headers,
    data: { code: code.code }
  });
  expect(activation.ok()).toBe(true);
  return { seed: seed!, usedStep: code.step };
}

async function satisfyRecentTotp(page: Page, seed: string, lastStep: number) {
  const code = await nextUnusedTotp(seed, lastStep, lastStep + 1);
  await page.getByLabel('动态验证码').fill(code.code);
  const verification = page.waitForResponse((response) =>
    response.url().endsWith('/v1/user/mfa/verify') && response.request().method() === 'POST'
  );
  await page.getByRole('button', { name: '提交验证码' }).click();
  expect((await verification).ok()).toBe(true);
}

async function addVirtualAuthenticator(page: Page): Promise<{ cdp: CDPSession; authenticatorId: string }> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true
    }
  });
  return { cdp, authenticatorId };
}

async function revokeCurrentPasskey(page: Page, expectedStatus?: number) {
  page.once('dialog', (dialog) => dialog.accept());
  const responsePromise = page.waitForResponse((response) =>
    new URL(response.url()).pathname.startsWith('/v1/user/passkeys/') && response.request().method() === 'DELETE'
  );
  await page.getByRole('button', { name: '撤销 Isolated browser key' }).click();
  const response = await responsePromise;
  if (expectedStatus) expect(response.status()).toBe(expectedStatus);
  else expect(response.ok()).toBe(true);
}

test('Passkey management uses a real local virtual authenticator', async ({ page, request }) => {
  expect(new URL(test.info().project.use.baseURL as string).hostname).toBe('localhost');
  const username = `passkey-real-${randomUUID()}`;
  const password = `PasskeyReal#${randomUUID()}aA1`;
  const createdUser = await request.post('/v1/auth/register', {
    data: { username, email: `${username}@example.test`, password }
  });
  expect(createdUser.ok()).toBe(true);
  const firstToken = await login(page, username, password);
  await loadSelfService(page);
  await expect(page.getByRole('heading', { name: 'Passkey (0)' })).toBeVisible();

  const totp = await enrollTotp(request, firstToken);
  const deniedRegistration = page.waitForResponse((response) =>
    response.url().endsWith('/v1/user/passkeys/registration/options') && response.request().method() === 'POST'
  );
  await page.getByRole('button', { name: '注册 Passkey' }).click();
  expect((await deniedRegistration).status()).toBe(403);
  await expect(page.getByRole('heading', { name: '需要近期身份验证' })).toBeVisible();
  await satisfyRecentTotp(page, totp.seed, totp.usedStep);

  const { cdp, authenticatorId } = await addVirtualAuthenticator(page);
  try {
    await expect.poll(() => page.evaluate(() => window.isSecureContext)).toBe(true);
    await page.getByLabel('Passkey 名称（可选）').fill('Isolated browser key');
    const registration = page.waitForResponse((response) =>
      response.url().endsWith('/v1/user/passkeys/registration/complete') && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: '注册 Passkey' }).click();
    expect((await registration).ok()).toBe(true);
    await expect(page.getByRole('heading', { name: 'Passkey (1)' })).toBeVisible();
    await expect(page.getByText('Isolated browser key', { exact: true })).toBeVisible();

    await page.getByRole('button', { name: '退出' }).click();
    const secondToken = await login(page, username, password);
    expect(secondToken).not.toBe(firstToken);
    await loadSelfService(page);
    await expect(page.getByRole('heading', { name: 'Passkey (1)' })).toBeVisible();

    await revokeCurrentPasskey(page, 403);
    await expect(page.getByRole('heading', { name: '需要近期身份验证' })).toBeVisible();
    const assertion = page.waitForResponse((response) =>
      response.url().endsWith('/v1/user/passkeys/authentication/complete') && response.request().method() === 'POST'
    );
    await page.getByRole('button', { name: '验证身份' }).click();
    expect((await assertion).ok()).toBe(true);
    await expect(page.getByRole('status').filter({ hasText: '身份验证成功' })).toBeVisible();

    await revokeCurrentPasskey(page);
    await expect(page.getByRole('heading', { name: 'Passkey (0)' })).toBeVisible();
    await expect(page.getByRole('status').filter({ hasText: '已撤销 Isolated browser key' })).toBeVisible();
  } finally {
    await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId }).catch(() => undefined);
    await cdp.send('WebAuthn.disable').catch(() => undefined);
    await cdp.detach().catch(() => undefined);
  }
});
