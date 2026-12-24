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

async function mockWebAuthn(page: import('@playwright/test').Page, options: { cancelCreation?: boolean } = {}) {
  await page.addInitScript(({ cancelCreation }) => {
    let shouldCancel = cancelCreation;
    class MockPublicKeyCredential {
      static parseCreationOptionsFromJSON(value: unknown) { return value; }
      static parseRequestOptionsFromJSON(value: unknown) { return value; }
      toJSON() { return {}; }
    }
    Object.defineProperty(window, 'PublicKeyCredential', { configurable: true, value: MockPublicKeyCredential });
    Object.defineProperty(navigator, 'credentials', {
      configurable: true,
      value: {
        create: async () => {
          if (shouldCancel) {
            shouldCancel = false;
            throw new DOMException('cancelled', 'NotAllowedError');
          }
          return { toJSON: () => ({ id: 'Y3JlZC1hY2NvdW50', type: 'public-key', response: { clientDataJSON: 'dGVzdA', attestationObject: 'dGVzdA' } }) };
        },
        get: async () => ({ toJSON: () => ({ id: 'Y3JlZC1hY2NvdW50', type: 'public-key', response: { clientDataJSON: 'dGVzdA', authenticatorData: 'dGVzdA', signature: 'dGVzdA', userHandle: null } }) })
      }
    });
  }, options);
}

async function openAccountCenter(page: import('@playwright/test').Page) {
  await mockAccountBase(page);
  await page.route('**/v1/user/menus', async (route) => route.fulfill({ json: { data: [{ resource: { id: 'menu-1', code: 'dashboard', name: 'Dashboard' } }] } }));
  await page.route('**/v1/user/notifications?limit=20', async (route) => route.fulfill({ json: { data: [{ notice_id: 'notice-1', title: 'Maintenance', read_at: null }] } }));
  await page.goto(accountRoute);
  await loginAccount(page);
}

async function loadAccountSelfService(page: import('@playwright/test').Page) {
  await page.getByRole('button', { name: '读取自助数据' }).click();
  await expect(page.getByRole('heading', { name: '当前菜单 (1)' })).toBeVisible();
}

test('account enterprise panel preserves menu and notification actions and completes Passkey management', async ({ page }) => {
  await mockWebAuthn(page);
  await openAccountCenter(page);
  let passkeys: Array<{ id: string; name: string; enabled: boolean; created_at: string; last_used_at: string | null }> = [];
  let recentProof = false;
  await page.route('**/v1/user/passkeys**', async (route) => {
    const url = new URL(route.request().url());
    const method = route.request().method();
    if (url.pathname === '/v1/user/passkeys' && method === 'GET') {
      await route.fulfill({ json: { data: passkeys } });
      return;
    }
    if (url.pathname === '/v1/user/passkeys/registration/options' && method === 'POST') {
      if (!recentProof) {
        await route.fulfill({ status: 403, json: { success: false, error: 'Forbidden' } });
        return;
      }
      await route.fulfill({ json: { data: { challenge_id: 'registration-challenge', options: { publicKey: { rp: { id: 'localhost' } } } } } });
      return;
    }
    if (url.pathname === '/v1/user/passkeys/registration/complete' && method === 'POST') {
      const body = route.request().postDataJSON();
      expect(body).toMatchObject({ challenge_id: 'registration-challenge', credential: { id: 'Y3JlZC1hY2NvdW50' }, name: 'Daily key' });
      passkeys = [{ id: 'passkey-row-1', name: 'Daily key', enabled: true, created_at: '2026-12-25T12:00:00', last_used_at: null }];
      recentProof = false;
      await route.fulfill({ json: { success: true, data: { id: 'passkey-row-1', name: 'Daily key' } } });
      return;
    }
    if (url.pathname === '/v1/user/passkeys/authentication/options' && method === 'POST') {
      await route.fulfill({ json: { data: { challenge_id: 'authentication-challenge', options: { publicKey: { rpId: 'localhost', allowCredentials: [] } } } } });
      return;
    }
    if (url.pathname === '/v1/user/passkeys/authentication/complete' && method === 'POST') {
      expect(route.request().postDataJSON()).toMatchObject({ challenge_id: 'authentication-challenge', credential: { id: 'Y3JlZC1hY2NvdW50' } });
      recentProof = true;
      await route.fulfill({ json: { success: true, data: { verified_until: 1_800_000_000 } } });
      return;
    }
    if (url.pathname === '/v1/user/passkeys/passkey-row-1' && method === 'DELETE') {
      if (!recentProof) {
        await route.fulfill({ status: 403, json: { success: false, error: 'Forbidden' } });
        return;
      }
      passkeys = [];
      await route.fulfill({ json: { success: true } });
      return;
    }
    throw new Error(`Unexpected Passkey request: ${method} ${url.pathname}`);
  });
  await page.route('**/v1/user/notifications?limit=20', async (route) => route.fulfill({ json: { data: [{ notice_id: 'notice-1', title: 'Maintenance', read_at: null }] } }));
  await page.route('**/v1/user/notifications/notice-1/read', async (route) => route.fulfill({ json: { success: true } }));
  await page.route('**/v1/user/mfa/verify', async (route) => {
    expect(route.request().postDataJSON()).toEqual({ totp_code: '123456' });
    recentProof = true;
    await route.fulfill({ json: { success: true, data: { method: 'totp', verified_until: 1_800_000_000 } } });
  });

  await loadAccountSelfService(page);
  await page.getByText('Dashboard', { exact: true }).waitFor();
  await page.getByText('Maintenance', { exact: true }).waitFor();
  await page.getByRole('button', { name: '标记已读' }).click();
  await expect(page.getByText('已读', { exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Passkey (0)' })).toBeVisible();
  await page.getByLabel('Passkey 名称（可选）').fill('Daily key');
  await page.getByRole('button', { name: '注册 Passkey' }).click();
  await expect(page.getByRole('heading', { name: '需要近期身份验证' })).toBeVisible();
  await page.getByLabel('动态验证码').fill('123456');
  await page.getByRole('button', { name: '提交验证码' }).click();
  await expect(page.getByText(/现在可以手动重试刚才的操作/)).toBeVisible();
  await page.getByRole('button', { name: '注册 Passkey' }).click();
  await expect(page.getByRole('heading', { name: 'Passkey (1)' })).toBeVisible();
  await expect(page.getByText('Daily key', { exact: true })).toBeVisible();
  await expect(page.getByText('最近使用', { exact: true })).toBeVisible();
  await page.once('dialog', (dialog) => dialog.accept());
  await page.getByRole('button', { name: '撤销 Daily key' }).click();
  await expect(page.getByRole('heading', { name: '需要近期身份验证' })).toBeVisible();
  await page.getByRole('button', { name: '验证身份' }).first().click();
  await expect(page.getByText(/身份验证成功/)).toBeVisible();
  await page.once('dialog', (dialog) => dialog.accept());
  await page.getByRole('button', { name: '撤销 Daily key' }).click();
  await expect(page.getByRole('heading', { name: 'Passkey (0)' })).toBeVisible();
  await expect(page.getByRole('status').filter({ hasText: '已撤销 Daily key' })).toBeVisible();
});

test('account Passkey controls show an actionable unsupported-browser state', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(window, 'PublicKeyCredential', { configurable: true, value: undefined });
    Object.defineProperty(navigator, 'credentials', { configurable: true, value: undefined });
  });
  await openAccountCenter(page);
  await page.route('**/v1/user/passkeys', async (route) => route.fulfill({ json: { data: [] } }));
  await loadAccountSelfService(page);
  await expect(page.getByRole('button', { name: '注册 Passkey' })).toBeDisabled();
  await expect(page.getByRole('status').filter({ hasText: '此页面需要安全连接和完整的 WebAuthn JSON API' })).toBeVisible();
});

test('account Passkey cancellation and expired challenges leave an actionable state', async ({ page }) => {
  await mockWebAuthn(page, { cancelCreation: true });
  await openAccountCenter(page);
  await page.route('**/v1/user/passkeys', async (route) => route.fulfill({ json: { data: [] } }));
  let complete = false;
  await page.route('**/v1/user/passkeys/registration/options', async (route) => route.fulfill({ json: { data: { challenge_id: 'expired-challenge', options: { publicKey: { rp: { id: 'localhost' } } } } } }));
  await page.route('**/v1/user/passkeys/registration/complete', async (route) => {
    complete = true;
    await route.fulfill({ status: 400, json: { success: false, error: 'passkey_challenge_expired_or_replayed' } });
  });
  await loadAccountSelfService(page);
  await page.getByRole('button', { name: '注册 Passkey' }).click();
  await expect(page.getByRole('alert')).toContainText('已取消或超时');
  expect(complete).toBe(false);
  await page.getByRole('button', { name: '注册 Passkey' }).click();
  await expect(page.getByRole('alert')).toContainText('Passkey 验证请求已过期或已使用');
  expect(complete).toBe(true);
});
