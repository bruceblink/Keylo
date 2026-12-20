import { expect, test } from '@playwright/test';

const accountRoute = '/setup/account/';

async function mockAccountApi(page: import('@playwright/test').Page) {
  await page.route('**/v1/auth/token', async (route) => {
    await route.fulfill({ json: { access_token: 'user-access-token' } });
  });
  await page.route('**/v1/auth/me', async (route) => {
    await route.fulfill({
      json: {
        sub: 'user:alice',
        uid: 'user-1',
        principal_id: 'principal-1',
        principal_type: 'user',
        organization_id: 'org-1',
        tenant_id: 'tenant-1',
        role: ['member'],
        scope: ['openid', 'profile'],
        password_change_required: false
      }
    });
  });
  await page.route('**/v1/user/profile', async (route) => {
    await route.fulfill({
      json: {
        success: true,
        data: {
          id: 'user-1',
          username: 'alice',
          email: 'alice@example.test',
          email_verified: false,
          user_class: 'external_customer',
          active: true
        }
      }
    });
  });
  await page.route('**/v1/user/identity-sources/links', async (route) => {
    await route.fulfill({
      json: {
        identity_sources: [
          {
            source_id: 'source-1',
            name: 'corp-oidc',
            display_name: '企业 OIDC',
            linked_at: '2026-12-20T10:00:00Z'
          }
        ]
      }
    });
  });
}

async function login(page: import('@playwright/test').Page) {
  await page.getByLabel('用户名').fill('alice');
  await page.getByLabel('密码').fill('current-password');
  await page.getByRole('button', { name: '登录账户中心' }).click();
}

test('account center starts with a user login form', async ({ page }) => {
  await page.goto(accountRoute);

  await expect(page.getByRole('heading', { name: '账户中心' })).toBeVisible();
  await expect(page.getByLabel('用户名')).toBeVisible();
  await expect(page.getByLabel('密码')).toBeVisible();
  await expect(page.getByRole('button', { name: '登录账户中心' })).toBeVisible();
});

test('account center renders profile and linked identity and can unlink it', async ({ page }) => {
  await mockAccountApi(page);
  await page.goto(accountRoute);
  await login(page);

  await expect(page.getByRole('heading', { name: '账户资料' })).toBeVisible();
  await expect(page.locator('dd').filter({ hasText: 'user:alice' })).toBeVisible();
  await expect(page.getByText('企业 OIDC', { exact: true })).toBeVisible();

  await page.route('**/v1/user/identity-sources/source-1/link', async (route) => {
    expect(route.request().method()).toBe('DELETE');
    await route.fulfill({ json: { success: true, source_id: 'source-1' } });
  });
  await page.getByRole('button', { name: '解除 企业 OIDC 关联' }).click();
  await expect(page.getByText('暂无关联身份源。')).toBeVisible();
  await expect(page.getByRole('status')).toHaveText('身份源关联已解除。');
});

test('account center reads and saves the self-service profile fields', async ({ page }) => {
  await mockAccountApi(page);
  let profileRequest: unknown;
  await page.route('**/v1/user/profile', async (route) => {
    if (route.request().method() === 'PUT') {
      profileRequest = route.request().postDataJSON();
      await route.fulfill({
        json: {
          success: true,
          data: {
            id: 'user-1',
            username: 'alice-updated',
            email: 'alice-updated@example.test',
            email_verified: false,
            user_class: 'external_customer',
            active: true
          }
        }
      });
      return;
    }
    await route.fulfill({
      json: {
        success: true,
        data: {
          id: 'user-1',
          username: 'alice',
          email: 'alice@example.test',
          email_verified: false,
          user_class: 'external_customer',
          active: true
        }
      }
    });
  });

  await page.goto(accountRoute);
  await login(page);

  await expect(page.getByRole('heading', { name: '个人资料' })).toBeVisible();
  await expect(page.getByLabel('用户名')).toHaveValue('alice');
  await expect(page.getByLabel('邮箱')).toHaveValue('alice@example.test');

  await page.getByLabel('用户名').fill('alice-updated');
  await page.getByLabel('邮箱').fill('alice-updated@example.test');
  await page.getByRole('button', { name: '保存个人资料' }).click();

  await expect.poll(() => profileRequest).toEqual({
    username: 'alice-updated',
    email: 'alice-updated@example.test'
  });
  await expect(page.getByLabel('用户名')).toHaveValue('alice-updated');
  await expect(page.getByRole('status')).toHaveText('个人资料已保存，邮箱待验证。');
});

test('account center shows a profile save error and can retry the read', async ({ page }) => {
  await mockAccountApi(page);
  let saveAttempts = 0;
  await page.route('**/v1/user/profile', async (route) => {
    if (route.request().method() === 'PUT') {
      saveAttempts += 1;
      if (saveAttempts === 1) {
        await route.fulfill({ status: 503, json: { message: 'Profile service unavailable' } });
        return;
      }
    }
    await route.fulfill({
      json: {
        success: true,
        data: {
          id: 'user-1',
          username: 'alice',
          email: 'alice@example.test',
          email_verified: true,
          user_class: 'external_customer',
          active: true
        }
      }
    });
  });

  await page.goto(accountRoute);
  await login(page);
  await page.getByRole('button', { name: '保存个人资料' }).click();
  await expect(page.getByRole('status')).toHaveText('Profile service unavailable');
  await expect(page.getByRole('button', { name: '重试个人资料' })).toBeVisible();

  await page.getByRole('button', { name: '保存个人资料' }).click();
  await expect(page.getByRole('status')).toHaveText('个人资料已保存。');
});

test('account center changes the password through the user endpoint', async ({ page }) => {
  await mockAccountApi(page);
  await page.goto(accountRoute);
  await login(page);

  let body: unknown;
  await page.route('**/v1/user/change-password', async (route) => {
    body = route.request().postDataJSON();
    await route.fulfill({ json: { success: true, message: 'Password changed successfully' } });
  });
  await page.getByLabel('当前密码').fill('current-password');
  await page.getByLabel('新密码').fill('new-password-strong');
  await page.getByRole('button', { name: '保存新密码' }).click();

  await expect.poll(() => body).toEqual({
    current_password: 'current-password',
    new_password: 'new-password-strong'
  });
  await expect(page.getByRole('status')).toHaveText('密码已修改。');
});

test('account center exposes a retry after account data fails', async ({ page }) => {
  let attempts = 0;
  await page.route('**/v1/auth/token', async (route) => {
    await route.fulfill({ json: { access_token: 'user-access-token' } });
  });
  await page.route('**/v1/auth/me', async (route) => {
    attempts += 1;
    if (attempts === 1) {
      await route.fulfill({ status: 503, json: { message: 'Account service unavailable' } });
      return;
    }
    await route.fulfill({ json: { sub: 'user:alice', uid: 'user-1', principal_type: 'user' } });
  });
  await page.route('**/v1/user/profile', async (route) => {
    await route.fulfill({
      json: {
        success: true,
        data: {
          id: 'user-1',
          username: 'alice',
          email: 'alice@example.test',
          email_verified: false,
          user_class: 'external_customer',
          active: true
        }
      }
    });
  });
  await page.route('**/v1/user/identity-sources/links', async (route) => {
    await route.fulfill({ json: { identity_sources: [] } });
  });
  await page.goto(accountRoute);
  await login(page);

  await expect(page.getByRole('status')).toHaveText('Account service unavailable');
  await page.getByRole('button', { name: '重试账户信息' }).click();
  await expect(page.getByRole('heading', { name: '账户资料' })).toBeVisible();
  await expect(page.getByText('账户信息已更新。')).toBeVisible();
});

test('account center keeps rejected credentials visible', async ({ page }) => {
  await page.route('**/v1/auth/token', async (route) => {
    await route.fulfill({ status: 401, json: { message: 'Invalid user credentials' } });
  });
  await page.goto(accountRoute);
  await login(page);

  await expect(page.getByRole('status')).toHaveText('Invalid user credentials');
  await expect(page.getByLabel('密码')).toBeVisible();
});
