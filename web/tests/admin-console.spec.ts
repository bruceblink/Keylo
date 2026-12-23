import { expect, test } from '@playwright/test';

const adminRoute = '/setup/admin/';

test.use({ trace: 'off', screenshot: 'off', video: 'off' });

async function mockAdminData(page: import('@playwright/test').Page) {
  await page.route('**/v1/admin/token', async (route) => {
    await route.fulfill({ json: { access_token: 'admin-access-token' } });
  });
  await page.route('**/v1/auth/token', async (route) => {
    await route.fulfill({ json: { access_token: 'named-admin-access-token' } });
  });
  await page.route('**/v1/user/mfa/verify', async (route) => {
    await route.fulfill({ json: { success: true, data: { method: 'totp', verified_until: 1_900_000_000 } } });
  });
  await page.route('**/v1/user/profile', async (route) => {
    await route.fulfill({ json: { success: true, data: { user_class: 'internal_employee' } } });
  });
  await page.route('**/v1/admin/services?limit=1', async (route) => {
    await route.fulfill({ json: { services: [] } });
  });
  await page.route('**/v1/auth/me', async (route) => {
    const namedAdmin = route.request().headers().authorization === 'Bearer named-admin-access-token';
    await route.fulfill({
      json: namedAdmin
        ? { sub: 'user:platform-operator', uid: 'user-1', principal_type: 'user', scope: ['admin'], role: ['admin'] }
        : { sub: 'client:admin-root', principal_type: 'client', scope: ['admin'], role: ['admin'] }
    });
  });
  await page.route('**/v1/admin/users?limit=50', async (route) => {
    await route.fulfill({
      json: {
        data: [
          {
            id: 'user-1',
            username: 'alice',
            email: 'alice@example.test',
            user_class: 'internal_employee',
            active: true
          }
        ]
      }
    });
  });
  await page.route('**/v1/admin/users/user-1', async (route) => {
    await route.fulfill({
      json: {
        success: true,
        data: { id: 'user-1', username: 'alice', user_class: 'internal_employee', active: true }
      }
    });
  });
  await page.route('**/v1/admin/clients?limit=50', async (route) => {
    await route.fulfill({
      json: { data: [{ id: 'client-1', name: 'Portal', description: 'Portal client', active: true }] }
    });
  });
  await page.route('**/v1/admin/services?limit=50', async (route) => {
    await route.fulfill({
      json: {
        services: [
          {
            service_id: 'billing-service',
            name: 'Billing API',
            description: 'Billing integration',
            scope_kind: 'organization',
            organization_id: 'org-1',
            integration_type: 'internal',
            active: true
          }
        ],
        pagination: { limit: 50, offset: 0, has_more: false, next_offset: null }
      }
    });
  });
  await page.route('**/api/rbac/roles?limit=50', async (route) => {
    await route.fulfill({ json: { data: [{ id: 'role-1', name: 'admin', scope: 'platform' }] } });
  });
  await page.route('**/api/rbac/permissions?limit=50', async (route) => {
    await route.fulfill({ json: { data: [{ id: 'permission-1', name: 'users:read' }] } });
  });
  await page.route('**/v1/admin/refresh-sessions?limit=50', async (route) => {
    await route.fulfill({
      json: {
        success: true,
        data: [
          {
            id: 'session-1',
            principal_id: 'user-1',
            client_id: 'client-1',
            organization_id: 'org-1',
            login_ip: '192.0.2.10',
            issued_at: 1_735_689_600,
            expires_at: 1_735_776_000,
            revoked_at: null
          }
        ],
        pagination: { limit: 50, offset: 0, has_more: false, next_offset: null }
      }
    });
  });
  await page.route('**/v1/admin/identity-sources?limit=50', async (route) => {
    await route.fulfill({
      json: {
        identity_sources: [
          {
            id: 'source-1',
            name: 'corp-oidc',
            source_type: 'oidc_upstream',
            display_name: '企业 OIDC',
            active: true,
            jit_enabled: true,
            auto_link_enabled: true,
            allowed_user_class: 'internal_employee',
            organization_strategy: 'fixed',
            organization_id: 'org-1'
          }
        ],
        pagination: { limit: 50, offset: 0, has_more: false, next_offset: null }
      }
    });
  });
}

async function login(page: import('@playwright/test').Page) {
  await page.getByLabel('Admin Client ID').fill('admin-root');
  await page.getByLabel('Admin Client Secret').fill('test-secret');
  await page.getByRole('button', { name: '登录', exact: true }).click();
}

async function authorizeHumanAdmin(page: import('@playwright/test').Page) {
  await page.getByRole('button', { name: '退出' }).click();
  await page.getByLabel('具名管理员用户名').fill('platform-operator');
  await page.getByLabel('具名管理员密码').fill('synthetic-password');
  await page.getByRole('button', { name: '登录具名管理员' }).click();
  await page.getByLabel('TOTP 验证码').fill('123456');
  await page.getByRole('button', { name: '验证并进入管理控制台' }).click();
  await expect(page.getByText('数据已更新。')).toBeVisible();
}

test('admin console defaults to a login form and keeps management data hidden', async ({ page }) => {
  let managementRequests = 0;
  await page.route('**/v1/admin/**', async (route) => {
    managementRequests += 1;
    await route.fulfill({ status: 401, json: { error: 'unauthorized' } });
  });

  await page.goto(adminRoute);

  await expect(page.getByRole('heading', { name: '管理控制台' })).toBeVisible();
  await expect(page.getByLabel('Admin Client Secret')).toBeVisible();
  await expect(page.getByText('用户', { exact: true })).toHaveCount(0);
  expect(managementRequests).toBe(0);
});

test('admin console displays a stable error for rejected credentials', async ({ page }) => {
  await page.route('**/v1/admin/token', async (route) => {
    await route.fulfill({ status: 401, json: { message: 'Invalid admin credentials' } });
  });
  await page.goto(adminRoute);
  await login(page);

  await expect(page.getByRole('status')).toHaveText('Invalid admin credentials');
  await expect(page.getByLabel('Admin Client Secret')).toBeVisible();
});

test('admin console renders users, clients, applications, roles and permissions and clears token on logout', async ({ page }) => {
  await mockAdminData(page);
  await page.goto(adminRoute);
  await login(page);

  await expect(page.getByText('alice', { exact: true })).toBeVisible();
  await expect(page.getByText('alice@example.test', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: '客户端' }).click();
  await expect(page.getByText('Portal', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: '应用' }).click();
  await expect(page.getByRole('heading', { name: '应用' })).toBeVisible();
  await expect(page.getByText('billing-service', { exact: true })).toBeVisible();
  await expect(page.getByText('Billing API', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: '角色与权限' }).click();
  await expect(page.getByText('admin', { exact: true })).toBeVisible();
  await expect(page.getByText('users:read', { exact: true })).toBeVisible();

  await page.getByRole('button', { name: '退出' }).click();
  await expect(page.getByLabel('Admin Client Secret')).toBeVisible();
  await expect(page.getByText('alice@example.test', { exact: true })).toHaveCount(0);
});

test('admin console reports forbidden management data and keeps the session view', async ({ page }) => {
  await page.route('**/v1/admin/token', async (route) => {
    await route.fulfill({ json: { access_token: 'admin-access-token' } });
  });
  await page.route('**/v1/auth/me', async (route) => {
    await route.fulfill({ json: { sub: 'client:admin-root', scope: ['admin'] } });
  });
  await page.route('**/v1/admin/users**', async (route) => {
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });
  await page.route('**/v1/admin/clients**', async (route) => {
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });
  await page.route('**/v1/admin/services**', async (route) => {
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });
  await page.route('**/api/rbac/**', async (route) => {
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });
  await page.route('**/v1/admin/refresh-sessions**', async (route) => {
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });
  await page.route('**/v1/admin/identity-sources**', async (route) => {
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });
  await page.goto(adminRoute);
  await login(page);

  await expect(page.getByRole('status')).toHaveText('没有权限访问管理数据（403）。');
  await expect(page.getByRole('button', { name: '退出' })).toBeVisible();
});

test('admin console updates a user status and reflects the API response', async ({ page }) => {
  await mockAdminData(page);
  let requestBody: unknown;
  await page.route('**/v1/admin/users/user-1', async (route) => {
    if (route.request().method() !== 'PUT') {
      await route.fallback();
      return;
    }
    requestBody = route.request().postDataJSON();
    await route.fulfill({
      json: {
        success: true,
        data: {
          id: 'user-1',
          username: 'alice',
          email: 'alice@example.test',
          user_class: 'internal_employee',
          active: false
        }
      }
    });
  });

  await page.goto(adminRoute);
  await login(page);
  await authorizeHumanAdmin(page);
  await page.getByRole('button', { name: '停用 alice' }).click();

  await expect(page.getByRole('status')).toHaveText('用户已停用。');
  expect(requestBody).toEqual({ active: false });
  await expect(page.getByRole('button', { name: '启用 alice' })).toBeVisible();
});

test('admin console reports a forbidden user write without changing the row', async ({ page }) => {
  await mockAdminData(page);
  await page.route('**/v1/admin/users/user-1', async (route) => {
    if (route.request().method() !== 'PUT') {
      await route.fallback();
      return;
    }
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });

  await page.goto(adminRoute);
  await login(page);
  await authorizeHumanAdmin(page);
  await page.getByRole('button', { name: '停用 alice' }).click();

  await expect(page.getByRole('status')).toHaveText('没有权限更新用户（403）。');
  await expect(page.getByText('启用', { exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: '停用 alice' })).toBeVisible();
});

test('admin console updates a client status and reflects the API response', async ({ page }) => {
  await mockAdminData(page);
  let requestBody: unknown;
  let markRequestStarted!: () => void;
  const requestStarted = new Promise<void>((resolve) => {
    markRequestStarted = resolve;
  });
  let releaseRequest!: () => void;
  const requestRelease = new Promise<void>((resolve) => {
    releaseRequest = resolve;
  });
  await page.route('**/v1/admin/clients/client-1', async (route) => {
    requestBody = route.request().postDataJSON();
    markRequestStarted();
    await requestRelease;
    await route.fulfill({ json: { success: true, client_id: 'client-1' } });
  });

  await page.goto(adminRoute);
  await login(page);
  await authorizeHumanAdmin(page);
  await page.getByRole('button', { name: '客户端' }).click();
  await page.getByRole('button', { name: '停用 Portal' }).click();
  await requestStarted;
  await expect(page.getByRole('button', { name: '停用 Portal' })).toHaveText('处理中...');
  await expect(page.getByRole('button', { name: '停用 Portal' })).toBeDisabled();
  releaseRequest();

  await expect(page.getByRole('status')).toHaveText('客户端已停用。');
  expect(requestBody).toEqual({ active: false });
  await expect(page.getByRole('button', { name: '启用 Portal' })).toBeVisible();
});

test('admin console reports a forbidden client write without changing the row', async ({ page }) => {
  await mockAdminData(page);
  await page.route('**/v1/admin/clients/client-1', async (route) => {
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });

  await page.goto(adminRoute);
  await login(page);
  await authorizeHumanAdmin(page);
  await page.getByRole('button', { name: '客户端' }).click();
  await page.getByRole('button', { name: '停用 Portal' }).click();

  await expect(page.getByRole('status')).toHaveText('没有权限更新客户端（403）。');
  await expect(page.getByText('启用', { exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: '停用 Portal' })).toBeVisible();
});

test('admin console creates a role and appends the API response', async ({ page }) => {
  await mockAdminData(page);
  let requestBody: unknown;
  await page.route('**/api/rbac/roles', async (route) => {
    if (route.request().method() !== 'POST') {
      await route.fallback();
      return;
    }
    requestBody = route.request().postDataJSON();
    await route.fulfill({
      json: {
        success: true,
        data: {
          id: 'role-2',
          name: 'support_operator',
          description: 'Support operator',
          assignable_to: 'user',
          scope: 'platform'
        }
      }
    });
  });

  await page.goto(adminRoute);
  await login(page);
  await authorizeHumanAdmin(page);
  await page.getByRole('button', { name: '角色与权限' }).click();
  await page.getByLabel('角色名称').fill('support_operator');
  await page.locator('#admin-role-description').fill('Support operator');
  await page.getByLabel('可分配给').selectOption('user');
  await page.getByRole('button', { name: '创建角色' }).click();

  await expect(page.getByRole('status', { name: '角色管理状态' })).toHaveText('角色已创建。');
  await expect(page.getByText('support_operator', { exact: true })).toBeVisible();
  await expect(page.getByLabel('角色名称')).toHaveValue('');
  expect(requestBody).toEqual({
    name: 'support_operator',
    description: 'Support operator',
    assignable_to: 'user'
  });
});

test('admin console reports a forbidden role write and keeps the form data', async ({ page }) => {
  await mockAdminData(page);
  await page.route('**/api/rbac/roles', async (route) => {
    if (route.request().method() !== 'POST') {
      await route.fallback();
      return;
    }
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });

  await page.goto(adminRoute);
  await login(page);
  await authorizeHumanAdmin(page);
  await page.getByRole('button', { name: '角色与权限' }).click();
  await page.getByLabel('角色名称').fill('restricted_operator');
  await page.locator('#admin-role-description').fill('Restricted operator');
  await page.getByRole('button', { name: '创建角色' }).click();

  await expect(page.getByRole('status', { name: '角色管理状态' })).toHaveText('没有权限创建角色（403）。');
  await expect(page.getByLabel('角色名称')).toHaveValue('restricted_operator');
  await expect(page.getByText('restricted_operator', { exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: '创建角色' })).toBeEnabled();
});

test('admin console creates a permission and appends the API response', async ({ page }) => {
  await mockAdminData(page);
  let requestBody: unknown;
  await page.route('**/api/rbac/permissions', async (route) => {
    if (route.request().method() !== 'POST') {
      await route.fallback();
      return;
    }
    requestBody = route.request().postDataJSON();
    await route.fulfill({
      json: {
        success: true,
        data: {
          id: 'permission-2',
          name: 'users:write',
          description: 'Update users'
        }
      }
    });
  });

  await page.goto(adminRoute);
  await login(page);
  await authorizeHumanAdmin(page);
  await page.getByRole('button', { name: '角色与权限' }).click();
  await page.getByLabel('权限名称').fill('users:write');
  await page.locator('#admin-permission-description').fill('Update users');
  await page.getByRole('button', { name: '创建权限' }).click();

  await expect(page.getByRole('status', { name: '权限管理状态' })).toHaveText('权限已创建。');
  await expect(page.getByText('users:write', { exact: true })).toBeVisible();
  await expect(page.getByLabel('权限名称')).toHaveValue('');
  expect(requestBody).toEqual({ name: 'users:write', description: 'Update users' });
});

test('admin console reports a forbidden permission write and keeps the form data', async ({ page }) => {
  await mockAdminData(page);
  await page.route('**/api/rbac/permissions', async (route) => {
    if (route.request().method() !== 'POST') {
      await route.fallback();
      return;
    }
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });

  await page.goto(adminRoute);
  await login(page);
  await authorizeHumanAdmin(page);
  await page.getByRole('button', { name: '角色与权限' }).click();
  await page.getByLabel('权限名称').fill('restricted:write');
  await page.locator('#admin-permission-description').fill('Restricted permission');
  await page.getByRole('button', { name: '创建权限' }).click();

  await expect(page.getByRole('status', { name: '权限管理状态' })).toHaveText('没有权限创建权限（403）。');
  await expect(page.getByLabel('权限名称')).toHaveValue('restricted:write');
  await expect(page.getByText('restricted:write', { exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: '创建权限' })).toBeEnabled();
});

test('admin console exposes a retry action after a dashboard read error', async ({ page }) => {
  await mockAdminData(page);
  let userRequests = 0;
  await page.route('**/v1/admin/users?limit=50', async (route) => {
    userRequests += 1;
    if (userRequests === 1) {
      await route.fulfill({ status: 500, json: { message: 'Temporary user service failure' } });
      return;
    }
    await route.fulfill({
      json: {
        data: [
          {
            id: 'user-1',
            username: 'alice',
            email: 'alice@example.test',
            user_class: 'internal_employee',
            active: true
          }
        ]
      }
    });
  });

  await page.goto(adminRoute);
  await login(page);
  await expect(page.getByRole('status')).toHaveText('Temporary user service failure');
  await expect(page.getByRole('button', { name: '重试管理数据' })).toBeVisible();

  await page.getByRole('button', { name: '重试管理数据' }).click();
  await expect(page.getByRole('status')).toHaveText('数据已更新。');
  await expect(page.getByText('alice', { exact: true })).toBeVisible();
  expect(userRequests).toBe(2);
});

test('admin console retries an application read after a failure', async ({ page }) => {
  await mockAdminData(page);
  let applicationRequests = 0;
  await page.route('**/v1/admin/services?limit=50', async (route) => {
    applicationRequests += 1;
    if (applicationRequests === 1) {
      await route.fulfill({ status: 500, json: { message: 'Temporary application service failure' } });
      return;
    }
    await route.fulfill({
      json: {
        services: [
          {
            service_id: 'inventory-service',
            name: 'Inventory API',
            description: 'Inventory integration',
            scope_kind: 'platform',
            organization_id: null,
            integration_type: 'internal',
            active: true
          }
        ],
        pagination: { limit: 50, offset: 0, has_more: false, next_offset: null }
      }
    });
  });

  await page.goto(adminRoute);
  await login(page);
  await page.getByRole('button', { name: '应用' }).click();
  await expect(page.getByRole('heading', { name: '应用' })).toBeVisible();
  await expect(page.locator('.admin-status-row').getByRole('status')).toHaveText(
    'Temporary application service failure'
  );
  await expect(page.getByRole('button', { name: '重试管理数据' })).toBeVisible();

  await page.getByRole('button', { name: '重试管理数据' }).click();
  await expect(page.locator('.admin-status-row').getByRole('status')).toHaveText('数据已更新。');
  await expect(page.getByText('inventory-service', { exact: true })).toBeVisible();
  await expect(page.getByText('Inventory API', { exact: true })).toBeVisible();
  expect(applicationRequests).toBe(2);
});

test('admin console retries a refresh session read and renders an empty state', async ({ page }) => {
  await mockAdminData(page);
  let sessionRequests = 0;
  await page.route('**/v1/admin/refresh-sessions?limit=50', async (route) => {
    sessionRequests += 1;
    if (sessionRequests === 1) {
      await route.fulfill({ status: 500, json: { message: 'Temporary refresh session service failure' } });
      return;
    }
    await route.fulfill({
      json: { success: true, data: [], pagination: { limit: 50, offset: 0, has_more: false, next_offset: null } }
    });
  });

  await page.goto(adminRoute);
  await login(page);
  await page.getByRole('button', { name: '会话' }).click();
  await expect(page.getByRole('heading', { name: '会话' })).toBeVisible();
  await expect(page.getByRole('status')).toHaveText('Temporary refresh session service failure');
  await expect(page.getByRole('button', { name: '重试管理数据' })).toBeVisible();

  await page.getByRole('button', { name: '重试管理数据' }).click();
  await expect(page.getByRole('status')).toHaveText('数据已更新。');
  await expect(page.getByText('暂无会话数据。')).toBeVisible();
  expect(sessionRequests).toBe(2);
});

test('admin console retries an identity source read after a failure', async ({ page }) => {
  await mockAdminData(page);
  let identitySourceRequests = 0;
  await page.route('**/v1/admin/identity-sources?limit=50', async (route) => {
    identitySourceRequests += 1;
    if (identitySourceRequests === 1) {
      await route.fulfill({ status: 500, json: { message: 'Temporary identity source service failure' } });
      return;
    }
    await route.fulfill({
      json: {
        identity_sources: [
          {
            id: 'source-2',
            name: 'partner-saml',
            source_type: 'saml_upstream',
            display_name: '合作方 SAML',
            active: true,
            jit_enabled: false,
            auto_link_enabled: false,
            allowed_user_class: 'external_user',
            organization_strategy: 'fixed',
            organization_id: 'org-2'
          }
        ],
        pagination: { limit: 50, offset: 0, has_more: false, next_offset: null }
      }
    });
  });

  await page.goto(adminRoute);
  await login(page);
  await page.getByRole('button', { name: '身份源' }).click();
  await expect(page.getByRole('heading', { name: '身份源' })).toBeVisible();
  await expect(page.getByRole('status')).toHaveText('Temporary identity source service failure');
  await expect(page.getByRole('button', { name: '重试管理数据' })).toBeVisible();

  await page.getByRole('button', { name: '重试管理数据' }).click();
  await expect(page.getByRole('status')).toHaveText('数据已更新。');
  await expect(page.getByText('合作方 SAML', { exact: true })).toBeVisible();
  await expect(page.getByText('partner-saml', { exact: true })).toBeVisible();
  expect(identitySourceRequests).toBe(2);
});

test('admin console renders read-only refresh sessions and identity sources', async ({ page }) => {
  await mockAdminData(page);
  await page.goto(adminRoute);
  await login(page);

  await page.getByRole('button', { name: '会话' }).click();
  await expect(page.getByRole('heading', { name: '会话' })).toBeVisible();
  await expect(page.getByText('session-1', { exact: true })).toBeVisible();
  await expect(page.getByText('192.0.2.10', { exact: true })).toBeVisible();
  await expect(page.getByText('有效', { exact: true })).toBeVisible();

  await page.getByRole('button', { name: '身份源' }).click();
  await expect(page.getByRole('heading', { name: '身份源' })).toBeVisible();
  await expect(page.getByText('企业 OIDC', { exact: true })).toBeVisible();
  await expect(page.getByText('corp-oidc', { exact: true })).toBeVisible();
  await expect(page.getByText('oidc_upstream', { exact: true })).toBeVisible();
});

test('admin console revokes a refresh session and updates its state', async ({ page }) => {
  await mockAdminData(page);
  let requestMethod = '';
  await page.route('**/v1/admin/refresh-sessions/session-1', async (route) => {
    requestMethod = route.request().method();
    await route.fulfill({ json: { success: true, message: 'Refresh session revoked successfully' } });
  });

  await page.goto(adminRoute);
  await login(page);
  await authorizeHumanAdmin(page);
  await page.getByRole('button', { name: '会话' }).click();
  await page.getByRole('button', { name: '撤销会话 session-1' }).click();

  await expect(page.getByRole('status')).toHaveText('会话已撤销。');
  expect(requestMethod).toBe('DELETE');
  await expect(page.getByRole('cell', { name: '已撤销', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: '已撤销会话 session-1' })).toBeDisabled();
});

test('admin console preserves a refresh session after forbidden revoke', async ({ page }) => {
  await mockAdminData(page);
  await page.route('**/v1/admin/refresh-sessions/session-1', async (route) => {
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });

  await page.goto(adminRoute);
  await login(page);
  await authorizeHumanAdmin(page);
  await page.getByRole('button', { name: '会话' }).click();
  await page.getByRole('button', { name: '撤销会话 session-1' }).click();

  await expect(page.getByRole('status')).toHaveText('没有权限撤销会话（403）。');
  await expect(page.getByText('有效', { exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: '撤销会话 session-1' })).toBeEnabled();
});

test('admin console updates an identity source status and reflects the API response', async ({ page }) => {
  await mockAdminData(page);
  let requestBody: unknown;
  await page.route('**/v1/admin/identity-sources/source-1', async (route) => {
    requestBody = route.request().postDataJSON();
    await route.fulfill({
      json: {
        id: 'source-1',
        name: 'corp-oidc',
        source_type: 'oidc_upstream',
        display_name: '企业 OIDC',
        active: false,
        jit_enabled: true,
        auto_link_enabled: true,
        allowed_user_class: 'internal_employee',
        organization_strategy: 'fixed',
        organization_id: 'org-1',
        config: { client_secret: '[REDACTED]' }
      }
    });
  });

  await page.goto(adminRoute);
  await login(page);
  await authorizeHumanAdmin(page);
  await page.getByRole('button', { name: '身份源' }).click();
  await page.getByRole('button', { name: '停用 企业 OIDC' }).click();

  await expect(page.getByRole('status')).toHaveText('身份源已停用。');
  expect(requestBody).toEqual({ active: false });
  await expect(page.getByRole('button', { name: '启用 企业 OIDC' })).toBeVisible();
});

test('admin console preserves an identity source after forbidden status update', async ({ page }) => {
  await mockAdminData(page);
  await page.route('**/v1/admin/identity-sources/source-1', async (route) => {
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });

  await page.goto(adminRoute);
  await login(page);
  await authorizeHumanAdmin(page);
  await page.getByRole('button', { name: '身份源' }).click();
  await page.getByRole('button', { name: '停用 企业 OIDC' }).click();

  await expect(page.getByRole('status')).toHaveText('没有权限更新身份源（403）。');
  await expect(page.getByRole('button', { name: '停用 企业 OIDC' })).toBeEnabled();
  await expect(
    page.getByRole('row').filter({ hasText: '企业 OIDC' }).getByRole('cell', { name: '启用', exact: true })
  ).toHaveCount(3);
});

test('admin console shows the session loading state while the API is pending', async ({ page }) => {
  await mockAdminData(page);
  let releaseRequest!: () => void;
  const requestRelease = new Promise<void>((resolve) => {
    releaseRequest = resolve;
  });
  await page.route('**/v1/admin/refresh-sessions?limit=50', async (route) => {
    await requestRelease;
    await route.fulfill({ json: { success: true, data: [], pagination: { limit: 50, offset: 0, has_more: false } } });
  });

  await page.goto(adminRoute);
  const loginPromise = login(page);
  await expect(page.getByRole('button', { name: '会话' })).toBeVisible();
  await page.getByRole('button', { name: '会话' }).click();
  await expect(page.getByText('正在读取会话数据...')).toBeVisible();
  releaseRequest();
  await loginPromise;
  await expect(page.getByText('暂无会话数据。')).toBeVisible();
});

test('admin console shows empty states for sessions and identity sources', async ({ page }) => {
  await mockAdminData(page);
  await page.route('**/v1/admin/refresh-sessions?limit=50', async (route) => {
    await route.fulfill({ json: { success: true, data: [], pagination: { limit: 50, offset: 0, has_more: false } } });
  });
  await page.route('**/v1/admin/identity-sources?limit=50', async (route) => {
    await route.fulfill({ json: { identity_sources: [], pagination: { limit: 50, offset: 0, has_more: false } } });
  });

  await page.goto(adminRoute);
  await login(page);
  await page.getByRole('button', { name: '会话' }).click();
  await expect(page.getByText('暂无会话数据。')).toBeVisible();
  await page.getByRole('button', { name: '身份源' }).click();
  await expect(page.getByText('暂无身份源数据。')).toBeVisible();
});

test('admin console shows application loading and empty states', async ({ page }) => {
  await mockAdminData(page);
  let releaseRequest!: () => void;
  const requestRelease = new Promise<void>((resolve) => {
    releaseRequest = resolve;
  });
  await page.route('**/v1/admin/services?limit=50', async (route) => {
    await requestRelease;
    await route.fulfill({ json: { services: [], pagination: { limit: 50, offset: 0, has_more: false } } });
  });

  await page.goto(adminRoute);
  const loginPromise = login(page);
  await expect(page.getByRole('button', { name: '应用' })).toBeVisible();
  await page.getByRole('button', { name: '应用' }).click();
  await expect(page.getByText('正在读取应用数据...')).toBeVisible();
  releaseRequest();
  await loginPromise;
  await expect(page.getByText('暂无应用数据。')).toBeVisible();
});

test('admin console blocks human-bound writes until recent MFA is verified', async ({ page }) => {
  await mockAdminData(page);
  let serviceWriteRequests = 0;
  let roleWriteRequests = 0;
  await page.route('**/v1/admin/services', async (route) => {
    if (route.request().method() === 'POST') serviceWriteRequests += 1;
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });
  await page.route('**/api/rbac/roles', async (route) => {
    if (route.request().method() === 'POST') roleWriteRequests += 1;
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });

  await page.goto(adminRoute);
  await login(page);
  await expect(page.getByRole('button', { name: '停用 alice' })).toBeDisabled();
  await page.getByRole('button', { name: '客户端' }).click();
  await expect(page.getByRole('button', { name: '停用 Portal' })).toBeDisabled();
  await page.getByRole('button', { name: '应用' }).click();
  await expect(page.getByRole('button', { name: '创建应用' })).toBeDisabled();
  await page.getByRole('button', { name: '角色与权限' }).click();
  await expect(page.getByRole('button', { name: '创建角色' })).toBeDisabled();
  await expect(page.getByRole('button', { name: '创建权限' })).toBeDisabled();
  await page.getByRole('button', { name: '会话' }).click();
  await expect(page.getByRole('button', { name: '撤销会话 session-1' })).toBeDisabled();
  await page.getByRole('button', { name: '身份源' }).click();
  await expect(page.getByRole('button', { name: '停用 企业 OIDC' })).toBeDisabled();
  expect(serviceWriteRequests).toBe(0);
  expect(roleWriteRequests).toBe(0);
});

test('admin console creates an application and clears the service secret', async ({ page }) => {
  await mockAdminData(page);
  let requestBody: unknown;
  await page.route('**/v1/admin/services', async (route) => {
    if (route.request().method() !== 'POST') {
      await route.fallback();
      return;
    }
    requestBody = route.request().postDataJSON();
    await route.fulfill({
      json: {
        service_id: 'inventory-api',
        scope_kind: 'platform',
        organization_id: null,
        message: 'Service registered successfully'
      }
    });
  });

  await page.goto(adminRoute);
  await login(page);
  await authorizeHumanAdmin(page);
  await page.getByRole('button', { name: '应用' }).click();
  await page.getByLabel('服务 ID').fill('inventory-api');
  await page.getByLabel('服务密钥').fill('inventory-secret');
  await page.getByLabel('应用名称').fill('Inventory API');
  await page.getByLabel('描述（可选）').fill('Inventory integration');
  await page.getByLabel('允许 scope（用空格或逗号分隔）').fill('read, write');
  await page.getByLabel('允许 audience（用空格或逗号分隔）').fill('api admin-backend');
  await page.getByRole('button', { name: '创建应用' }).click();

  await expect(page.getByRole('status', { name: '应用管理状态' })).toHaveText('应用已创建。');
  await expect(page.getByText('inventory-api', { exact: true })).toBeVisible();
  await expect(page.getByLabel('服务密钥')).toHaveValue('');
  await expect(page.getByLabel('服务 ID')).toHaveValue('');
  expect(requestBody).toEqual({
    service_id: 'inventory-api',
    service_secret: 'inventory-secret',
    name: 'Inventory API',
    description: 'Inventory integration',
    allowed_scopes: ['read', 'write'],
    allowed_audiences: ['api', 'admin-backend'],
    integration_type: 'internal',
    introspection_allowed: true
  });
});

test('admin console keeps application form data after a forbidden write', async ({ page }) => {
  await mockAdminData(page);
  await page.route('**/v1/admin/services', async (route) => {
    if (route.request().method() !== 'POST') {
      await route.fallback();
      return;
    }
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });

  await page.goto(adminRoute);
  await login(page);
  await authorizeHumanAdmin(page);
  await page.getByRole('button', { name: '应用' }).click();
  await page.getByLabel('服务 ID').fill('restricted-api');
  await page.getByLabel('服务密钥').fill('restricted-secret');
  await page.getByLabel('应用名称').fill('Restricted API');
  await page.getByRole('button', { name: '创建应用' }).click();

  await expect(page.getByRole('status', { name: '应用管理状态' })).toHaveText('没有权限创建应用（403）。');
  await expect(page.getByLabel('服务 ID')).toHaveValue('restricted-api');
  await expect(page.getByLabel('服务密钥')).toHaveValue('restricted-secret');
  await expect(page.getByText('restricted-api', { exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: '创建应用' })).toBeEnabled();
});
