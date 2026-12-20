import { expect, test } from '@playwright/test';

const adminRoute = '/setup/admin/';

async function mockAdminData(page: import('@playwright/test').Page) {
  await page.route('**/v1/admin/token', async (route) => {
    await route.fulfill({ json: { access_token: 'admin-access-token' } });
  });
  await page.route('**/v1/auth/me', async (route) => {
    await route.fulfill({
      json: {
        sub: 'client:admin-root',
        principal_type: 'client',
        scope: ['admin'],
        role: ['admin']
      }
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
  await page.route('**/v1/admin/clients?limit=50', async (route) => {
    await route.fulfill({
      json: { data: [{ id: 'client-1', name: 'Portal', description: 'Portal client', active: true }] }
    });
  });
  await page.route('**/api/rbac/roles?limit=50', async (route) => {
    await route.fulfill({ json: { data: [{ id: 'role-1', name: 'admin', scope: 'platform' }] } });
  });
  await page.route('**/api/rbac/permissions?limit=50', async (route) => {
    await route.fulfill({ json: { data: [{ id: 'permission-1', name: 'users:read' }] } });
  });
}

async function login(page: import('@playwright/test').Page) {
  await page.getByLabel('Admin Client ID').fill('admin-root');
  await page.getByLabel('Admin Client Secret').fill('test-secret');
  await page.getByRole('button', { name: '登录' }).click();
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

test('admin console renders users, clients, roles and permissions and clears token on logout', async ({ page }) => {
  await mockAdminData(page);
  await page.goto(adminRoute);
  await login(page);

  await expect(page.getByText('alice', { exact: true })).toBeVisible();
  await expect(page.getByText('alice@example.test', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: '客户端' }).click();
  await expect(page.getByText('Portal', { exact: true })).toBeVisible();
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
  await page.route('**/api/rbac/**', async (route) => {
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
  await page.getByRole('button', { name: '停用 alice' }).click();

  await expect(page.getByRole('status')).toHaveText('用户已停用。');
  expect(requestBody).toEqual({ active: false });
  await expect(page.getByRole('button', { name: '启用 alice' })).toBeVisible();
});

test('admin console reports a forbidden user write without changing the row', async ({ page }) => {
  await mockAdminData(page);
  await page.route('**/v1/admin/users/user-1', async (route) => {
    await route.fulfill({ status: 403, json: { message: 'Forbidden' } });
  });

  await page.goto(adminRoute);
  await login(page);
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
  await page.getByRole('button', { name: '角色与权限' }).click();
  await page.getByLabel('角色名称').fill('support_operator');
  await page.getByLabel('描述（可选）').fill('Support operator');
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
  await page.getByRole('button', { name: '角色与权限' }).click();
  await page.getByLabel('角色名称').fill('restricted_operator');
  await page.getByLabel('描述（可选）').fill('Restricted operator');
  await page.getByRole('button', { name: '创建角色' }).click();

  await expect(page.getByRole('status', { name: '角色管理状态' })).toHaveText('没有权限创建角色（403）。');
  await expect(page.getByLabel('角色名称')).toHaveValue('restricted_operator');
  await expect(page.getByText('restricted_operator', { exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: '创建角色' })).toBeEnabled();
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
