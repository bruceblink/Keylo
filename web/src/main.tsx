import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { AccountCenterPage } from './account-center';
import { EnterpriseAdminPanel } from './enterprise-panels';
import { HumanAdminSession } from './human-admin-session';
import { PrivateCaConsole } from './private-ca-console';
import {
  RuntimeModePanel,
  SetupModeManifest,
  setupModeDependencyLabel,
  setupModeLabel,
  setupModeModuleLabel,
  type RuntimeModeState,
  useRuntimeModeManifest
} from './mode-manifest';
// @ts-ignore: CSS side-effect import without type declarations
import './styles.css';

type SetupCheck = {
  key: string;
  label: string;
  ok: boolean;
  required: boolean;
  message: string;
};

type SetupEndpoints = {
  issuer: string;
  jwks_uri: string;
  discovery_uri: string;
  admin_token_endpoint: string;
  user_token_endpoint: string;
  service_token_endpoint: string;
};

type SetupStatus = {
  enabled: boolean;
  completed: boolean;
  environment: string;
  mode?: string;
  mode_manifest?: SetupModeManifest;
  admin_client_id_configured: boolean;
  admin_client_secret_configured: boolean;
  checks: SetupCheck[];
  endpoints: SetupEndpoints;
};

type SetupInitializeResponse = {
  completed: boolean;
  admin_client_id: string;
  endpoints: SetupEndpoints;
};

type ApiError = {
  message?: string;
  error?: string;
};

type AccountMode = 'setup' | 'account-center' | 'password-reset' | 'email-verification';

type AdminTab = 'users' | 'clients' | 'applications' | 'access' | 'sessions' | 'identity-sources' | 'enterprise';
type AdminSessionMode = 'machine' | 'human';

type AdminMe = {
  sub: string;
  principal_type?: string;
  scope?: string[];
  role?: string[];
  exp?: number;
};

type AdminListResponse<T> = {
  data?: T[];
};

type AdminUser = {
  id: string;
  username?: string;
  email?: string;
  active?: boolean;
  user_class?: string;
};

type AdminClient = {
  id: string;
  name?: string;
  description?: string;
  active?: boolean;
};

type AdminService = {
  service_id: string;
  name: string;
  description?: string | null;
  scope_kind: string;
  organization_id?: string | null;
  allowed_scopes?: string[];
  allowed_audiences?: string[];
  active: boolean;
  integration_type?: string;
  introspection_allowed?: boolean;
  token_ttl_seconds?: number | null;
  owner?: string | null;
  contact?: string | null;
  created_at?: number;
  updated_at?: number;
};

type AdminServiceListResponse = {
  services?: AdminService[];
  data?: AdminService[];
};

type AdminRole = {
  id: string;
  name: string;
  scope?: string;
  description?: string;
};

type AdminPermission = {
  id: string;
  name: string;
  description?: string;
};

type AdminRefreshSession = {
  id: string;
  principal_id: string;
  client_id: string;
  organization_id?: string | null;
  login_ip?: string | null;
  user_agent?: string | null;
  issued_at: number;
  expires_at: number;
  revoked_at?: number | null;
  revoke_reason?: string | null;
};

type AdminIdentitySource = {
  id: string;
  name: string;
  source_type: string;
  display_name: string;
  description?: string | null;
  jit_enabled?: boolean;
  auto_link_enabled?: boolean;
  active?: boolean;
  allowed_user_class?: string;
  organization_strategy?: string;
  organization_id?: string | null;
};

type AdminIdentitySourceListResponse = {
  identity_sources?: AdminIdentitySource[];
  data?: AdminIdentitySource[];
};

function accountMode(): AccountMode {
  return window.location.pathname.endsWith('/account/password-reset')
    ? 'password-reset'
    : window.location.pathname.endsWith('/account/email-verification')
      ? 'email-verification'
      : window.location.pathname === '/setup/account' || window.location.pathname === '/setup/account/'
        ? 'account-center'
      : 'setup';
}

function isAdminPath(): boolean {
  return (
    window.location.pathname === '/admin' ||
    window.location.pathname.startsWith('/admin/') ||
    window.location.pathname === '/setup/admin' ||
    window.location.pathname.startsWith('/setup/admin/')
  );
}

function takeFragmentToken(): string {
  const fragment = new URLSearchParams(window.location.hash.slice(1));
  const token = fragment.get('token')?.trim() ?? '';
  if (window.location.hash) {
    window.history.replaceState(null, document.title, window.location.pathname);
  }
  return token;
}

function errorMessage(error: unknown, fallback: string): string {
  return error instanceof Error ? error.message : fallback;
}

async function readJson<T>(response: Response): Promise<T> {
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = body as ApiError;
    throw new Error(error.message || error.error || `HTTP ${response.status}`);
  }

  return body as T;
}

function App() {
  if (isAdminPath()) {
    return <AdminRoute />;
  }
  const mode = accountMode();
  if (mode === 'password-reset') {
    return <PasswordResetPage />;
  }
  if (mode === 'email-verification') {
    return <EmailVerificationPage />;
  }
  if (mode === 'account-center') {
    return <AccountCenterPage />;
  }
  return <SetupPage />;
}

function apiErrorMessage(error: unknown, fallback: string): string {
  if (error instanceof Error) {
    return error.message;
  }
  return fallback;
}

async function adminGet<T>(token: string, path: string): Promise<T> {
  const response = await fetch(path, {
    headers: { Authorization: `Bearer ${token}` }
  });
  if (response.status === 403) {
    throw new Error('HTTP 403');
  }
  return readJson<T>(response);
}

function AdminRoute() {
  const runtimeMode = useRuntimeModeManifest();
  if (runtimeMode.loading && !runtimeMode.manifest) {
    return (
      <main className="page account-page admin-login-page">
        <header className="header">
          <div>
            <p className="eyebrow">KEYLO ADMINISTRATION</p>
            <h1 id="admin-console-heading">管理控制台</h1>
          </div>
        </header>
        <RuntimeModePanel state={runtimeMode} />
      </main>
    );
  }
  if (runtimeMode.manifest?.mode === 'standalone-pki') {
    return <PrivateCaConsole modeState={runtimeMode} />;
  }
  return <AdminPage runtimeMode={runtimeMode} />;
}

function AdminPage({ runtimeMode }: { runtimeMode: RuntimeModeState }) {
  const [clientId, setClientId] = useState('');
  const [clientSecret, setClientSecret] = useState('');
  const [token, setToken] = useState('');
  const [sessionMode, setSessionMode] = useState<AdminSessionMode | null>(null);
  const [me, setMe] = useState<AdminMe | null>(null);
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [clients, setClients] = useState<AdminClient[]>([]);
  const [applications, setApplications] = useState<AdminService[]>([]);
  const [roles, setRoles] = useState<AdminRole[]>([]);
  const [permissions, setPermissions] = useState<AdminPermission[]>([]);
  const [sessions, setSessions] = useState<AdminRefreshSession[]>([]);
  const [identitySources, setIdentitySources] = useState<AdminIdentitySource[]>([]);
  const [tab, setTab] = useState<AdminTab>('users');
  const [loading, setLoading] = useState(false);
  const [dashboardReady, setDashboardReady] = useState(false);
  const [loadError, setLoadError] = useState(false);
  const [updatingUserId, setUpdatingUserId] = useState<string | null>(null);
  const [updatingClientId, setUpdatingClientId] = useState<string | null>(null);
  const [revokingSessionId, setRevokingSessionId] = useState<string | null>(null);
  const [updatingIdentitySourceId, setUpdatingIdentitySourceId] = useState<string | null>(null);
  const [message, setMessage] = useState('');
  const writeToken = token;
  const writeAuthorized = sessionMode === 'human' && dashboardReady;

  async function loadDashboard(nextToken: string) {
    setLoading(true);
    setDashboardReady(false);
    setLoadError(false);
    setMessage('正在读取管理数据...');
    try {
      const [
        meResponse,
        usersResponse,
        clientsResponse,
        applicationsResponse,
        rolesResponse,
        permissionsResponse,
        sessionsResponse,
        identitySourcesResponse
      ] =
        await Promise.all([
          adminGet<AdminMe>(nextToken, '/v1/auth/me'),
          adminGet<AdminListResponse<AdminUser>>(nextToken, '/v1/admin/users?limit=50'),
          adminGet<AdminListResponse<AdminClient>>(nextToken, '/v1/admin/clients?limit=50'),
          adminGet<AdminServiceListResponse>(nextToken, '/v1/admin/services?limit=50'),
          adminGet<AdminListResponse<AdminRole>>(nextToken, '/api/rbac/roles?limit=50'),
          adminGet<AdminListResponse<AdminPermission>>(
            nextToken,
            '/api/rbac/permissions?limit=50'
          ),
          adminGet<AdminListResponse<AdminRefreshSession>>(
            nextToken,
            '/v1/admin/refresh-sessions?limit=50'
          ),
          adminGet<AdminIdentitySourceListResponse>(
            nextToken,
            '/v1/admin/identity-sources?limit=50'
          )
        ]);
      setMe(meResponse);
      setUsers(usersResponse.data ?? []);
      setClients(clientsResponse.data ?? []);
      setApplications(applicationsResponse.services ?? applicationsResponse.data ?? []);
      setRoles(rolesResponse.data ?? []);
      setPermissions(permissionsResponse.data ?? []);
      setSessions(sessionsResponse.data ?? []);
      setIdentitySources(identitySourcesResponse.identity_sources ?? identitySourcesResponse.data ?? []);
      setDashboardReady(true);
      setMessage('数据已更新。');
    } catch (error) {
      setDashboardReady(false);
      setLoadError(true);
      const detail = apiErrorMessage(error, '读取管理数据失败。');
      setMessage(detail.includes('403') ? '没有权限访问管理数据（403）。' : detail);
    } finally {
      setLoading(false);
    }
  }

  async function updateUserStatus(user: AdminUser) {
    if (!writeAuthorized) return;
    const active = user.active === false;
    setUpdatingUserId(user.id);
    setMessage(active ? '正在启用用户...' : '正在停用用户...');
    try {
      const response = await fetch(`/v1/admin/users/${encodeURIComponent(user.id)}`, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${writeToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ active })
      });
      if (response.status === 403) {
        throw new Error('HTTP 403');
      }
      const body = await readJson<{ data?: AdminUser }>(response);
      const updated = body.data ?? { ...user, active };
      setUsers((current) => current.map((item) => (item.id === user.id ? updated : item)));
      setMessage(active ? '用户已启用。' : '用户已停用。');
    } catch (error) {
      const detail = apiErrorMessage(error, '更新用户状态失败。');
      setMessage(detail.includes('403') ? '没有权限更新用户（403）。' : detail);
    } finally {
      setUpdatingUserId(null);
    }
  }

  async function updateClientStatus(client: AdminClient) {
    if (!writeAuthorized) return;
    const active = client.active === false;
    setUpdatingClientId(client.id);
    setMessage(active ? '正在启用客户端...' : '正在停用客户端...');
    try {
      const response = await fetch(`/v1/admin/clients/${encodeURIComponent(client.id)}`, {
        method: 'PUT',
        headers: {
          Authorization: `Bearer ${writeToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ active })
      });
      if (response.status === 403) {
        throw new Error('HTTP 403');
      }
      const body = await readJson<{ data?: AdminClient }>(response);
      const updated = body.data ?? { ...client, active };
      setClients((current) => current.map((item) => (item.id === client.id ? updated : item)));
      setMessage(active ? '客户端已启用。' : '客户端已停用。');
    } catch (error) {
      const detail = apiErrorMessage(error, '更新客户端状态失败。');
      setMessage(detail.includes('403') ? '没有权限更新客户端（403）。' : detail);
    } finally {
      setUpdatingClientId(null);
    }
  }

  async function revokeSession(session: AdminRefreshSession) {
    if (!writeAuthorized) return;
    if (session.revoked_at !== null && session.revoked_at !== undefined) {
      return;
    }
    setRevokingSessionId(session.id);
    setMessage('正在撤销会话...');
    try {
      const response = await fetch(
        `/v1/admin/refresh-sessions/${encodeURIComponent(session.id)}`,
        {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${writeToken}` }
        }
      );
      if (response.status === 403) {
        throw new Error('HTTP 403');
      }
      await readJson(response);
      setSessions((current) =>
        current.map((item) =>
          item.id === session.id
            ? { ...item, revoked_at: Math.floor(Date.now() / 1000), revoke_reason: 'admin_revoked' }
            : item
        )
      );
      setMessage('会话已撤销。');
    } catch (error) {
      const detail = apiErrorMessage(error, '撤销会话失败。');
      setMessage(detail.includes('403') ? '没有权限撤销会话（403）。' : detail);
    } finally {
      setRevokingSessionId(null);
    }
  }

  async function updateIdentitySourceStatus(source: AdminIdentitySource) {
    if (!writeAuthorized) return;
    const active = source.active === false;
    setUpdatingIdentitySourceId(source.id);
    setMessage(active ? '正在启用身份源...' : '正在停用身份源...');
    try {
      const response = await fetch(
        `/v1/admin/identity-sources/${encodeURIComponent(source.id)}`,
        {
          method: 'PUT',
          headers: {
            Authorization: `Bearer ${writeToken}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ active })
        }
      );
      if (response.status === 403) {
        throw new Error('HTTP 403');
      }
      const updated = await readJson<AdminIdentitySource>(response);
      setIdentitySources((current) =>
        current.map((item) => (item.id === source.id ? { ...item, ...updated, active } : item))
      );
      setMessage(active ? '身份源已启用。' : '身份源已停用。');
    } catch (error) {
      const detail = apiErrorMessage(error, '更新身份源状态失败。');
      setMessage(detail.includes('403') ? '没有权限更新身份源（403）。' : detail);
    } finally {
      setUpdatingIdentitySourceId(null);
    }
  }

  async function login(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setMessage('正在登录...');
    try {
      const response = await fetch('/v1/admin/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ client_id: clientId.trim(), client_secret: clientSecret })
      });
      const body = await readJson<{ access_token: string }>(response);
      setClientSecret('');
      setSessionMode('machine');
      setToken(body.access_token);
      await loadDashboard(body.access_token);
    } catch (error) {
      setMessage(apiErrorMessage(error, '登录失败，请检查管理员凭据。'));
      setLoading(false);
    }
  }

  function useHumanAdminToken(humanAccessToken: string) {
    setSessionMode('human');
    setToken(humanAccessToken);
    setClientSecret('');
    void loadDashboard(humanAccessToken);
  }

  function logout() {
    setToken('');
    setDashboardReady(false);
    setMe(null);
    setUsers([]);
    setClients([]);
    setApplications([]);
    setRoles([]);
    setPermissions([]);
    setSessions([]);
    setIdentitySources([]);
    setSessionMode(null);
    setLoadError(false);
    setUpdatingUserId(null);
    setUpdatingClientId(null);
    setRevokingSessionId(null);
    setUpdatingIdentitySourceId(null);
    setClientSecret('');
    setMessage('已退出管理控制台。');
  }

  if (!token) {
    return (
      <main className="page account-page admin-login-page">
        <header className="header">
          <div>
            <p className="eyebrow">KEYLO ADMINISTRATION</p>
            <h1 id="admin-console-heading">管理控制台</h1>
            <p>机器管理员登录后只读。具名平台管理员可以在下方独立登录并完成 TOTP 验证。</p>
          </div>
        </header>
        <RuntimeModePanel state={runtimeMode} />
        <section className="panel admin-login-panel">
          <div className="panel-title"><h2>机器管理员登录（只读）</h2></div>
          <form
            action="/v1/admin/token"
            method="post"
            aria-labelledby="admin-console-heading"
            onSubmit={(event) => void login(event)}
          >
            <label htmlFor="admin-console-client-id">Admin Client ID</label>
            <input
              id="admin-console-client-id"
              name="client_id"
              autoComplete="username"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              aria-describedby="admin-console-client-id-help"
              required
              value={clientId}
              onChange={(event) => setClientId(event.target.value)}
            />
            <p id="admin-console-client-id-help" className="hint">请输入管理员客户端标识。</p>
            <label htmlFor="admin-console-client-secret">Admin Client Secret</label>
            <input
              id="admin-console-client-secret"
              name="client_secret"
              type="password"
              autoComplete="current-password"
              aria-describedby="admin-console-client-secret-help"
              required
              value={clientSecret}
              onChange={(event) => setClientSecret(event.target.value)}
            />
            <p id="admin-console-client-secret-help" className="hint">凭据只用于本次登录请求。</p>
            <div className="actions">
              <button type="submit" disabled={loading}>
                登录
              </button>
            </div>
          </form>
          <p className="status" role="status" aria-live="polite">{message}</p>
        </section>
        <HumanAdminSession onAuthorized={useHumanAdminToken} />
      </main>
    );
  }

  return (
    <main className="page admin-page">
      <header className="header admin-header">
        <div>
          <p className="eyebrow">KEYLO ADMINISTRATION</p>
          <h1>管理控制台</h1>
          <p>
            {me?.sub ?? '管理员'} · {sessionMode === 'human' ? '具名管理员' : '机器管理员（只读）'}
            {' · '}{me?.scope?.join(', ') ?? 'admin'}
          </p>
        </div>
        <div className="admin-actions">
          <button
            type="button"
            className="secondary"
            onClick={() => void loadDashboard(token)}
            disabled={loading}
          >
            刷新
          </button>
          <button type="button" className="secondary" onClick={logout}>退出</button>
        </div>
      </header>

      <RuntimeModePanel state={runtimeMode} />

      <nav className="admin-tabs" aria-label="管理页面">
        <button type="button" className={tab === 'users' ? 'tab active' : 'tab'} onClick={() => setTab('users')}>
          用户
        </button>
        <button type="button" className={tab === 'clients' ? 'tab active' : 'tab'} onClick={() => setTab('clients')}>
          客户端
        </button>
        <button type="button" className={tab === 'applications' ? 'tab active' : 'tab'} onClick={() => setTab('applications')}>
          应用
        </button>
        <button type="button" className={tab === 'access' ? 'tab active' : 'tab'} onClick={() => setTab('access')}>
          角色与权限
        </button>
        <button type="button" className={tab === 'sessions' ? 'tab active' : 'tab'} onClick={() => setTab('sessions')}>
          会话
        </button>
        <button type="button" className={tab === 'identity-sources' ? 'tab active' : 'tab'} onClick={() => setTab('identity-sources')}>
          身份源
        </button>
        <button type="button" className={tab === 'enterprise' ? 'tab active' : 'tab'} onClick={() => setTab('enterprise')}>
          企业管理
        </button>
      </nav>

      <div className="admin-status-row">
        <p className="status" role="status" aria-live="polite">
          {loading ? '正在读取管理数据...' : message}
        </p>
        {loadError ? (
          <button
            type="button"
            className="secondary"
            aria-label="重试管理数据"
            onClick={() => void loadDashboard(token)}
            disabled={loading}
          >
            重试
          </button>
        ) : null}
      </div>
      {sessionMode === 'machine' ? (
        <p className="hint">机器管理员会话只提供读取。退出后可使用具名平台管理员身份登录并完成 TOTP 验证。</p>
      ) : null}
      {tab === 'users' ? (
        <AdminUsers
          users={users}
          updatingUserId={updatingUserId}
          canWrite={writeAuthorized}
          onUpdateStatus={(user) => void updateUserStatus(user)}
        />
      ) : null}
      {tab === 'clients' ? (
        <AdminClients
          clients={clients}
          updatingClientId={updatingClientId}
          canWrite={writeAuthorized}
          onUpdateStatus={(client) => void updateClientStatus(client)}
        />
      ) : null}
      {tab === 'applications' ? (
        <AdminApplications
          applications={applications}
          loading={loading}
          token={writeToken}
          humanAuthorized={writeAuthorized}
          onApplicationCreated={(application) =>
            setApplications((current) => [
              ...current.filter((item) => item.service_id !== application.service_id),
              application
            ])
          }
        />
      ) : null}
      {tab === 'access' ? (
        <AdminAccess
          roles={roles}
          permissions={permissions}
          token={writeToken}
          humanAuthorized={writeAuthorized}
          onRoleCreated={(role) => setRoles((current) => [...current, role])}
          onPermissionCreated={(permission) =>
            setPermissions((current) => [...current, permission])
          }
        />
      ) : null}
      {tab === 'sessions' ? (
        <AdminSessions
          sessions={sessions}
          loading={loading}
          revokingSessionId={revokingSessionId}
          canWrite={writeAuthorized}
          onRevoke={(session) => void revokeSession(session)}
        />
      ) : null}
      {tab === 'identity-sources' ? (
        <AdminIdentitySources
          identitySources={identitySources}
          loading={loading}
          updatingIdentitySourceId={updatingIdentitySourceId}
          canWrite={writeAuthorized}
          onUpdateStatus={(source) => void updateIdentitySourceStatus(source)}
        />
      ) : null}
      {tab === 'enterprise' ? <EnterpriseAdminPanel token={writeToken} /> : null}
    </main>
  );
}

function AdminUsers({
  users,
  updatingUserId,
  canWrite,
  onUpdateStatus
}: {
  users: AdminUser[];
  updatingUserId: string | null;
  canWrite: boolean;
  onUpdateStatus: (user: AdminUser) => void;
}) {
  return (
    <section className="panel admin-panel">
      <div className="panel-title"><h2 id="admin-users-heading">用户</h2><span>{users.length} 条</span></div>
      {users.length === 0 ? <p className="empty-state">暂无用户数据。</p> : (
        <div className="table-wrap" tabIndex={0} role="region" aria-labelledby="admin-users-heading">
          <table><caption className="visually-hidden">用户列表</caption><thead><tr><th scope="col">用户名</th><th scope="col">邮箱</th><th scope="col">类型</th><th scope="col">状态</th></tr></thead>
            <tbody>{users.map((user) => {
              const label = user.username ?? user.id;
              const updating = updatingUserId === user.id;
              return (
                <tr key={user.id}>
                  <td>{label}</td>
                  <td>{user.email ?? '—'}</td>
                  <td>{user.user_class ?? '—'}</td>
                  <td>
                    <div className="admin-user-status">
                      <span>{user.active === false ? '停用' : '启用'}</span>
                      <button
                        type="button"
                        className="secondary compact-button"
                        aria-label={`${user.active === false ? '启用' : '停用'} ${label}`}
                        onClick={() => onUpdateStatus(user)}
                        disabled={updating || !canWrite}
                      >
                        {updating ? '处理中...' : user.active === false ? '启用' : '停用'}
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}</tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function splitApplicationValues(value: string): string[] {
  return value
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function AdminApplications({
  applications,
  loading,
  token,
  humanAuthorized,
  onApplicationCreated
}: {
  applications: AdminService[];
  loading: boolean;
  token: string;
  humanAuthorized: boolean;
  onApplicationCreated: (application: AdminService) => void;
}) {
  const [serviceId, setServiceId] = useState('');
  const [serviceSecret, setServiceSecret] = useState('');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [allowedScopes, setAllowedScopes] = useState('read');
  const [allowedAudiences, setAllowedAudiences] = useState('admin-backend');
  const [organizationId, setOrganizationId] = useState('');
  const [creating, setCreating] = useState(false);
  const [message, setMessage] = useState('');

  async function createApplication(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!humanAuthorized) {
      setMessage('请先完成具名管理员身份和近期 TOTP 验证。');
      return;
    }
    const normalizedServiceId = serviceId.trim();
    const normalizedName = name.trim();
    const scopes = splitApplicationValues(allowedScopes);
    const audiences = splitApplicationValues(allowedAudiences);
    if (!normalizedServiceId || !serviceSecret || !normalizedName) {
      setMessage('服务 ID、服务密钥和应用名称不能为空。');
      return;
    }
    if (scopes.length === 0 || audiences.length === 0) {
      setMessage('至少需要一个 scope 和一个 audience。');
      return;
    }

    setCreating(true);
    setMessage('正在创建应用...');
    try {
      const response = await fetch('/v1/admin/services', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          service_id: normalizedServiceId,
          service_secret: serviceSecret,
          name: normalizedName,
          description: description.trim() || undefined,
          organization_id: organizationId.trim() || undefined,
          allowed_scopes: scopes,
          allowed_audiences: audiences,
          integration_type: 'internal',
          introspection_allowed: true
        })
      });
      if (response.status === 403) {
        throw new Error('HTTP 403');
      }
      const body = await readJson<{
        service_id?: string;
        scope_kind?: string;
        organization_id?: string | null;
      }>(response);
      onApplicationCreated({
        service_id: body.service_id ?? normalizedServiceId,
        name: normalizedName,
        description: description.trim() || null,
        scope_kind: body.scope_kind ?? (organizationId.trim() ? 'organization' : 'platform'),
        organization_id: body.organization_id ?? (organizationId.trim() || null),
        allowed_scopes: scopes,
        allowed_audiences: audiences,
        active: true,
        integration_type: 'internal',
        introspection_allowed: true
      });
      setServiceId('');
      setServiceSecret('');
      setName('');
      setDescription('');
      setOrganizationId('');
      setMessage('应用已创建。');
    } catch (error) {
      const detail = apiErrorMessage(error, '创建应用失败。');
      setMessage(detail.includes('403') ? '没有权限创建应用（403）。' : detail);
    } finally {
      setCreating(false);
    }
  }

  return (
    <section className="panel admin-panel">
      <div className="panel-title"><h2 id="admin-applications-heading">应用</h2><span>{applications.length} 条</span></div>
      <form className="admin-create-form" onSubmit={(event) => void createApplication(event)}>
        <label htmlFor="admin-application-service-id">服务 ID</label>
        <input
          id="admin-application-service-id"
          name="service_id"
          required
          value={serviceId}
          onChange={(event) => setServiceId(event.target.value)}
        />
        <label htmlFor="admin-application-service-secret">服务密钥</label>
        <input
          id="admin-application-service-secret"
          name="service_secret"
          type="password"
          autoComplete="new-password"
          required
          value={serviceSecret}
          onChange={(event) => setServiceSecret(event.target.value)}
        />
        <label htmlFor="admin-application-name">应用名称</label>
        <input
          id="admin-application-name"
          name="name"
          required
          value={name}
          onChange={(event) => setName(event.target.value)}
        />
        <label htmlFor="admin-application-description">描述（可选）</label>
        <input
          id="admin-application-description"
          name="description"
          value={description}
          onChange={(event) => setDescription(event.target.value)}
        />
        <label htmlFor="admin-application-scopes">允许 scope（用空格或逗号分隔）</label>
        <input
          id="admin-application-scopes"
          name="allowed_scopes"
          required
          value={allowedScopes}
          onChange={(event) => setAllowedScopes(event.target.value)}
        />
        <label htmlFor="admin-application-audiences">允许 audience（用空格或逗号分隔）</label>
        <input
          id="admin-application-audiences"
          name="allowed_audiences"
          required
          value={allowedAudiences}
          onChange={(event) => setAllowedAudiences(event.target.value)}
        />
        <label htmlFor="admin-application-organization">组织 ID（可选）</label>
        <input
          id="admin-application-organization"
          name="organization_id"
          value={organizationId}
          onChange={(event) => setOrganizationId(event.target.value)}
        />
        {!humanAuthorized ? (
          <p className="hint">请先在上方完成具名管理员登录和 TOTP 验证。</p>
        ) : null}
        <div className="actions">
          <button type="submit" disabled={creating || !humanAuthorized}>
            {creating ? '创建中...' : '创建应用'}
          </button>
        </div>
        <p className="status" role="status" aria-live="polite" aria-label="应用管理状态">
          {message}
        </p>
      </form>
      {loading ? <p className="empty-state">正在读取应用数据...</p> : applications.length === 0 ? <p className="empty-state">暂无应用数据。</p> : (
        <div className="table-wrap" tabIndex={0} role="region" aria-labelledby="admin-applications-heading">
          <table><caption className="visually-hidden">服务应用列表</caption><thead><tr><th scope="col">服务 ID</th><th scope="col">名称</th><th scope="col">集成类型</th><th scope="col">范围</th><th scope="col">组织</th><th scope="col">状态</th></tr></thead>
            <tbody>{applications.map((application) => (
              <tr key={application.service_id}>
                <td>{application.service_id}</td>
                <td><strong>{application.name}</strong>{application.description ? <><br /><span className="muted-detail">{application.description}</span></> : null}</td>
                <td>{application.integration_type ?? '—'}</td>
                <td>{application.scope_kind}</td>
                <td>{application.organization_id ?? '平台'}</td>
                <td>{application.active ? '启用' : '停用'}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function AdminClients({
  clients,
  updatingClientId,
  canWrite,
  onUpdateStatus
}: {
  clients: AdminClient[];
  updatingClientId: string | null;
  canWrite: boolean;
  onUpdateStatus: (client: AdminClient) => void;
}) {
  return (
    <section className="panel admin-panel">
      <div className="panel-title"><h2 id="admin-clients-heading">客户端</h2><span>{clients.length} 条</span></div>
      {clients.length === 0 ? <p className="empty-state">暂无客户端数据。</p> : (
        <div className="table-wrap" tabIndex={0} role="region" aria-labelledby="admin-clients-heading">
          <table><caption className="visually-hidden">客户端列表</caption><thead><tr><th scope="col">ID</th><th scope="col">名称</th><th scope="col">描述</th><th scope="col">状态</th></tr></thead>
            <tbody>{clients.map((client) => {
              const label = client.name ?? client.id;
              const updating = updatingClientId === client.id;
              return (
                <tr key={client.id}>
                  <td>{client.id}</td>
                  <td>{label}</td>
                  <td>{client.description ?? '—'}</td>
                  <td>
                    <div className="admin-user-status">
                      <span>{client.active === false ? '停用' : '启用'}</span>
                      <button
                        type="button"
                        className="secondary compact-button"
                        aria-label={`${client.active === false ? '启用' : '停用'} ${label}`}
                        onClick={() => onUpdateStatus(client)}
                        disabled={updating || !canWrite}
                      >
                        {updating ? '处理中...' : client.active === false ? '启用' : '停用'}
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}</tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function formatAdminTimestamp(value: number | null | undefined): string {
  if (value === null || value === undefined) {
    return '—';
  }
  const timestamp = new Date(value * 1000);
  return Number.isNaN(timestamp.getTime()) ? '—' : timestamp.toLocaleString();
}

function AdminSessions({
  sessions,
  loading,
  revokingSessionId,
  canWrite,
  onRevoke
}: {
  sessions: AdminRefreshSession[];
  loading: boolean;
  revokingSessionId: string | null;
  canWrite: boolean;
  onRevoke: (session: AdminRefreshSession) => void;
}) {
  return (
    <section className="panel admin-panel">
      <div className="panel-title"><h2 id="admin-sessions-heading">会话</h2><span>{sessions.length} 条</span></div>
      {loading ? <p className="empty-state">正在读取会话数据...</p> : sessions.length === 0 ? <p className="empty-state">暂无会话数据。</p> : (
        <div className="table-wrap" tabIndex={0} role="region" aria-labelledby="admin-sessions-heading">
          <table><caption className="visually-hidden">刷新会话列表</caption><thead><tr><th scope="col">会话 ID</th><th scope="col">主体</th><th scope="col">客户端</th><th scope="col">组织</th><th scope="col">登录地址</th><th scope="col">签发时间</th><th scope="col">到期时间</th><th scope="col">状态</th><th scope="col">操作</th></tr></thead>
            <tbody>{sessions.map((session) => (
              <tr key={session.id}>
                <td>{session.id}</td>
                <td>{session.principal_id}</td>
                <td>{session.client_id}</td>
                <td>{session.organization_id ?? '平台'}</td>
                <td>{session.login_ip ?? '—'}</td>
                <td>{formatAdminTimestamp(session.issued_at)}</td>
                <td>{formatAdminTimestamp(session.expires_at)}</td>
                <td>{session.revoked_at === null || session.revoked_at === undefined ? '有效' : '已撤销'}</td>
                <td>
                  <button
                    type="button"
                    className="secondary compact-button"
                    aria-label={`${session.revoked_at === null || session.revoked_at === undefined ? '撤销' : '已撤销'}会话 ${session.id}`}
                    onClick={() => onRevoke(session)}
                    disabled={
                      !canWrite ||
                      revokingSessionId === session.id ||
                      (session.revoked_at !== null && session.revoked_at !== undefined)
                    }
                  >
                    {revokingSessionId === session.id
                      ? '处理中...'
                      : session.revoked_at === null || session.revoked_at === undefined
                        ? '撤销'
                        : '已撤销'}
                  </button>
                </td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function AdminIdentitySources({
  identitySources,
  loading,
  updatingIdentitySourceId,
  canWrite,
  onUpdateStatus
}: {
  identitySources: AdminIdentitySource[];
  loading: boolean;
  updatingIdentitySourceId: string | null;
  canWrite: boolean;
  onUpdateStatus: (source: AdminIdentitySource) => void;
}) {
  return (
    <section className="panel admin-panel">
      <div className="panel-title"><h2 id="admin-identity-sources-heading">身份源</h2><span>{identitySources.length} 条</span></div>
      {loading ? <p className="empty-state">正在读取身份源数据...</p> : identitySources.length === 0 ? <p className="empty-state">暂无身份源数据。</p> : (
        <div className="table-wrap" tabIndex={0} role="region" aria-labelledby="admin-identity-sources-heading">
          <table><caption className="visually-hidden">身份源列表</caption><thead><tr><th scope="col">名称</th><th scope="col">类型</th><th scope="col">组织</th><th scope="col">用户类型</th><th scope="col">JIT</th><th scope="col">自动关联</th><th scope="col">状态</th><th scope="col">操作</th></tr></thead>
            <tbody>{identitySources.map((source) => (
              <tr key={source.id}>
                <td><strong>{source.display_name || source.name}</strong><br /><span className="muted-detail">{source.name}</span></td>
                <td>{source.source_type}</td>
                <td>{source.organization_id ?? (source.organization_strategy === 'fixed' ? '固定组织' : '平台')}</td>
                <td>{source.allowed_user_class ?? '—'}</td>
                <td>{source.jit_enabled ? '启用' : '停用'}</td>
                <td>{source.auto_link_enabled ? '启用' : '停用'}</td>
                <td>{source.active === false ? '停用' : '启用'}</td>
                <td>
                  <button
                    type="button"
                    className="secondary compact-button"
                    aria-label={`${source.active === false ? '启用' : '停用'} ${source.display_name || source.name}`}
                    onClick={() => onUpdateStatus(source)}
                    disabled={!canWrite || updatingIdentitySourceId === source.id}
                  >
                    {updatingIdentitySourceId === source.id
                      ? '处理中...'
                      : source.active === false
                        ? '启用'
                        : '停用'}
                  </button>
                </td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function AdminAccess({
  roles,
  permissions,
  token,
  humanAuthorized,
  onRoleCreated,
  onPermissionCreated
}: {
  roles: AdminRole[];
  permissions: AdminPermission[];
  token: string;
  humanAuthorized: boolean;
  onRoleCreated: (role: AdminRole) => void;
  onPermissionCreated: (permission: AdminPermission) => void;
}) {
  const [roleName, setRoleName] = useState('');
  const [roleDescription, setRoleDescription] = useState('');
  const [roleAssignableTo, setRoleAssignableTo] = useState('all');
  const [creatingRole, setCreatingRole] = useState(false);
  const [roleMessage, setRoleMessage] = useState('');
  const [permissionName, setPermissionName] = useState('');
  const [permissionDescription, setPermissionDescription] = useState('');
  const [creatingPermission, setCreatingPermission] = useState(false);
  const [permissionMessage, setPermissionMessage] = useState('');

  async function createRole(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!humanAuthorized) {
      setRoleMessage('请先完成具名管理员身份和近期 TOTP 验证。');
      return;
    }
    const name = roleName.trim();
    if (!name) {
      setRoleMessage('角色名称不能为空。');
      return;
    }

    setCreatingRole(true);
    setRoleMessage('正在创建角色...');
    try {
      const response = await fetch('/api/rbac/roles', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          name,
          description: roleDescription.trim() || undefined,
          assignable_to: roleAssignableTo
        })
      });
      if (response.status === 403) {
        throw new Error('HTTP 403');
      }
      const body = await readJson<{ data?: AdminRole }>(response);
      if (!body.data) {
        throw new Error('创建角色响应缺少角色数据。');
      }
      onRoleCreated(body.data);
      setRoleName('');
      setRoleDescription('');
      setRoleAssignableTo('all');
      setRoleMessage('角色已创建。');
    } catch (error) {
      const detail = apiErrorMessage(error, '创建角色失败。');
      setRoleMessage(detail.includes('403') ? '没有权限创建角色（403）。' : detail);
    } finally {
      setCreatingRole(false);
    }
  }

  async function createPermission(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!humanAuthorized) {
      setPermissionMessage('请先完成具名管理员身份和近期 TOTP 验证。');
      return;
    }
    const name = permissionName.trim();
    if (!name) {
      setPermissionMessage('权限名称不能为空。');
      return;
    }

    setCreatingPermission(true);
    setPermissionMessage('正在创建权限...');
    try {
      const response = await fetch('/api/rbac/permissions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          name,
          description: permissionDescription.trim() || undefined
        })
      });
      if (response.status === 403) {
        throw new Error('HTTP 403');
      }
      const body = await readJson<{ data?: AdminPermission }>(response);
      if (!body.data) {
        throw new Error('创建权限响应缺少权限数据。');
      }
      onPermissionCreated(body.data);
      setPermissionName('');
      setPermissionDescription('');
      setPermissionMessage('权限已创建。');
    } catch (error) {
      const detail = apiErrorMessage(error, '创建权限失败。');
      setPermissionMessage(detail.includes('403') ? '没有权限创建权限（403）。' : detail);
    } finally {
      setCreatingPermission(false);
    }
  }

  return (
    <div className="admin-access-grid">
      <section className="panel admin-panel">
        <div className="panel-title"><h2>角色</h2><span>{roles.length} 条</span></div>
        <form className="admin-create-form" onSubmit={(event) => void createRole(event)}>
          <label htmlFor="admin-role-name">角色名称</label>
          <input
            id="admin-role-name"
            name="name"
            required
            value={roleName}
            onChange={(event) => setRoleName(event.target.value)}
          />
          <label htmlFor="admin-role-description">描述（可选）</label>
          <input
            id="admin-role-description"
            name="description"
            value={roleDescription}
            onChange={(event) => setRoleDescription(event.target.value)}
          />
          <label htmlFor="admin-role-assignable-to">可分配给</label>
          <select
            id="admin-role-assignable-to"
            name="assignable_to"
            value={roleAssignableTo}
            onChange={(event) => setRoleAssignableTo(event.target.value)}
          >
            <option value="all">全部主体</option>
            <option value="user">用户</option>
            <option value="service">服务</option>
            <option value="client">客户端</option>
          </select>
          {!humanAuthorized ? (
            <p className="hint">请先在上方完成具名管理员登录和 TOTP 验证。</p>
          ) : null}
          <div className="actions">
            <button type="submit" disabled={creatingRole || !humanAuthorized}>
              {creatingRole ? '创建中...' : '创建角色'}
            </button>
          </div>
          <p className="status" role="status" aria-live="polite" aria-label="角色管理状态">
            {roleMessage}
          </p>
        </form>
        {roles.length === 0 ? <p className="empty-state">暂无角色数据。</p> : <ul className="compact-list">{roles.map((role) => <li key={role.id}><strong>{role.name}</strong><span>{role.scope ?? 'platform'}</span></li>)}</ul>}
      </section>
      <section className="panel admin-panel"><div className="panel-title"><h2>权限</h2><span>{permissions.length} 条</span></div>
        <form className="admin-create-form" onSubmit={(event) => void createPermission(event)}>
          <label htmlFor="admin-permission-name">权限名称</label>
          <input
            id="admin-permission-name"
            name="permission_name"
            required
            value={permissionName}
            onChange={(event) => setPermissionName(event.target.value)}
          />
          <label htmlFor="admin-permission-description">描述（可选）</label>
          <input
            id="admin-permission-description"
            name="permission_description"
            value={permissionDescription}
            onChange={(event) => setPermissionDescription(event.target.value)}
          />
          {!humanAuthorized ? (
            <p className="hint">请先在上方完成具名管理员登录和 TOTP 验证。</p>
          ) : null}
          <div className="actions">
            <button type="submit" disabled={creatingPermission || !humanAuthorized}>
              {creatingPermission ? '创建中...' : '创建权限'}
            </button>
          </div>
          <p className="status" role="status" aria-live="polite" aria-label="权限管理状态">
            {permissionMessage}
          </p>
        </form>
        {permissions.length === 0 ? <p className="empty-state">暂无权限数据。</p> : <ul className="compact-list">{permissions.map((permission) => <li key={permission.id}><strong>{permission.name}</strong><span>{permission.description ?? '—'}</span></li>)}</ul>}
      </section>
    </div>
  );
}

function SetupPage() {
  const [adminClientId, setAdminClientId] = useState('');
  const [adminClientSecret, setAdminClientSecret] = useState('');
  const [status, setStatus] = useState<SetupStatus | null>(null);
  const [message, setMessage] = useState('等待状态加载。');
  const [loading, setLoading] = useState(false);

  const requiredFailures = useMemo(
    () => status?.checks.filter((item) => item.required && !item.ok) ?? [],
    [status]
  );
  const setupCompleted = status?.completed === true;
  const adminClientIdConfigured = status?.admin_client_id_configured === true;
  const adminClientSecretConfigured = status?.admin_client_secret_configured === true;
  const canInitialize =
    status !== null &&
    !loading &&
    requiredFailures.length === 0 &&
    (adminClientIdConfigured || adminClientId.trim().length > 0) &&
    (adminClientSecretConfigured || adminClientSecret.trim().length > 0);

  async function loadStatus(nextMessage?: string) {
    setLoading(true);
    setMessage(nextMessage ?? '正在读取安装状态...');
    try {
      const response = await fetch('/setup/status');
      const data = await readJson<SetupStatus>(response);
      setStatus(data);
      if (!data.admin_client_id_configured && !adminClientId.trim()) {
        setAdminClientId('cli-admin-root');
      }
      setMessage(
        nextMessage ??
          (data.completed ? '安装已完成，初始化入口已关闭。' : '状态已更新。')
      );
    } catch (error) {
      setMessage(error instanceof Error ? error.message : '读取状态失败。');
    } finally {
      setLoading(false);
    }
  }

  async function initialize() {
    setLoading(true);
    setMessage('正在初始化...');
    const payload: { admin_client_id?: string; admin_client_secret?: string } = {};
    if (adminClientId.trim()) {
      payload.admin_client_id = adminClientId;
    }
    if (adminClientSecret.trim()) {
      payload.admin_client_secret = adminClientSecret;
    }

    try {
      const response = await fetch('/setup/initialize', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(payload)
      });
      const data = await readJson<SetupInitializeResponse>(response);
      setStatus((current) =>
        current
          ? { ...current, completed: data.completed, endpoints: data.endpoints }
          : current
      );
      setMessage(`初始化完成。Admin Client ID: ${data.admin_client_id}`);
      await loadStatus(`初始化完成。Admin Client ID: ${data.admin_client_id}`);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : '初始化失败。');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadStatus();
  }, []);

  return (
    <main className="page">
      <header className="header">
        <div>
          <h1>Keylo Setup</h1>
          <p>首次安装向导用于检查部署依赖、初始化管理客户端，并输出第三方服务接入端点。RSA 密钥缺失时会在服务启动时自动生成并通过 JWKS 发布公钥。</p>
        </div>
        <button type="button" className="secondary" onClick={() => void loadStatus()} disabled={loading}>
          刷新状态
        </button>
      </header>

      <div className={setupCompleted ? 'layout status-layout' : 'layout'}>
        <section className="panel">
          <div className="panel-title">
            <h2>环境检查</h2>
            {status ? (
              <div className="setup-status-badges" aria-label="运行环境和模式">
                <span>{status.environment}</span>
                <span className="badge" aria-label="运行模式">
                  {setupModeLabel(status.mode)}
                </span>
              </div>
            ) : null}
          </div>
          <div className="checks">
            {(status?.checks ?? []).map((item) => (
              <div
                className={`check ${item.ok ? 'ok' : ''} ${item.required ? '' : 'optional'}`}
                key={item.key}
              >
                <div className="dot" />
                <div>
                  <div className="label">{item.label}</div>
                  <div className="message">{item.message}</div>
                </div>
                <span className="badge">{item.required ? 'required' : 'optional'}</span>
              </div>
            ))}
          </div>
          {status?.mode_manifest ? (
            <div className="setup-mode-manifest" aria-labelledby="setup-mode-heading">
              <div className="setup-mode-manifest-header">
                <h3 id="setup-mode-heading">模式能力</h3>
                <span className="muted-detail">{setupModeLabel(status.mode_manifest.mode)}</span>
              </div>
              <div className="setup-mode-group">
                <h4>模块</h4>
                <ul className="setup-mode-list">
                  {status.mode_manifest.modules.map((module) => (
                    <li key={module.key}>
                      <div>
                        <strong>{setupModeModuleLabel(module.key)}</strong>
                        <span>{module.message}</span>
                      </div>
                      <span
                        className={`badge ${module.enabled ? 'setup-mode-enabled' : 'setup-mode-unavailable'}`}
                        aria-label={`${setupModeModuleLabel(module.key)}状态`}
                      >
                        {module.enabled ? '已启用' : '不可用'}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
              <div className="setup-mode-group">
                <h4>依赖</h4>
                <ul className="setup-mode-list">
                  {status.mode_manifest.dependencies.map((dependency) => (
                    <li key={dependency.key}>
                      <div>
                        <strong>{setupModeDependencyLabel(dependency.key)}</strong>
                        <span>{dependency.message}</span>
                      </div>
                      <span
                        className={`badge ${dependency.available ? 'setup-mode-enabled' : 'setup-mode-unavailable'}`}
                        aria-label={`${setupModeDependencyLabel(dependency.key)}状态`}
                      >
                        {dependency.available ? '可用' : '不可用'}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          ) : null}
        </section>

        {setupCompleted ? (
          <section className="panel completed-panel">
            <h2>安装状态</h2>
            <div className="status-mark">已完成</div>
            <p>初始化入口已关闭。后续只能查看当前安装状态和接入端点。</p>
            <p className="status">{message}</p>
          </section>
        ) : (
          <section className="panel">
            <h2>初始化</h2>
            <label htmlFor="admin-client-id">Admin Client ID</label>
            <input
              id="admin-client-id"
              autoComplete="off"
              value={adminClientId}
              placeholder={
                adminClientIdConfigured ? '已从环境配置读取，可留空' : '请输入管理客户端 ID'
              }
              onChange={(event) => setAdminClientId(event.target.value)}
            />
            {adminClientIdConfigured ? (
              <p className="hint ok">
                已检测到环境配置中的 Admin Client ID，初始化时可不填写此项。
              </p>
            ) : (
              <p className="hint">未检测到环境配置中的 Admin Client ID，可使用默认值或输入新的 ID。</p>
            )}

            <label htmlFor="admin-client-secret">Admin Client Secret</label>
            <input
              id="admin-client-secret"
              type="password"
              autoComplete="new-password"
              value={adminClientSecret}
              placeholder={
                adminClientSecretConfigured ? '已从环境配置读取，可留空' : '请输入首次初始化密钥'
              }
              onChange={(event) => setAdminClientSecret(event.target.value)}
            />
            {adminClientSecretConfigured ? (
              <p className="hint ok">
                已检测到环境配置中的 Admin Client Secret，初始化时可不填写此项。
              </p>
            ) : (
              <p className="hint">未检测到环境配置中的 Admin Client Secret，需要在此填写。</p>
            )}

            <div className="actions">
              <button onClick={initialize} disabled={!canInitialize}>
                执行初始化
              </button>
            </div>

            {requiredFailures.length > 0 ? (
              <p className="hint">仍有必需检查未通过，初始化可能失败。请先修复左侧配置。</p>
            ) : null}
            <p className="status">{message}</p>
          </section>
        )}
      </div>

      <section className="panel endpoints">
        <h2>接入端点</h2>
        <pre>{JSON.stringify(status?.endpoints ?? {}, null, 2)}</pre>
      </section>
    </main>
  );
}

function PasswordResetPage() {
  const [identifier, setIdentifier] = useState('');
  const [token, setToken] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [message, setMessage] = useState('');
  const [loading, setLoading] = useState(false);
  const fragmentConsumed = useRef(false);

  useEffect(() => {
    if (fragmentConsumed.current) return;
    fragmentConsumed.current = true;
    setToken(takeFragmentToken());
  }, []);

  async function requestReset(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setMessage('正在提交申请...');
    try {
      await readJson(
        await fetch('/v1/auth/password-reset/request', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ identifier: identifier.trim() })
        })
      );
      setMessage('如果账户可以恢复，邮件会很快送达。请检查收件箱。');
    } catch (error) {
      setMessage(errorMessage(error, '申请失败，请稍后重试。'));
    } finally {
      setLoading(false);
    }
  }

  async function confirmReset(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setMessage('正在更新密码...');
    try {
      await readJson(
        await fetch('/v1/auth/password-reset/confirm', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token, new_password: newPassword })
        })
      );
      setToken('');
      setNewPassword('');
      setMessage('密码已更新。请使用新密码登录。');
    } catch (error) {
      setMessage(errorMessage(error, '链接无效或已过期，请重新申请。'));
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="page account-page">
      <header className="header">
        <div>
          <p className="eyebrow">KEYLO ACCOUNT</p>
          <h1>恢复账户访问</h1>
          <p>使用邮件中的一次性链接设置新的登录密码。</p>
        </div>
      </header>
      <section className="panel recovery-panel">
        {token ? (
          <form onSubmit={(event) => void confirmReset(event)}>
            <h2>设置新密码</h2>
            <label htmlFor="new-password">新密码</label>
            <input
              id="new-password"
              type="password"
              autoComplete="new-password"
              minLength={8}
              required
              value={newPassword}
              onChange={(event) => setNewPassword(event.target.value)}
            />
            <p className="hint">至少 8 个字符，并包含大小写字母、数字和特殊字符。</p>
            <div className="actions">
              <button type="submit" disabled={loading || newPassword.length < 8}>
                更新密码
              </button>
            </div>
          </form>
        ) : (
          <form onSubmit={(event) => void requestReset(event)}>
            <h2>发送恢复邮件</h2>
            <label htmlFor="identifier">邮箱或用户名</label>
            <input
              id="identifier"
              autoComplete="username"
              required
              value={identifier}
              onChange={(event) => setIdentifier(event.target.value)}
            />
            <p className="hint">无论账户是否存在，页面都会显示相同结果。</p>
            <div className="actions">
              <button type="submit" disabled={loading || identifier.trim().length === 0}>
                发送恢复邮件
              </button>
            </div>
          </form>
        )}
        <p className="status" role="status" aria-live="polite">{message}</p>
      </section>
    </main>
  );
}

function EmailVerificationPage() {
  const [token, setToken] = useState('');
  const [message, setMessage] = useState('正在验证邮箱...');
  const fragmentConsumed = useRef(false);

  useEffect(() => {
    if (fragmentConsumed.current) return;
    fragmentConsumed.current = true;
    const nextToken = takeFragmentToken();
    setToken(nextToken);
    if (!nextToken) {
      setMessage('验证链接无效或已过期，请向系统重新申请验证邮件。');
      return;
    }

    void (async () => {
      try {
        await readJson(
          await fetch('/v1/auth/email-verification/confirm', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ token: nextToken })
          })
        );
        setMessage('邮箱已验证，可以继续使用账户。');
      } catch (error) {
        setMessage(errorMessage(error, '验证链接无效或已过期，请重新申请。'));
      } finally {
        setToken('');
      }
    })();
  }, []);

  return (
    <main className="page account-page">
      <header className="header">
        <div>
          <p className="eyebrow">KEYLO ACCOUNT</p>
          <h1>验证邮箱</h1>
          <p role="status" aria-live="polite">{message}</p>
        </div>
      </header>
      {token ? <div className="loading-mark" aria-hidden="true" /> : null}
    </main>
  );
}

createRoot(document.getElementById('root') as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
