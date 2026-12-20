import React, { useState } from 'react';
import { RuntimeModePanel, useRuntimeModeManifest } from './mode-manifest';
import { EnterpriseUserPanel } from './enterprise-panels';

type ApiError = {
  message?: string;
  error?: string;
};

type AccountMe = {
  sub: string;
  uid?: string;
  principal_id?: string;
  principal_type?: string;
  organization_id?: string;
  tenant_id?: string;
  scope?: string[];
  role?: string[];
  aud?: string;
  exp?: number;
  password_change_required?: boolean;
};

type AccountProfile = {
  id: string;
  username: string;
  email: string;
  email_verified: boolean;
  user_class: string;
  active: boolean;
};

type AccountProfileResponse = {
  success?: boolean;
  data?: AccountProfile;
};

type LinkedIdentitySource = {
  source_id: string;
  name: string;
  display_name: string;
  linked_at?: string;
};

type IdentitySourceResponse = {
  identity_sources?: LinkedIdentitySource[];
};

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

async function accountGet<T>(token: string, path: string): Promise<T> {
  return readJson<T>(
    await fetch(path, {
      headers: { Authorization: `Bearer ${token}` }
    })
  );
}

function accountError(error: unknown, fallback: string): string {
  const detail = errorMessage(error, fallback);
  return detail.includes('403') ? '没有权限执行该账户操作（403）。' : detail;
}

function formatLinkedAt(value?: string): string {
  if (!value) {
    return '—';
  }
  const timestamp = new Date(value);
  return Number.isNaN(timestamp.getTime()) ? value : timestamp.toLocaleString();
}

export function AccountCenterPage() {
  const runtimeMode = useRuntimeModeManifest();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [token, setToken] = useState('');
  const [me, setMe] = useState<AccountMe | null>(null);
  const [profile, setProfile] = useState<AccountProfile | null>(null);
  const [profileUsername, setProfileUsername] = useState('');
  const [profileEmail, setProfileEmail] = useState('');
  const [identitySources, setIdentitySources] = useState<LinkedIdentitySource[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState(false);
  const [message, setMessage] = useState('');
  const [profileSaving, setProfileSaving] = useState(false);
  const [profileError, setProfileError] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [changingPassword, setChangingPassword] = useState(false);
  const [unlinkingSourceId, setUnlinkingSourceId] = useState<string | null>(null);

  async function loadAccount(nextToken: string, nextMessage = '正在读取账户信息...') {
    setLoading(true);
    setLoadError(false);
    setProfileError(false);
    setMessage(nextMessage);
    try {
      const [meResponse, profileResponse, identityResponse] = await Promise.all([
        accountGet<AccountMe>(nextToken, '/v1/auth/me'),
        accountGet<AccountProfileResponse>(nextToken, '/v1/user/profile'),
        accountGet<IdentitySourceResponse>(nextToken, '/v1/user/identity-sources/links')
      ]);
      if (!profileResponse.data) {
        throw new Error('个人资料响应缺少数据。');
      }
      setMe(meResponse);
      setProfile(profileResponse.data);
      setProfileUsername(profileResponse.data.username);
      setProfileEmail(profileResponse.data.email);
      setIdentitySources(identityResponse.identity_sources ?? []);
      setMessage('账户信息已更新。');
    } catch (error) {
      setLoadError(true);
      setProfileError(true);
      setMessage(accountError(error, '读取账户信息失败。'));
    } finally {
      setLoading(false);
    }
  }

  async function login(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setLoadError(false);
    setMessage('正在登录...');
    try {
      const response = await fetch('/v1/auth/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ client_id: username.trim(), client_secret: password })
      });
      const body = await readJson<{ access_token?: string }>(response);
      if (!body.access_token) {
        throw new Error('登录响应缺少访问令牌。');
      }
      setPassword('');
      setToken(body.access_token);
      await loadAccount(body.access_token);
    } catch (error) {
      setMessage(errorMessage(error, '登录失败，请检查用户名和密码。'));
      setLoading(false);
    }
  }

  function clearSession() {
    setToken('');
    setMe(null);
    setProfile(null);
    setProfileUsername('');
    setProfileEmail('');
    setIdentitySources([]);
    setCurrentPassword('');
    setNewPassword('');
    setLoadError(false);
    setProfileError(false);
    setMessage('已退出账户中心。');
  }

  async function logout() {
    if (token) {
      await fetch('/v1/auth/logout', {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` }
      }).catch(() => undefined);
    }
    clearSession();
  }

  async function changePassword(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setChangingPassword(true);
    setMessage('正在修改密码...');
    try {
      await readJson(
        await fetch('/v1/user/change-password', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            current_password: currentPassword,
            new_password: newPassword
          })
        })
      );
      setCurrentPassword('');
      setNewPassword('');
      setMessage('密码已修改。');
    } catch (error) {
      setMessage(accountError(error, '修改密码失败。'));
    } finally {
      setChangingPassword(false);
    }
  }

  async function saveProfile(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setProfileSaving(true);
    setProfileError(false);
    setMessage('正在保存个人资料...');
    try {
      const response = await readJson<AccountProfileResponse>(
        await fetch('/v1/user/profile', {
          method: 'PUT',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            username: profileUsername,
            email: profileEmail
          })
        })
      );
      if (!response.data) {
        throw new Error('个人资料响应缺少数据。');
      }
      setProfile(response.data);
      setProfileUsername(response.data.username);
      setProfileEmail(response.data.email);
      setMessage(
        response.data.email_verified
          ? '个人资料已保存。'
          : '个人资料已保存，邮箱待验证。'
      );
    } catch (error) {
      setProfileError(true);
      setMessage(accountError(error, '保存个人资料失败。'));
    } finally {
      setProfileSaving(false);
    }
  }

  async function unlinkIdentity(source: LinkedIdentitySource) {
    setUnlinkingSourceId(source.source_id);
    setMessage(`正在解除 ${source.display_name || source.name} 关联...`);
    try {
      await readJson(
        await fetch(`/v1/user/identity-sources/${encodeURIComponent(source.source_id)}/link`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${token}` }
        })
      );
      setIdentitySources((current) =>
        current.filter((item) => item.source_id !== source.source_id)
      );
      setMessage('身份源关联已解除。');
    } catch (error) {
      setMessage(accountError(error, '解除身份源关联失败。'));
    } finally {
      setUnlinkingSourceId(null);
    }
  }

  if (!token) {
    return (
      <main className="page account-page account-center-page">
        <header className="header">
          <div>
            <p className="eyebrow">KEYLO ACCOUNT</p>
            <h1>账户中心</h1>
            <p>使用本地用户凭据登录，查看账户状态并管理账户安全设置。</p>
          </div>
        </header>
        <RuntimeModePanel state={runtimeMode} />
        <section className="panel account-center-login-panel">
          <form onSubmit={(event) => void login(event)} aria-labelledby="account-center-heading">
            <h2 id="account-center-heading">账户登录</h2>
            <label htmlFor="account-center-username">用户名</label>
            <input
              id="account-center-username"
              name="username"
              autoComplete="username"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              required
              value={username}
              onChange={(event) => setUsername(event.target.value)}
            />
            <label htmlFor="account-center-password">密码</label>
            <input
              id="account-center-password"
              name="password"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
            <div className="actions">
              <button type="submit" disabled={loading}>
                {loading ? '登录中...' : '登录账户中心'}
              </button>
            </div>
          </form>
          <p className="status" role="status" aria-live="polite">{message}</p>
        </section>
      </main>
    );
  }

  return (
    <main className="page account-page account-center-page">
      <header className="header">
        <div>
          <p className="eyebrow">KEYLO ACCOUNT</p>
          <h1>账户中心</h1>
          <p>{me?.sub ?? '账户信息加载中'}</p>
        </div>
        <div className="admin-actions">
          <button
            type="button"
            className="secondary"
            onClick={() => void loadAccount(token)}
            disabled={loading}
          >
            刷新
          </button>
          <button type="button" className="secondary" onClick={() => void logout()}>
            退出
          </button>
        </div>
      </header>

      <RuntimeModePanel state={runtimeMode} />

      <div className="account-center-status-row">
        <p className="status" role="status" aria-live="polite">
          {loading ? '正在读取账户信息...' : message}
        </p>
        {loadError ? (
          <button
            type="button"
            className="secondary"
            aria-label="重试账户信息"
            onClick={() => void loadAccount(token)}
            disabled={loading}
          >
            重试
          </button>
        ) : null}
      </div>

      <section className="panel account-center-panel">
        <div className="panel-title"><h2>账户资料</h2><span>当前会话</span></div>
        {me ? (
          <dl className="account-details">
            <div><dt>主体</dt><dd>{me.sub}</dd></div>
            <div><dt>用户 ID</dt><dd>{me.uid ?? '—'}</dd></div>
            <div><dt>主体类型</dt><dd>{me.principal_type ?? '—'}</dd></div>
            <div><dt>组织</dt><dd>{me.organization_id ?? '平台范围'}</dd></div>
            <div><dt>租户</dt><dd>{me.tenant_id ?? '平台范围'}</dd></div>
            <div><dt>角色</dt><dd>{me.role?.join(', ') || '—'}</dd></div>
            <div><dt>权限范围</dt><dd>{me.scope?.join(', ') || '—'}</dd></div>
            <div><dt>密码状态</dt><dd>{me.password_change_required ? '需要修改密码' : '正常'}</dd></div>
          </dl>
        ) : (
          <p className="empty-state">账户资料暂不可用，请重试。</p>
        )}
      </section>

      <section className="panel account-center-panel">
        <div className="panel-title">
          <h2>个人资料</h2>
          <span>{profile?.email_verified ? '邮箱已验证' : '邮箱未验证'}</span>
        </div>
        {profile ? (
          <form onSubmit={(event) => void saveProfile(event)}>
            <label htmlFor="account-profile-username">用户名</label>
            <input
              id="account-profile-username"
              name="profile_username"
              autoComplete="username"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              required
              value={profileUsername}
              onChange={(event) => setProfileUsername(event.target.value)}
            />
            <label htmlFor="account-profile-email">邮箱</label>
            <input
              id="account-profile-email"
              name="profile_email"
              type="email"
              autoComplete="email"
              required
              value={profileEmail}
              onChange={(event) => setProfileEmail(event.target.value)}
            />
            <div className="actions">
              <button type="submit" disabled={profileSaving}>
                {profileSaving ? '保存中...' : '保存个人资料'}
              </button>
              {profileError ? (
                <button
                  type="button"
                  className="secondary"
                  aria-label="重试个人资料"
                  onClick={() => void loadAccount(token)}
                  disabled={loading || profileSaving}
                >
                  重试
                </button>
              ) : null}
            </div>
          </form>
        ) : (
          <p className="empty-state">个人资料暂不可用，请重试。</p>
        )}
      </section>

      <section className="panel account-center-panel">
        <div className="panel-title"><h2>关联身份源</h2><span>{identitySources.length} 个</span></div>
        {identitySources.length === 0 ? (
          <p className="empty-state">暂无关联身份源。</p>
        ) : (
          <div className="table-wrap" tabIndex={0} role="region" aria-label="关联身份源列表">
            <table>
              <caption className="visually-hidden">关联身份源列表</caption>
              <thead><tr><th scope="col">名称</th><th scope="col">关联时间</th><th scope="col">操作</th></tr></thead>
              <tbody>{identitySources.map((source) => (
                <tr key={source.source_id}>
                  <td><strong>{source.display_name || source.name}</strong><br /><span className="muted-detail">{source.name}</span></td>
                  <td>{formatLinkedAt(source.linked_at)}</td>
                  <td>
                    <button
                      type="button"
                      className="secondary compact-button"
                      aria-label={`解除 ${source.display_name || source.name} 关联`}
                      onClick={() => void unlinkIdentity(source)}
                      disabled={unlinkingSourceId === source.source_id}
                    >
                      {unlinkingSourceId === source.source_id ? '处理中...' : '解除关联'}
                    </button>
                  </td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel account-center-panel">
        <h2>修改密码</h2>
        <form onSubmit={(event) => void changePassword(event)}>
          <label htmlFor="account-current-password">当前密码</label>
          <input
            id="account-current-password"
            name="current_password"
            type="password"
            autoComplete="current-password"
            required
            value={currentPassword}
            onChange={(event) => setCurrentPassword(event.target.value)}
          />
          <label htmlFor="account-new-password">新密码</label>
          <input
            id="account-new-password"
            name="new_password"
            type="password"
            autoComplete="new-password"
            required
            value={newPassword}
            onChange={(event) => setNewPassword(event.target.value)}
          />
          <div className="actions">
            <button type="submit" disabled={changingPassword}>
              {changingPassword ? '保存中...' : '保存新密码'}
            </button>
          </div>
        </form>
      </section>

      <EnterpriseUserPanel token={token} />
    </main>
  );
}
