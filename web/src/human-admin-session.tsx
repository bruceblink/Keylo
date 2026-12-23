import { useState, type FormEvent } from 'react';

type AuthResponse = {
  access_token?: string;
  password_change_required?: boolean;
};

type AdminMeResponse = {
  uid?: string;
  principal_type?: string;
  role?: string[];
  scope?: string[];
};

type AdminUserReadResponse = {
  data?: { active?: boolean; user_class?: string };
};

type HumanAdminSessionProps = {
  onAuthorized: (token: string, identity?: AdminMeResponse) => void;
  mode?: 'admin' | 'private-ca';
};

export function HumanAdminSession({
  onAuthorized,
  mode = 'admin'
}: HumanAdminSessionProps) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [humanToken, setHumanToken] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');

  async function signIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setMessage('正在验证具名管理员身份...');
    try {
      const response = await fetch('/v1/auth/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ client_id: username.trim(), client_secret: password })
      });
      setPassword('');
      if (!response.ok) {
        setMessage(signInError(response.status));
        return;
      }
      const body = await response.json() as AuthResponse;
      if (body.password_change_required) {
        setMessage('该账号需要先完成密码变更。');
        return;
      }
      if (!body.access_token) {
        setMessage('具名管理员登录响应无效。');
        return;
      }
      setHumanToken(body.access_token);
      setTotpCode('');
      setMessage('身份已确认。请输入 TOTP 验证码。');
    } catch {
      setPassword('');
      setMessage('具名管理员登录失败，请检查连接后重试。');
    } finally {
      setBusy(false);
    }
  }

  async function verifyRecentMfa(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const code = totpCode.trim();
    if (!humanToken || !code) {
      setMessage('请输入 TOTP 验证码。');
      return;
    }

    setBusy(true);
    setMessage(mode === 'private-ca'
      ? '正在验证 TOTP 和具名用户身份...'
      : '正在验证 TOTP 并检查管理员权限...');
    try {
      const mfaResponse = await fetch('/v1/user/mfa/verify', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${humanToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ totp_code: code })
      });
      setTotpCode('');
      if (!mfaResponse.ok) {
        if (mfaResponse.status === 401) setHumanToken('');
        setMessage(mfaError(mfaResponse.status));
        return;
      }

      const authorization = { Authorization: `Bearer ${humanToken}` };
      const meResponse = await fetch('/v1/auth/me', { headers: authorization });
      if (!meResponse.ok) {
        setMessage('TOTP 已验证，但服务器未确认该账号具备管理控制台权限。');
        return;
      }

      const me = await meResponse.json() as AdminMeResponse;
      if (mode === 'private-ca') {
        if (me.principal_type !== 'user' || !me.uid) {
          setMessage('登录响应未确认具名用户身份，请重新登录。');
          return;
        }
        setMessage('具名身份和近期 TOTP 已验证。服务器会在每个 Private CA 请求中检查账号当前权限。');
        onAuthorized(humanToken, me);
        return;
      }

      const hasAdminRole = me.role?.some((role) => role === 'admin' || role === 'super_admin')
        || me.scope?.includes('admin');
      if (
        me.principal_type !== 'user'
        || !me.uid
        || !hasAdminRole
      ) {
        setMessage('TOTP 已验证，但服务器未确认该账号具备平台管理员身份。');
        return;
      }

      const [adminUserResponse, adminReadResponse] = await Promise.all([
        fetch(`/v1/admin/users/${encodeURIComponent(me.uid)}`, { headers: authorization }),
        fetch('/v1/admin/services?limit=1', { headers: authorization })
      ]);
      if (!adminUserResponse.ok || !adminReadResponse.ok) {
        setMessage('TOTP 已验证，但服务器未确认该账号具备管理控制台权限。');
        return;
      }
      const currentUser = await adminUserResponse.json() as AdminUserReadResponse;
      if (currentUser.data?.user_class !== 'internal_employee' || currentUser.data.active !== true) {
        setMessage('TOTP 已验证，但服务器未确认该账号具备平台管理员身份。');
        return;
      }

      onAuthorized(humanToken, me);
    } catch {
      setTotpCode('');
      setMessage('具名管理员验证失败，请检查连接后重试。');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel human-admin-session" aria-labelledby="human-admin-session-heading">
      <div className="panel-title">
        <h2 id="human-admin-session-heading">
          {mode === 'private-ca' ? '具名管理员登录' : '具名平台管理员登录'}
        </h2>
        <span>用户身份与 TOTP</span>
      </div>
      {mode === 'private-ca' ? (
        <p className="hint">
          使用具名账号登录并完成近期 TOTP。近期验证只确认当前身份。服务器会在每个 Private CA 请求中检查当前账号状态、平台权限和近期因子。
        </p>
      ) : (
        <p className="hint">
          使用具名平台管理员账号登录。页面会验证近期 TOTP，并读取服务器返回的管理员身份和管理数据权限。
        </p>
      )}
      {!humanToken ? (
        <form className="human-admin-login-form" onSubmit={(event) => void signIn(event)}>
          <label htmlFor="human-admin-username">具名管理员用户名</label>
          <input
            id="human-admin-username"
            name="username"
            autoComplete="username"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            required
            value={username}
            onChange={(event) => setUsername(event.target.value)}
          />
          <label htmlFor="human-admin-password">具名管理员密码</label>
          <input
            id="human-admin-password"
            name="password"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(event) => setPassword(event.target.value)}
          />
          <div className="actions">
            <button type="submit" disabled={busy || !username.trim() || !password}>
              {busy ? '登录中...' : '登录具名管理员'}
            </button>
          </div>
        </form>
      ) : (
        <form className="human-admin-totp-form" onSubmit={(event) => void verifyRecentMfa(event)}>
          <label htmlFor="human-admin-totp-code">TOTP 验证码</label>
          <input
            id="human-admin-totp-code"
            name="totp_code"
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]{6}"
            maxLength={6}
            required
            value={totpCode}
            onChange={(event) => setTotpCode(event.target.value)}
          />
          <div className="actions">
            <button type="submit" disabled={busy || totpCode.trim().length !== 6}>
              {busy
                ? '验证中...'
                : mode === 'private-ca'
                  ? '验证并进入 PKI 控制台'
                  : '验证并进入管理控制台'}
            </button>
            <button
              type="button"
              className="secondary"
              disabled={busy}
              onClick={() => {
                setHumanToken('');
                setTotpCode('');
                setMessage('');
              }}
            >
              重新登录
            </button>
          </div>
        </form>
      )}
      <p className="hint" aria-live="polite">{message}</p>
    </section>
  );
}

function signInError(status: number): string {
  if (status === 401) return '具名管理员登录失败，请检查用户名和密码。';
  if (status === 403) return '该账号没有平台管理员权限。';
  if (status === 429) return '登录请求过于频繁，请稍后重试。';
  return `具名管理员登录失败（HTTP ${status}）。`;
}

function mfaError(status: number): string {
  if (status === 400) return '验证码无效或已使用，请输入当前 TOTP 验证码。';
  if (status === 403) return '该账号尚未启用 TOTP，请先完成 TOTP 登记。';
  if (status === 429) return '验证码尝试过多，请稍后重试。';
  if (status === 401) return '具名管理员会话已失效，请重新登录。';
  return `TOTP 验证失败（HTTP ${status}）。`;
}
