import React, { useEffect, useRef, useState } from 'react';
// @ts-ignore: CSS side-effect import without type declarations
import './passkey-account-panel.css';

type ApiErrorBody = { message?: string; error?: string; mfa_required?: boolean };
export type PasskeySummary = {
  id: string;
  name: string;
  enabled: boolean;
  created_at?: string;
  last_used_at?: string | null;
};
type PasskeyListResponse = { data?: PasskeySummary[] };
type CeremonyResponse = { data?: { challenge_id?: string; options?: unknown } };
type OperationResponse = { success?: boolean; data?: { verified_until?: number } };
type MfaMethod = 'totp' | 'recovery';
type PasskeyAction = 'registration' | 'authentication' | 'revocation' | 'mfa';
type WebAuthnApi = {
  parseCreationOptionsFromJSON?: (options: unknown) => PublicKeyCredentialCreationOptions;
  parseRequestOptionsFromJSON?: (options: unknown) => PublicKeyCredentialRequestOptions;
  prototype?: { toJSON?: () => unknown };
};
type CredentialWithJSON = PublicKeyCredential & { toJSON?: () => unknown };

class ApiRequestError extends Error {
  constructor(message: string, readonly status: number, readonly mfaRequired: boolean) {
    super(message);
  }
}

class RegistrationCompletionError extends Error {
  constructor(readonly original: unknown) {
    super('The browser created a credential but the server did not confirm it.');
  }
}

async function readJson<T>(response: Response): Promise<T> {
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = body as ApiErrorBody;
    throw new ApiRequestError(
      error.message || error.error || `HTTP ${response.status}`,
      response.status,
      error.mfa_required === true
    );
  }
  return body as T;
}

function webAuthnApi(): WebAuthnApi | undefined {
  if (typeof window === 'undefined' || !window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials) return undefined;
  const api = window.PublicKeyCredential as unknown as WebAuthnApi;
  if (!api.parseCreationOptionsFromJSON || !api.parseRequestOptionsFromJSON || !api.prototype?.toJSON) return undefined;
  return api;
}

function requireCredentialJSON(credential: Credential | null): unknown {
  if (!credential) throw new Error('浏览器没有返回 Passkey 凭据。');
  const serializable = credential as CredentialWithJSON;
  if (typeof serializable.toJSON !== 'function') {
    throw new Error('当前浏览器无法安全序列化 Passkey 响应。');
  }
  return serializable.toJSON();
}

function requireCeremony(response: CeremonyResponse): { challengeId: string; options: unknown } {
  const challengeId = response.data?.challenge_id;
  const wrappedOptions = response.data?.options;
  if (!challengeId || !wrappedOptions || typeof wrappedOptions !== 'object') {
    throw new Error('Passkey 服务响应缺少验证请求数据。');
  }
  const options = 'publicKey' in wrappedOptions ? wrappedOptions.publicKey : wrappedOptions;
  if (!options) throw new Error('Passkey 服务响应缺少 WebAuthn publicKey 数据。');
  return { challengeId, options };
}

async function getPasskeys(token: string, signal?: AbortSignal): Promise<PasskeySummary[]> {
  const response = await fetch('/v1/user/passkeys', {
    headers: { Authorization: `Bearer ${token}` }, signal
  });
  const body = await readJson<PasskeyListResponse>(response);
  return body.data ?? [];
}

async function postJson<T>(token: string, path: string, body: unknown, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal
  });
  return readJson<T>(response);
}

function requireSuccess(response: OperationResponse, operation: string): OperationResponse {
  if (response.success !== true) throw new Error(`服务器未确认${operation}。`);
  return response;
}

function formatPasskeyDate(value: string | null | undefined, empty: string): string {
  if (!value) return empty;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function formatVerificationExpiry(value: number | undefined): string {
  if (!value) return '';
  return new Date(value * 1000).toLocaleTimeString();
}

function browserError(error: unknown): string {
  if (!(error instanceof DOMException)) return error instanceof Error ? error.message : 'Passkey 操作失败。';
  switch (error.name) {
    case 'NotAllowedError': return 'Passkey 操作已取消或超时。请在浏览器提示中完成操作后重试。';
    case 'AbortError': return 'Passkey 操作已取消。请重新开始。';
    case 'InvalidStateError': return '此认证器已保存该账户的 Passkey。请刷新列表后检查。';
    case 'SecurityError': return '浏览器拒绝了当前站点。请检查安全连接和服务端 RP 域名设置。';
    default: return `Passkey 操作失败：${error.name}`;
  }
}

function apiErrorMessage(error: unknown): string {
  if (error instanceof RegistrationCompletionError) {
    return `浏览器已创建凭据，但服务器未确认。${apiErrorMessage(error.original)} 请完成身份验证并检查列表，再决定是否重试。`;
  }
  if (error instanceof ApiRequestError) {
    if (error.message.includes('passkey_challenge_expired_or_replayed')) {
      return 'Passkey 验证请求已过期或已使用，请重新开始。';
    }
    return error.status === 403 ? '服务器拒绝了这项操作（403）。请完成近期身份验证后重试。' : error.message;
  }
  return browserError(error);
}

function requiresRecentVerification(error: unknown): boolean {
  if (error instanceof RegistrationCompletionError) return requiresRecentVerification(error.original);
  return error instanceof ApiRequestError && (error.status === 403 || error.mfaRequired);
}

async function createPasskey(token: string, name: string, signal: AbortSignal): Promise<void> {
  const api = webAuthnApi();
  if (!api?.parseCreationOptionsFromJSON) throw new Error('当前浏览器不支持 Passkey 注册所需的 WebAuthn JSON API。');
  const started = await postJson<CeremonyResponse>(token, '/v1/user/passkeys/registration/options', {}, signal);
  const ceremony = requireCeremony(started);
  const publicKey = api.parseCreationOptionsFromJSON(ceremony.options);
  const credential = await navigator.credentials.create({ publicKey, signal });
  const encodedCredential = requireCredentialJSON(credential);
  try {
    const result = await postJson<OperationResponse>(token, '/v1/user/passkeys/registration/complete', {
      challenge_id: ceremony.challengeId,
      credential: encodedCredential,
      ...(name.trim() ? { name: name.trim() } : {})
    }, signal);
    requireSuccess(result, 'Passkey 注册');
  } catch (error) {
    throw new RegistrationCompletionError(error);
  }
}

async function authenticatePasskey(token: string, signal: AbortSignal): Promise<number | undefined> {
  const api = webAuthnApi();
  if (!api?.parseRequestOptionsFromJSON) throw new Error('当前浏览器不支持 Passkey 验证所需的 WebAuthn JSON API。');
  const started = await postJson<CeremonyResponse>(token, '/v1/user/passkeys/authentication/options', {}, signal);
  const ceremony = requireCeremony(started);
  const publicKey = api.parseRequestOptionsFromJSON(ceremony.options);
  const credential = await navigator.credentials.get({ publicKey, signal });
  const result = await postJson<OperationResponse>(token, '/v1/user/passkeys/authentication/complete', {
    challenge_id: ceremony.challengeId,
    credential: requireCredentialJSON(credential)
  }, signal);
  return requireSuccess(result, 'Passkey 身份验证').data?.verified_until;
}

async function verifyMfaCode(token: string, method: MfaMethod, code: string, signal: AbortSignal): Promise<number | undefined> {
  const body = method === 'totp' ? { totp_code: code } : { recovery_code: code };
  const result = await postJson<OperationResponse>(token, '/v1/user/mfa/verify', body, signal);
  return requireSuccess(result, 'MFA 身份验证').data?.verified_until;
}

async function revokePasskey(token: string, passkeyId: string, signal: AbortSignal): Promise<void> {
  const response = await fetch(`/v1/user/passkeys/${encodeURIComponent(passkeyId)}`, {
    method: 'DELETE', headers: { Authorization: `Bearer ${token}` }, signal
  });
  requireSuccess(await readJson<OperationResponse>(response), 'Passkey 撤销');
}

function PasskeyRows({ passkeys, busy, onRevoke }: {
  passkeys: PasskeySummary[];
  busy: boolean;
  onRevoke: (passkey: PasskeySummary) => void;
}) {
  if (passkeys.length === 0) return <p className="empty-state">尚未注册 Passkey。</p>;
  return (
    <ul className="passkey-list">
      {passkeys.map((passkey) => (
        <li key={passkey.id} className="passkey-row">
          <div className="passkey-details">
            <div className="passkey-name"><strong>{passkey.name}</strong><span>{passkey.enabled ? '已启用' : '已停用'}</span></div>
            <dl className="passkey-dates">
              <div><dt>注册时间</dt><dd><time dateTime={passkey.created_at}>{formatPasskeyDate(passkey.created_at, '未知')}</time></dd></div>
              <div><dt>最近使用</dt><dd><time dateTime={passkey.last_used_at ?? undefined}>{formatPasskeyDate(passkey.last_used_at, '尚未使用')}</time></dd></div>
            </dl>
          </div>
          {passkey.enabled ? <button type="button" className="secondary compact-button" aria-label={`撤销 ${passkey.name}`} onClick={() => onRevoke(passkey)} disabled={busy}>撤销</button> : null}
        </li>
      ))}
    </ul>
  );
}

function MfaVerificationForm({ method, code, busy, onMethod, onCode, onSubmit }: {
  method: MfaMethod;
  code: string;
  busy: boolean;
  onMethod: (method: MfaMethod) => void;
  onCode: (code: string) => void;
  onSubmit: (event: React.FormEvent<HTMLFormElement>) => void;
}) {
  return (
    <form className="passkey-mfa-form" onSubmit={onSubmit}>
      <label htmlFor="passkey-mfa-method">验证方式</label>
      <select id="passkey-mfa-method" value={method} onChange={(event) => onMethod(event.target.value as MfaMethod)}>
        <option value="totp">动态验证码</option>
        <option value="recovery">恢复码</option>
      </select>
      <label htmlFor="passkey-mfa-code">{method === 'totp' ? '动态验证码' : '恢复码'}</label>
      <input
        id="passkey-mfa-code"
        autoComplete="one-time-code"
        inputMode={method === 'totp' ? 'numeric' : 'text'}
        value={code}
        onChange={(event) => onCode(event.target.value)}
        required
      />
      <button type="submit" disabled={busy || !code.trim()}>{busy ? '验证中...' : '提交验证码'}</button>
    </form>
  );
}

export function PasskeyAccountPanel({ token, passkeys, onPasskeysChange }: {
  token: string;
  passkeys: PasskeySummary[];
  onPasskeysChange: (passkeys: PasskeySummary[]) => void;
}) {
  const [availability, setAvailability] = useState<'checking' | 'supported' | 'unsupported'>('checking');
  const [action, setAction] = useState<PasskeyAction | null>(null);
  const [name, setName] = useState('');
  const [mfaMethod, setMfaMethod] = useState<MfaMethod>('totp');
  const [mfaCode, setMfaCode] = useState('');
  const [verificationRequired, setVerificationRequired] = useState(false);
  const [verifiedUntil, setVerifiedUntil] = useState<number>();
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    setAvailability(webAuthnApi() ? 'supported' : 'unsupported');
    return () => controllerRef.current?.abort();
  }, [token]);

  async function reloadPasskeys(signal: AbortSignal) {
    const nextPasskeys = await getPasskeys(token, signal);
    onPasskeysChange(nextPasskeys);
  }

  async function beginAction(nextAction: PasskeyAction, work: (signal: AbortSignal) => Promise<void>) {
    if (controllerRef.current) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    setAction(nextAction);
    setError('');
    setStatus('');
    try {
      await work(controller.signal);
    } catch (reason) {
      if (controller.signal.aborted) {
        setStatus('Passkey 操作已取消。');
      } else {
        if (requiresRecentVerification(reason)) setVerificationRequired(true);
        setError(apiErrorMessage(reason));
      }
    } finally {
      if (controllerRef.current === controller) controllerRef.current = null;
      setAction(null);
    }
  }

  async function register() {
    await beginAction('registration', async (signal) => {
      await createPasskey(token, name, signal);
      await reloadPasskeys(signal);
      setName('');
      setVerificationRequired(false);
      setStatus('Passkey 已注册，服务端列表已更新。');
    });
  }

  async function authenticate() {
    await beginAction('authentication', async (signal) => {
      const until = await authenticatePasskey(token, signal);
      setVerifiedUntil(until);
      setVerificationRequired(false);
      setStatus(`身份验证成功${formatVerificationExpiry(until) ? `，有效至 ${formatVerificationExpiry(until)}` : ''}。`);
    });
  }

  async function submitMfa(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const code = mfaCode.trim();
    await beginAction('mfa', async (signal) => {
      const until = await verifyMfaCode(token, mfaMethod, code, signal);
      setVerifiedUntil(until);
      setVerificationRequired(false);
      setStatus(`身份验证成功${formatVerificationExpiry(until) ? `，有效至 ${formatVerificationExpiry(until)}` : ''}。现在可以手动重试刚才的操作。`);
    });
    setMfaCode('');
  }

  async function confirmRevocation(passkey: PasskeySummary) {
    if (!window.confirm(`确定撤销“${passkey.name}”？该凭据将无法继续用于此账户。`)) return;
    await beginAction('revocation', async (signal) => {
      await revokePasskey(token, passkey.id, signal);
      await reloadPasskeys(signal);
      setStatus(`已撤销 ${passkey.name}，服务端列表已更新。`);
    });
  }

  const busy = action !== null;
  const unsupportedText = availability === 'checking'
    ? '正在检查浏览器是否支持 Passkey。'
    : '此页面需要安全连接和完整的 WebAuthn JSON API。请更新浏览器；如需近期身份验证，可使用动态验证码或恢复码。';

  return (
    <section className="panel account-center-panel enterprise-data-panel passkey-panel" aria-labelledby="passkey-panel-heading">
      <div className="passkey-heading">
        <div><h3 id="passkey-panel-heading">Passkey ({passkeys.length})</h3><p>可使用此设备或外部安全密钥。浏览器会在每次操作时显示确认提示。</p></div>
        <button type="button" onClick={() => void register()} disabled={busy || availability !== 'supported'}>
          {action === 'registration' ? '注册中...' : '注册 Passkey'}
        </button>
      </div>
      <label htmlFor="passkey-name">Passkey 名称（可选）</label>
      <input id="passkey-name" maxLength={120} value={name} onChange={(event) => setName(event.target.value)} disabled={busy} />
      {availability !== 'supported' ? <p className="hint" role="status">{unsupportedText}</p> : null}
      {availability === 'supported' && passkeys.some((passkey) => passkey.enabled) ? (
        <div className="passkey-actions">
          <button type="button" className="secondary" onClick={() => void authenticate()} disabled={busy}>
            {action === 'authentication' ? '验证中...' : '验证身份'}
          </button>
          {verifiedUntil ? <span>近期身份验证有效至 {formatVerificationExpiry(verifiedUntil)}</span> : null}
        </div>
      ) : null}
      <PasskeyRows passkeys={passkeys} busy={busy} onRevoke={(passkey) => void confirmRevocation(passkey)} />
      {verificationRequired ? (
        <section className="passkey-verification" aria-labelledby="passkey-verification-heading">
          <h4 id="passkey-verification-heading">需要近期身份验证</h4>
          <p>可以使用已启用的 Passkey，或输入动态验证码或恢复码。验证成功后，请手动重试操作。</p>
          <MfaVerificationForm method={mfaMethod} code={mfaCode} busy={busy} onMethod={setMfaMethod} onCode={setMfaCode} onSubmit={(event) => void submitMfa(event)} />
        </section>
      ) : null}
      {error ? <p className="status error" role="alert">{error}</p> : null}
      {status ? <p className="status" role="status" aria-live="polite">{status}</p> : null}
    </section>
  );
}
