import React, { useState } from 'react';

type ApiError = { message?: string; error?: string };
type Notice = { id: string; title: string; content?: string; status?: string; publish_at?: string | null; version?: number };
type PlatformFile = { id: string; file_name: string; content_type: string; size_bytes: number; sha256: string; status?: string };
type MonitoringSummary = { database?: { audit_events_24h?: number; authorization_events_24h?: number }; runtime_metrics?: Record<string, number> };
type MenuNode = { resource?: { id?: string; code?: string; name?: string; active?: boolean }; children?: MenuNode[] };
type Notification = { notice_id: string; title: string; content?: string; read_at?: string | null; status?: string };
type Passkey = { id: string; name: string; enabled: boolean; created_at?: string; last_used_at?: string | null };

type ListResponse<T> = { data?: T[] };

async function readJson<T>(response: Response): Promise<T> {
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = body as ApiError;
    throw new Error(error.message || error.error || `HTTP ${response.status}`);
  }
  return body as T;
}

async function getJson<T>(token: string, path: string): Promise<T> {
  return readJson<T>(await fetch(path, { headers: { Authorization: `Bearer ${token}` } }));
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : '读取企业数据失败。';
}

function formatBytes(value: number): string {
  if (!Number.isFinite(value) || value < 1024) return `${value || 0} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
}

function DataTable({ title, children, empty }: { title: string; children: React.ReactNode; empty: boolean }) {
  return (
    <section className="panel account-center-panel enterprise-data-panel">
      <div className="panel-title"><h3>{title}</h3></div>
      {empty ? <p className="empty-state">暂无数据。</p> : children}
    </section>
  );
}

export function EnterpriseAdminPanel({ token }: { token: string }) {
  const [notices, setNotices] = useState<Notice[]>([]);
  const [files, setFiles] = useState<PlatformFile[]>([]);
  const [summary, setSummary] = useState<MonitoringSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState('');

  async function load() {
    setLoading(true);
    setError('');
    try {
      const [noticeResponse, fileResponse, summaryResponse] = await Promise.all([
        getJson<ListResponse<Notice>>(token, '/v1/admin/notices?limit=20'),
        getJson<ListResponse<PlatformFile>>(token, '/v1/admin/files?limit=20'),
        getJson<MonitoringSummary>(token, '/v1/admin/monitoring/summary')
      ]);
      setNotices(noticeResponse.data ?? []);
      setFiles(fileResponse.data ?? []);
      setSummary(summaryResponse);
      setLoaded(true);
    } catch (reason) {
      setError(errorText(reason));
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="enterprise-panel" aria-label="企业管理">
      <div className="panel enterprise-toolbar">
        <div><h2>企业管理</h2><p>公告、文件和监控审计使用 API-first 接口。</p></div>
        <button type="button" onClick={() => void load()} disabled={loading}>
          {loading ? '读取中...' : loaded ? '刷新企业数据' : '读取企业数据'}
        </button>
      </div>
      {error ? <p className="status error" role="alert">读取失败：{error}</p> : null}
      {summary ? (
        <DataTable title="监控摘要" empty={false}>
          <dl className="account-details enterprise-summary-grid">
            <div><dt>24 小时业务审计</dt><dd>{summary.database?.audit_events_24h ?? 0}</dd></div>
            <div><dt>24 小时授权审计</dt><dd>{summary.database?.authorization_events_24h ?? 0}</dd></div>
          </dl>
        </DataTable>
      ) : null}
      {loaded ? (
        <>
          <DataTable title={`公告 (${notices.length})`} empty={notices.length === 0}>
            <div className="table-wrap" tabIndex={0} role="region" aria-label="公告列表">
              <table><caption className="visually-hidden">公告列表</caption><thead><tr><th>标题</th><th>状态</th><th>版本</th></tr></thead>
                <tbody>{notices.map((notice) => <tr key={notice.id}><td>{notice.title}</td><td>{notice.status ?? '—'}</td><td>{notice.version ?? '—'}</td></tr>)}</tbody>
              </table>
            </div>
          </DataTable>
          <DataTable title={`平台文件 (${files.length})`} empty={files.length === 0}>
            <div className="table-wrap" tabIndex={0} role="region" aria-label="平台文件列表">
              <table><caption className="visually-hidden">平台文件列表</caption><thead><tr><th>文件名</th><th>类型</th><th>大小</th><th>SHA-256</th></tr></thead>
                <tbody>{files.map((file) => <tr key={file.id}><td>{file.file_name}</td><td>{file.content_type}</td><td>{formatBytes(file.size_bytes)}</td><td className="hash-cell">{file.sha256}</td></tr>)}</tbody>
              </table>
            </div>
          </DataTable>
        </>
      ) : <p className="empty-state">点击“读取企业数据”后加载公告、文件和监控摘要。</p>}
    </section>
  );
}

export function EnterpriseUserPanel({ token }: { token: string }) {
  const [menus, setMenus] = useState<MenuNode[]>([]);
  const [notifications, setNotifications] = useState<Notification[]>([]);
  const [passkeys, setPasskeys] = useState<Passkey[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  async function load() {
    setLoading(true);
    setError('');
    try {
      const [menuResponse, notificationResponse, passkeyResponse] = await Promise.all([
        getJson<ListResponse<MenuNode>>(token, '/v1/user/menus'),
        getJson<ListResponse<Notification>>(token, '/v1/user/notifications?limit=20'),
        getJson<ListResponse<Passkey>>(token, '/v1/user/passkeys')
      ]);
      setMenus(menuResponse.data ?? []);
      setNotifications(notificationResponse.data ?? []);
      setPasskeys(passkeyResponse.data ?? []);
      setLoaded(true);
    } catch (reason) {
      setError(errorText(reason));
    } finally {
      setLoading(false);
    }
  }

  async function markRead(notification: Notification) {
    try {
      await readJson(await fetch(`/v1/user/notifications/${encodeURIComponent(notification.notice_id)}/read`, {
        method: 'POST', headers: { Authorization: `Bearer ${token}` }
      }));
      setNotifications((current) => current.map((item) => item.notice_id === notification.notice_id ? { ...item, read_at: new Date().toISOString() } : item));
    } catch (reason) {
      setError(errorText(reason));
    }
  }

  return (
    <section className="enterprise-user-panel" aria-label="企业自助服务">
      <div className="panel enterprise-toolbar">
        <div><h2>企业自助服务</h2><p>读取当前用户菜单、通知和 Passkey 状态。</p></div>
        <button type="button" onClick={() => void load()} disabled={loading}>{loading ? '读取中...' : loaded ? '刷新自助数据' : '读取自助数据'}</button>
      </div>
      {error ? <p className="status error" role="alert">读取失败：{error}</p> : null}
      {loaded ? (
        <>
          <DataTable title={`当前菜单 (${menus.length})`} empty={menus.length === 0}>
            <ul className="compact-list">{menus.map((node, index) => <li key={node.resource?.id ?? index}><strong>{node.resource?.name ?? node.resource?.code ?? '菜单'}</strong><span>{node.resource?.code ?? '—'}</span></li>)}</ul>
          </DataTable>
          <DataTable title={`通知 (${notifications.length})`} empty={notifications.length === 0}>
            <ul className="compact-list">{notifications.map((notification) => <li key={notification.notice_id}><strong>{notification.title}</strong><span>{notification.read_at ? '已读' : '未读'}{!notification.read_at ? <button type="button" className="secondary compact-button" onClick={() => void markRead(notification)}>标记已读</button> : null}</span></li>)}</ul>
          </DataTable>
          <DataTable title={`Passkey (${passkeys.length})`} empty={passkeys.length === 0}>
            <p className="hint">Passkey 注册与认证需要真实浏览器和硬件凭据；当前页面只读取状态，不伪造硬件验收。</p>
            <ul className="compact-list">{passkeys.map((passkey) => <li key={passkey.id}><strong>{passkey.name}</strong><span>{passkey.enabled ? '已启用' : '已停用'}</span></li>)}</ul>
          </DataTable>
        </>
      ) : <p className="empty-state">点击“读取自助数据”后加载菜单、通知和 Passkey 状态。</p>}
    </section>
  );
}
