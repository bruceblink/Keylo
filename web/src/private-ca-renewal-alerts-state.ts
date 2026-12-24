import { useRef, useState } from 'react';

export type RenewalAlert = {
  certificate_id: string;
  subject: string;
  trust_domain_id: string;
  profile_id: string;
  tenant_id: string | null;
  organization_id: string | null;
  not_after: string;
  severity: string;
  renewal_task_id: string | null;
  renewal_status: string | null;
  renewal_error_code: string | null;
  recovery_task_id: string | null;
  recovery_status: string | null;
  recovery_error_code: string | null;
};

type Cursor = { not_after: string; id: string };
type AlertPage = { items: RenewalAlert[]; next_cursor: Cursor | null };
type RecoveryResult = { task: { id: string; status: string }; idempotent: boolean };
type ResponseBody<T> = { success: boolean; data: T };

export function canRequestRecovery(alert: RenewalAlert): boolean {
  return Boolean(alert.renewal_task_id && alert.renewal_status === 'failed'
    && (!alert.recovery_task_id || ['failed', 'cancelled'].includes(alert.recovery_status ?? '')));
}

function responseError(status: number, recovery: boolean): string {
  if (status === 401) return '登录会话已失效，请重新登录。';
  if (status === 403) return recovery ? '没有提交恢复请求的权限。' : '没有读取告警的权限。';
  if (status === 409 && recovery) return '没有可恢复的签发记录。请核查签发服务的原始记录。';
  if (status >= 500) return '服务暂时无法处理请求，请稍后重试。';
  return `续期告警请求失败（HTTP ${status}）。`;
}

/** Keep a request ID across uncertain responses so retries reuse the same task. */
export function useRenewalAlerts(token: string, onSessionExpired: () => void) {
  const [page, setPage] = useState<AlertPage | null>(null);
  const [history, setHistory] = useState<Array<Cursor | null>>([null]);
  const [windowSeconds, setWindowSeconds] = useState(86400);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [failedAction, setFailedAction] = useState<'query' | 'recovery' | null>(null);
  const [failedTask, setFailedTask] = useState<string | null>(null);
  const pendingPage = useRef({ cursors: [null] as Array<Cursor | null>, window: 86400 });
  const requestIds = useRef(new Map<string, string>());

  async function request<T>(path: string, body?: unknown): Promise<T | null> {
    setBusy(true);
    setError('');
    setNotice('');
    setFailedAction(null);
    try {
      const response = await fetch(path, {
        method: body === undefined ? 'GET' : 'POST',
        headers: { Authorization: `Bearer ${token}`, ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
        ...(body === undefined ? {} : { body: JSON.stringify(body) })
      });
      if (!response.ok) {
        if (response.status === 401) onSessionExpired();
        if (response.status === 403 && body === undefined) setPage(null);
        setError(responseError(response.status, body !== undefined));
        setFailedAction(body === undefined ? 'query' : 'recovery');
        return null;
      }
      const result = await response.json() as ResponseBody<T>;
      if (!result.success || !result.data) throw new Error('invalid response');
      return result.data;
    } catch {
      setError('连接服务失败，请检查连接后重试。');
      setFailedAction(body === undefined ? 'query' : 'recovery');
      return null;
    } finally {
      setBusy(false);
    }
  }

  async function load(cursors: Array<Cursor | null>, window = windowSeconds) {
    setFailedTask(null);
    pendingPage.current = { cursors, window };
    const cursor = cursors[cursors.length - 1];
    const query = new URLSearchParams({ limit: '20', within_seconds: String(window) });
    if (cursor) {
      query.set('after_not_after', cursor.not_after);
      query.set('after_id', cursor.id);
    }
    const result = await request<AlertPage>(`/v1/admin/private-ca/renewals/alerts?${query}`);
    if (result && Array.isArray(result.items) && (result.next_cursor === null || result.next_cursor)) {
      setPage(result);
      setHistory(cursors);
      setWindowSeconds(window);
    } else if (result) {
      setError('续期告警响应无效，请重试。');
      setFailedAction('query');
    }
  }

  async function recover(alert: RenewalAlert) {
    const taskId = alert.renewal_task_id;
    if (!taskId || !canRequestRecovery(alert)) return;
    setFailedTask(taskId);
    let requestId = requestIds.current.get(taskId);
    if (!requestId) {
      try {
        requestId = globalThis.crypto?.randomUUID?.();
      } catch {
        // The browser may prohibit secure random UUID generation in this context.
      }
      if (!requestId) {
        setNotice('');
        setError('当前浏览器无法生成安全请求 ID。请通过 HTTPS 或 localhost 访问后重试。');
        setFailedAction('recovery');
        return;
      }
    }
    requestIds.current.set(taskId, requestId);
    const result = await request<RecoveryResult>(
      `/v1/admin/private-ca/renewals/${encodeURIComponent(taskId)}/recover`, { request_id: requestId }
    );
    if (!result?.task?.id || !result.task.status) {
      if (result) {
        setError('恢复响应无效，请使用同一请求重试。');
        setFailedAction('recovery');
      }
      return;
    }
    requestIds.current.delete(taskId);
    setFailedTask(null);
    setPage((current) => current && ({ ...current, items: current.items.map((item) =>
      item.renewal_task_id === taskId
        ? { ...item, recovery_task_id: result.task.id, recovery_status: result.task.status }
        : item
    ) }));
    setNotice(result.task.status === 'queued'
      ? `恢复任务已入队。任务 ID ${result.task.id}。请刷新查看处理状态。`
      : `已查询到恢复任务。任务 ID ${result.task.id}，状态 ${taskStatus(result.task.status)}。`);
  }

  return { page, history, windowSeconds, busy, error, notice, failedAction, failedTask, load, recover,
    first: (window: number) => load([null], window),
    refresh: () => load(history),
    previous: () => load(history.slice(0, -1)),
    next: () => page?.next_cursor && load([...history, page.next_cursor]),
    retryQuery: () => load(pendingPage.current.cursors, pendingPage.current.window) };
}

export function taskStatus(status: string | null): string {
  const labels: Record<string, string> = {
    queued: '排队中', running: '处理中', succeeded: '任务已完成', failed: '任务失败', cancelled: '已取消'
  };
  return status ? labels[status] ?? status : '暂无任务';
}
