import { useState } from 'react';
import { canRequestRecovery, taskStatus, useRenewalAlerts, type RenewalAlert } from './private-ca-renewal-alerts-state';
import './private-ca-renewal-alerts.css';

function utcTime(value: string): string {
  // PostgreSQL returns a timezone-free UTC timestamp for these fields.
  const date = new Date(/[zZ]|[+-]\d\d:\d\d$/.test(value) ? value : `${value}Z`);
  return Number.isNaN(date.getTime()) ? value : `${date.toLocaleString('zh-CN', { timeZone: 'UTC', hour12: false })} UTC`;
}

function AlertItem({ alert, busy, retry, onRecover }: {
  alert: RenewalAlert;
  busy: boolean;
  retry: boolean;
  onRecover: () => void;
}) {
  return (
    <li className="panel private-ca-panel">
      <h3>{alert.subject}</h3>
      <dl className="private-ca-result">
        <div><dt>证书 ID</dt><dd><code>{alert.certificate_id}</code></dd></div>
        <div><dt>状态</dt><dd>{alert.severity === 'expired' ? '已过期' : alert.severity === 'expiring' ? '即将到期' : alert.severity}</dd></div>
        <div><dt>到期时间</dt><dd><time dateTime={alert.not_after}>{utcTime(alert.not_after)}</time></dd></div>
        <div><dt>信任域</dt><dd><code>{alert.trust_domain_id}</code></dd></div>
        <div><dt>续期任务</dt><dd>{taskStatus(alert.renewal_status)} {alert.renewal_task_id && <code>{alert.renewal_task_id}</code>}</dd></div>
        {alert.renewal_error_code && <div><dt>续期错误</dt><dd><code>{alert.renewal_error_code}</code></dd></div>}
        <div><dt>恢复任务</dt><dd>{taskStatus(alert.recovery_status)} {alert.recovery_task_id && <code>{alert.recovery_task_id}</code>}</dd></div>
        {alert.recovery_error_code && <div><dt>恢复错误</dt><dd><code>{alert.recovery_error_code}</code></dd></div>}
      </dl>
      {canRequestRecovery(alert) && (
        <button type="button" className="secondary" disabled={busy} onClick={onRecover}>
          {retry ? '重试恢复请求' : '查询恢复结果'}
        </button>
      )}
    </li>
  );
}

export function PrivateCaRenewalAlerts({ token, onSessionExpired }: {
  token: string;
  onSessionExpired: () => void;
}) {
  const alerts = useRenewalAlerts(token, onSessionExpired);
  const [windowSeconds, setWindowSeconds] = useState('86400');
  const rangeChanged = Number(windowSeconds) !== alerts.windowSeconds;
  return (
    <section className="panel private-ca-panel" aria-labelledby="private-ca-renewal-heading" aria-busy={alerts.busy}>
      <h2 id="private-ca-renewal-heading">证书续期告警</h2>
      <p className="private-ca-help">查询已过期或即将到期的证书。恢复任务只查询原签发结果，不重新发起签发。</p>
      {alerts.error && <p className="private-ca-error" role="alert">{alerts.error}</p>}
      {alerts.notice && <p className="private-ca-notice" role="status">{alerts.notice}</p>}
      {alerts.busy && <p role="status">正在处理续期告警请求...</p>}
      <label htmlFor="private-ca-alert-window">告警时间范围</label>{' '}
      <select id="private-ca-alert-window" value={windowSeconds} disabled={alerts.busy}
        onChange={(event) => setWindowSeconds(event.target.value)}>
        <option value="86400">未来 1 天</option>
        <option value="604800">未来 7 天</option>
        <option value="2592000">未来 30 天</option>
        <option value="31536000">未来 365 天</option>
      </select>
      <div className="private-ca-actions">
        {!alerts.page && alerts.failedAction !== 'query' && (
          <button type="button" disabled={alerts.busy} onClick={() => void alerts.first(Number(windowSeconds))}>查询续期告警</button>
        )}
        {alerts.failedAction === 'query' && (
          <button type="button" disabled={alerts.busy} onClick={() => void alerts.retryQuery()}>重试查询</button>
        )}
        {alerts.page && (
          <button type="button" className="secondary" disabled={alerts.busy} onClick={() => void alerts.first(Number(windowSeconds))}>刷新告警</button>
        )}
      </div>
      {alerts.page && (
        <p>当前显示范围：未来 {alerts.windowSeconds / 86400} 天。{rangeChanged && ' 请刷新以应用新范围。'}</p>
      )}
      {alerts.page && (alerts.page.items.length ? (
        <ul className="private-ca-alert-list" role="list">
          {alerts.page.items.map((alert) => (
            <AlertItem key={alert.certificate_id} alert={alert} busy={alerts.busy}
              retry={alerts.failedAction === 'recovery' && alerts.failedTask === alert.renewal_task_id}
              onRecover={() => void alerts.recover(alert)} />
          ))}
        </ul>
      ) : <p>当前范围内没有续期告警。</p>)}
      {alerts.page && (alerts.history.length > 1 || alerts.page.next_cursor) && (
        <nav className="private-ca-actions" aria-label="续期告警分页">
          <button type="button" className="secondary" disabled={alerts.busy || rangeChanged || alerts.history.length <= 1}
            onClick={() => void alerts.previous()}>上一页</button>
          <button type="button" className="secondary" disabled={alerts.busy || rangeChanged || !alerts.page.next_cursor}
            onClick={() => void alerts.next()}>下一页</button>
        </nav>
      )}
    </section>
  );
}
