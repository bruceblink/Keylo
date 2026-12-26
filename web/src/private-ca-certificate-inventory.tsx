import { useEffect, useRef, type FormEvent } from 'react';
import { useCertificateInventory, type CertificateMetadata } from './private-ca-certificate-inventory-state';
import './private-ca-certificate-inventory.css';

const statusLabels: Record<string, string> = {
  issued: '已签发', revoked: '已撤销', expired: '已过期', superseded: '已替换'
};

function UtcTime({ value }: { value: string }) {
  // The database returns UTC without an offset. Truncate fractional seconds for browser parsing only.
  const normalized = value.replace(/(\.\d{3})\d+/, '$1');
  const date = new Date(/(?:z|[+-]\d\d:\d\d)$/i.test(normalized) ? normalized : `${normalized}Z`);
  const label = Number.isNaN(date.getTime()) ? value
    : `${date.toLocaleString('zh-CN', { timeZone: 'UTC', hour12: false })} UTC`;
  const dateTime = /(?:z|[+-]\d\d:\d\d)$/i.test(value) ? value : `${value}Z`;
  return <time dateTime={dateTime}>{label}</time>;
}

function CertificateDetail({ certificate }: { certificate: CertificateMetadata }) {
  const fields = [
    ['证书 ID', certificate.id], ['主题', certificate.subject],
    ['状态', statusLabels[certificate.status] ?? certificate.status], ['序列号', certificate.serial_number],
    ['证书 SHA-256', certificate.certificate_sha256], ['信任域 ID', certificate.trust_domain_id],
    ['证书配置 ID', certificate.profile_id], ['订单 ID', certificate.order_id],
    ['租户 ID', certificate.tenant_id], ['组织 ID', certificate.organization_id]
  ];
  return (
    <dl className="private-ca-result inventory-detail">
      {fields.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value ?? '无'}</dd></div>)}
      <div><dt>生效时间</dt><dd><UtcTime value={certificate.not_before} /></dd></div>
      <div><dt>到期时间</dt><dd><UtcTime value={certificate.not_after} /></dd></div>
      <div><dt>创建时间</dt><dd><UtcTime value={certificate.created_at} /></dd></div>
      <div><dt>更新时间</dt><dd><UtcTime value={certificate.updated_at} /></dd></div>
    </dl>
  );
}

export function PrivateCaCertificateInventory({ token, onSessionExpired }: {
  token: string;
  onSessionExpired: () => void;
}) {
  const inventory = useCertificateInventory(token, onSessionExpired);
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const lastOpened = useRef('');
  const returnButton = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (inventory.detail) detailHeading.current?.focus();
    else if (lastOpened.current) returnButton.current?.focus();
  }, [inventory.detail]);

  function search(event: FormEvent) {
    event.preventDefault();
    void inventory.search();
  }

  return (
    <section className="panel private-ca-panel certificate-inventory" aria-labelledby="certificate-inventory-heading"
      aria-busy={inventory.busy}>
      <h2 id="certificate-inventory-heading">证书库存</h2>
      <p className="private-ca-help">查询证书公开元数据。时间以 UTC 显示。</p>
      {inventory.error && <p className="private-ca-error" role="alert">{inventory.error}</p>}
      {inventory.busy && <p role="status">正在读取证书...</p>}
      {inventory.failed && (
        <button type="button" className="secondary" disabled={inventory.busy} onClick={() => void inventory.retry()}>
          {'query' in inventory.failed ? '重试查询' : '重试详情'}
        </button>
      )}
      {inventory.detail ? (
        <>
          <h3 ref={detailHeading} tabIndex={-1}>证书详情</h3>
          <CertificateDetail certificate={inventory.detail} />
          <button type="button" className="secondary" disabled={inventory.busy} onClick={inventory.back}>返回列表</button>
        </>
      ) : (
        <>
          <form className="private-ca-form" onSubmit={search}>
            <label htmlFor="inventory-status">证书状态</label>
            <select id="inventory-status" value={inventory.filters.status} disabled={inventory.busy}
              onChange={(event) => inventory.changeFilter('status', event.target.value)}>
              <option value="">全部状态</option>
              {Object.entries(statusLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
            <label htmlFor="inventory-domain">信任域筛选 ID</label>
            <input id="inventory-domain" value={inventory.filters.domain} maxLength={255} autoCapitalize="none"
              spellCheck={false} disabled={inventory.busy}
              onChange={(event) => inventory.changeFilter('domain', event.target.value)} />
            <label htmlFor="inventory-limit">每页数量</label>
            <select id="inventory-limit" value={inventory.filters.limit} disabled={inventory.busy}
              onChange={(event) => inventory.changeFilter('limit', event.target.value)}>
              {['10', '20', '50', '100'].map((limit) => <option key={limit} value={limit}>{limit}</option>)}
            </select>
            <button type="submit" disabled={inventory.busy}>查询证书</button>
          </form>
          {inventory.page && (
            <>
              {inventory.dirty && <p role="status">当前显示上次查询结果。请查询以应用新的筛选条件。</p>}
              {inventory.page.items.length ? (
                <div className="inventory-table" role="region" aria-label="证书列表" tabIndex={0}>
                  <table>
                    <thead><tr>
                      <th scope="col">主题</th><th scope="col">状态</th><th scope="col">到期时间</th><th scope="col">操作</th>
                    </tr></thead>
                    <tbody>{inventory.page.items.map((certificate) => (
                      <tr key={certificate.id}>
                        <th scope="row">{certificate.subject}</th>
                        <td>{statusLabels[certificate.status] ?? certificate.status}</td>
                        <td><UtcTime value={certificate.not_after} /></td>
                        <td><button type="button" className="secondary"
                          ref={lastOpened.current === certificate.id ? returnButton : undefined}
                          disabled={inventory.busy || inventory.dirty}
                          onClick={() => { lastOpened.current = certificate.id; void inventory.open(certificate.id); }}>
                          查看证书 {certificate.id}
                        </button></td>
                      </tr>
                    ))}</tbody>
                  </table>
                </div>
              ) : <p>没有符合条件的证书。</p>}
              <nav className="private-ca-actions" aria-label="证书库存分页">
                <button type="button" className="secondary" disabled={inventory.busy || inventory.dirty || inventory.pageNumber <= 1}
                  onClick={() => void inventory.previous()}>上一页</button>
                <span>第 {inventory.pageNumber} 页</span>
                <button type="button" className="secondary" disabled={inventory.busy || inventory.dirty || !inventory.page.next_cursor}
                  onClick={() => void inventory.next()}>下一页</button>
              </nav>
            </>
          )}
        </>
      )}
    </section>
  );
}
