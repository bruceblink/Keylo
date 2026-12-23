import {
  type FormEvent,
  type ReactNode
} from 'react';
import {
  type PrivateCaRecord,
  type PrivateCaWorkflowState,
  usePrivateCaWorkflow
} from './private-ca-workflow-state';

function ResourceResult({ title, record }: { title: string; record: PrivateCaRecord | null }) {
  if (!record) return null;
  return (
    <dl className="private-ca-result" aria-label={`${title}结果`}>
      <div><dt>ID</dt><dd><code>{record.id}</code></dd></div>
      {record.name ? <div><dt>名称</dt><dd>{record.name}</dd></div> : null}
      {record.status ? <div><dt>状态</dt><dd>{record.status}</dd></div> : null}
      {record.serial_number ? <div><dt>证书序列号</dt><dd><code>{record.serial_number}</code></dd></div> : null}
    </dl>
  );
}

function PkiPanel({
  title,
  id,
  children
}: {
  title: string;
  id: string;
  children: ReactNode;
}) {
  return (
    <section className="panel private-ca-panel" aria-labelledby={id}>
      <h2 id={id}>{title}</h2>
      {children}
    </section>
  );
}

function TrustDomainPanel({ flow, disabled }: PanelProps) {
  return (
    <PkiPanel title="信任域" id="private-ca-domain-heading">
      <form className="private-ca-form" onSubmit={(event) => submit(event, flow.createTrustDomain)}>
        <label htmlFor="private-ca-domain-name">名称</label>
        <input id="private-ca-domain-name" required value={flow.trustDomainName} onChange={(event) => flow.setTrustDomainName(event.target.value)} disabled={disabled} />
        <label htmlFor="private-ca-organization-id">既有组织 ID（可选）</label>
        <input id="private-ca-organization-id" value={flow.organizationId} onChange={(event) => flow.setOrganizationId(event.target.value)} disabled={disabled} />
        <button type="submit" disabled={disabled}>创建信任域</button>
      </form>
      <label htmlFor="private-ca-domain-id">信任域 ID</label>
      <input id="private-ca-domain-id" value={flow.trustDomainId} onChange={(event) => flow.setTrustDomainId(event.target.value)} disabled={disabled} />
      <button type="button" className="secondary" onClick={() => void flow.readTrustDomain()} disabled={disabled || !flow.trustDomainId.trim()}>
        读取信任域
      </button>
      <ResourceResult title="信任域" record={flow.trustDomain} />
    </PkiPanel>
  );
}

function ProfilePanel({ flow, disabled }: PanelProps) {
  return (
    <PkiPanel title="证书配置" id="private-ca-profile-heading">
      <form className="private-ca-form" onSubmit={(event) => submit(event, flow.createProfile)}>
        <label htmlFor="private-ca-profile-name">名称</label>
        <input id="private-ca-profile-name" required value={flow.profileName} onChange={(event) => flow.setProfileName(event.target.value)} disabled={disabled} />
        <label htmlFor="private-ca-profile-type">类型</label>
        <select id="private-ca-profile-type" value={flow.profileType} onChange={(event) => flow.setProfileType(event.target.value)} disabled={disabled}>
          <option value="machine">机器</option>
          <option value="server">服务器</option>
        </select>
        <button type="submit" disabled={disabled || !flow.trustDomainId.trim()}>创建证书配置</button>
      </form>
      <label htmlFor="private-ca-profile-id">证书配置 ID</label>
      <input id="private-ca-profile-id" value={flow.profileId} onChange={(event) => flow.setProfileId(event.target.value)} disabled={disabled} />
      <div className="private-ca-actions">
        <button type="button" className="secondary" onClick={() => void flow.readProfile()} disabled={disabled || !flow.profileId.trim()}>读取配置</button>
        <button type="button" onClick={() => void flow.activateProfile()} disabled={disabled || !flow.profileId.trim()}>启用配置</button>
      </div>
      <ResourceResult title="证书配置" record={flow.profile} />
    </PkiPanel>
  );
}

function IssuerPanel({ flow, disabled }: PanelProps) {
  return (
    <PkiPanel title="签发方" id="private-ca-issuer-heading">
      <form className="private-ca-form" onSubmit={(event) => submit(event, flow.createIssuer)}>
        <label htmlFor="private-ca-issuer-name">名称</label>
        <input id="private-ca-issuer-name" required value={flow.issuerName} onChange={(event) => flow.setIssuerName(event.target.value)} disabled={disabled} />
        <label htmlFor="private-ca-issuer-type">类型</label>
        <input id="private-ca-issuer-type" required value={flow.issuerType} onChange={(event) => flow.setIssuerType(event.target.value)} disabled={disabled} />
        <label htmlFor="private-ca-issuer-endpoint">服务地址（可选）</label>
        <input id="private-ca-issuer-endpoint" type="url" value={flow.issuerEndpoint} onChange={(event) => flow.setIssuerEndpoint(event.target.value)} disabled={disabled} />
        <button type="submit" disabled={disabled || !flow.trustDomainId.trim()}>登记签发方</button>
      </form>
      <label htmlFor="private-ca-issuer-id">签发方 ID</label>
      <input id="private-ca-issuer-id" value={flow.issuerId} onChange={(event) => flow.setIssuerId(event.target.value)} disabled={disabled} />
      <button type="button" className="secondary" onClick={() => void flow.readIssuer()} disabled={disabled || !flow.issuerId.trim()}>
        读取签发方
      </button>
      <ResourceResult title="签发方" record={flow.issuer} />
    </PkiPanel>
  );
}

function EnrollmentPanel({ flow, disabled }: PanelProps) {
  return (
    <PkiPanel title="证书申请" id="private-ca-enrollment-heading">
      <form className="private-ca-form" onSubmit={(event) => submit(event, flow.createEnrollment)}>
        <label htmlFor="private-ca-subject">主题</label>
        <input id="private-ca-subject" required value={flow.subject} onChange={(event) => flow.setSubject(event.target.value)} disabled={disabled} />
        <label htmlFor="private-ca-enrollment-key">幂等键</label>
        <input id="private-ca-enrollment-key" required value={flow.enrollmentKey} onChange={(event) => flow.setEnrollmentKey(event.target.value)} disabled={disabled} />
        <button type="submit" disabled={disabled || !flow.trustDomainId.trim() || !flow.profileId.trim() || !flow.issuerId.trim()}>
          创建证书申请
        </button>
      </form>
      <label htmlFor="private-ca-enrollment-id">申请 ID</label>
      <input id="private-ca-enrollment-id" value={flow.enrollmentId} onChange={(event) => flow.setEnrollmentId(event.target.value)} disabled={disabled} />
      <button type="button" className="secondary" onClick={() => void flow.readEnrollment()} disabled={disabled || !flow.enrollmentId.trim()}>
        读取申请
      </button>
      <ResourceResult title="证书申请" record={flow.enrollment} />
    </PkiPanel>
  );
}

function OrderPanel({ flow, disabled }: PanelProps) {
  return (
    <PkiPanel title="证书订单" id="private-ca-order-heading">
      <form className="private-ca-form" onSubmit={(event) => submit(event, flow.createOrder)}>
        <label htmlFor="private-ca-request-digest">请求摘要（64 位十六进制）</label>
        <input id="private-ca-request-digest" required pattern="[a-fA-F0-9]{64}" value={flow.requestDigest} onChange={(event) => flow.setRequestDigest(event.target.value)} disabled={disabled} />
        <label htmlFor="private-ca-order-key">幂等键</label>
        <input id="private-ca-order-key" required value={flow.orderKey} onChange={(event) => flow.setOrderKey(event.target.value)} disabled={disabled} />
        <button type="submit" disabled={disabled || !flow.enrollmentId.trim()}>创建证书订单</button>
      </form>
      <label htmlFor="private-ca-order-id">订单 ID</label>
      <input id="private-ca-order-id" value={flow.orderId} onChange={(event) => flow.setOrderId(event.target.value)} disabled={disabled} />
      <button type="button" className="secondary" onClick={() => void flow.readOrder()} disabled={disabled || !flow.orderId.trim()}>
        读取订单
      </button>
      <ResourceResult title="证书订单" record={flow.order} />
    </PkiPanel>
  );
}

function CertificatePanel({ flow, disabled }: PanelProps) {
  return (
    <PkiPanel title="签发证书记录" id="private-ca-certificate-heading">
      <p className="private-ca-help">完成外部签发后，填写公开证书元数据。此表单不生成证书或私钥。</p>
      <form className="private-ca-form" onSubmit={(event) => submit(event, flow.createCertificate)}>
        <label htmlFor="private-ca-serial">序列号</label>
        <input id="private-ca-serial" required value={flow.serialNumber} onChange={(event) => flow.setSerialNumber(event.target.value)} disabled={disabled} />
        <label htmlFor="private-ca-certificate-digest">证书 SHA-256（64 位十六进制）</label>
        <input id="private-ca-certificate-digest" required pattern="[a-fA-F0-9]{64}" value={flow.certificateDigest} onChange={(event) => flow.setCertificateDigest(event.target.value)} disabled={disabled} />
        <label htmlFor="private-ca-valid-from">生效时间（RFC 3339）</label>
        <input id="private-ca-valid-from" required value={flow.notBefore} onChange={(event) => flow.setNotBefore(event.target.value)} disabled={disabled} />
        <label htmlFor="private-ca-valid-until">到期时间（RFC 3339）</label>
        <input id="private-ca-valid-until" required value={flow.notAfter} onChange={(event) => flow.setNotAfter(event.target.value)} disabled={disabled} />
        <button type="submit" disabled={disabled || !flow.orderId.trim() || !flow.subject.trim()}>
          记录签发证书
        </button>
      </form>
      <label htmlFor="private-ca-certificate-id">证书 ID</label>
      <input id="private-ca-certificate-id" value={flow.certificateId} onChange={(event) => flow.setCertificateId(event.target.value)} disabled={disabled} />
      <div className="private-ca-actions">
        <button type="button" className="secondary" onClick={() => void flow.readCertificate()} disabled={disabled || !flow.certificateId.trim()}>
          读取证书
        </button>
      </div>
      <form className="private-ca-form private-ca-revoke-form" onSubmit={(event) => submit(event, flow.revokeCertificate)}>
        <label htmlFor="private-ca-revoke-reason">撤销原因</label>
        <input id="private-ca-revoke-reason" required value={flow.revokeReason} onChange={(event) => flow.setRevokeReason(event.target.value)} disabled={disabled} />
        <button type="submit" className="secondary" disabled={disabled || !flow.certificateId.trim()}>
          撤销证书
        </button>
      </form>
      <ResourceResult title="签发证书" record={flow.certificate} />
    </PkiPanel>
  );
}

type PanelProps = { flow: PrivateCaWorkflowState; disabled: boolean };

function submit(event: FormEvent<HTMLFormElement>, action: () => Promise<void>) {
  event.preventDefault();
  void action();
}

export function PrivateCaWorkflow({
  token,
  onSessionExpired
}: {
  token: string;
  onSessionExpired: () => void;
}) {
  const flow = usePrivateCaWorkflow(token, onSessionExpired);
  const disabled = Boolean(flow.busy) || flow.accessDenied;

  return (
    <>
      {flow.notice ? <p className="private-ca-notice" role="status" aria-live="polite">{flow.notice}</p> : null}
      {flow.error ? <p className="private-ca-error" role="alert">{flow.error}</p> : null}
      {flow.accessDenied ? (
        <section className="panel private-ca-denied" aria-label="访问被拒绝">
          <h2>服务器拒绝 Private CA 访问</h2>
          <p>本次页面不再展示 Private CA 记录。请重新验证身份后再试。</p>
          <button type="button" onClick={onSessionExpired}>重新验证</button>
        </section>
      ) : (
        <div className="private-ca-workflow">
          <TrustDomainPanel flow={flow} disabled={disabled} />
          <ProfilePanel flow={flow} disabled={disabled} />
          <IssuerPanel flow={flow} disabled={disabled} />
          <EnrollmentPanel flow={flow} disabled={disabled} />
          <OrderPanel flow={flow} disabled={disabled} />
          <CertificatePanel flow={flow} disabled={disabled} />
        </div>
      )}
    </>
  );
}
