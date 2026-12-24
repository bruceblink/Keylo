import { useState } from 'react';

export type PrivateCaRecord = {
  id: string;
  name?: string;
  status?: string;
  serial_number?: string;
};

type PrivateCaMethod = 'GET' | 'POST';
type ApiErrorBody = { error?: unknown };
type Requester = <T>(
  action: string,
  method: PrivateCaMethod,
  path: string,
  body?: unknown
) => Promise<T | null>;

function newIdempotencyKey(prefix: string): string {
  try {
    const id = globalThis.crypto?.randomUUID?.();
    return id ? `${prefix}-${id}` : '';
  } catch {
    return '';
  }
}

function responseError(status: number, body: ApiErrorBody | null): string {
  const code = typeof body?.error === 'string' ? body.error : '';
  if (status === 401) return '登录会话已失效，请重新登录。';
  if (status === 403) {
    if (code === 'mfa_required' || code === 'mfa_enrollment_required') {
      return '近期 TOTP 验证已过期。请重新登录并验证 TOTP。';
    }
    return '服务器拒绝了此操作。当前账号需为有效内部员工、具备平台管理员权限，且近期因子仍有效。';
  }
  if (status === 404) return '未找到此记录，或记录当前不可用。';
  if (status === 409) return '请求与现有记录冲突。请检查资源名称和幂等键。';
  if (status === 400) {
    const messages: Record<string, string> = {
      private_ca_trust_domain_not_active: '信任域不存在或已停用。',
      private_ca_profile_not_active: '证书配置尚未启用。',
      private_ca_enrollment_not_eligible: '证书申请不满足当前签发条件。',
      private_ca_order_not_issuable: '证书订单当前不能记录签发结果。'
    };
    return messages[code] ?? '请求数据无效。请检查必填项和关联 ID。';
  }
  if (status >= 500) return '服务暂时无法处理请求，请稍后重试。';
  return `Private CA 请求失败（HTTP ${status}）。`;
}

function usePrivateCaApi(token: string, onSessionExpired: () => void) {
  const [busy, setBusy] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [accessDenied, setAccessDenied] = useState(false);

  async function request<T>(
    action: string,
    method: PrivateCaMethod,
    path: string,
    body?: unknown
  ): Promise<T | null> {
    setBusy(action);
    setNotice('');
    setError('');
    try {
      const response = await fetch(path, {
        method,
        headers: {
          Authorization: `Bearer ${token}`,
          ...(body === undefined ? {} : { 'Content-Type': 'application/json' })
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) })
      });
      const result = await response.json().catch(() => null) as ApiErrorBody | null;
      if (!response.ok) {
        setError(responseError(response.status, result));
        if (response.status === 401) onSessionExpired();
        if (response.status === 403) setAccessDenied(true);
        return null;
      }
      setNotice(`${action}成功。`);
      return result as T;
    } catch {
      setError('连接服务失败，请检查连接后重试。');
      return null;
    } finally {
      setBusy('');
    }
  }

  return { busy, notice, error, accessDenied, request };
}

function usePrivateCaConfiguration(request: Requester) {
  const [trustDomainName, setTrustDomainName] = useState('');
  const [organizationId, setOrganizationId] = useState('');
  const [trustDomainId, setTrustDomainId] = useState('');
  const [trustDomain, setTrustDomain] = useState<PrivateCaRecord | null>(null);
  const [profileName, setProfileName] = useState('');
  const [profileType, setProfileType] = useState('machine');
  const [profileId, setProfileId] = useState('');
  const [profile, setProfile] = useState<PrivateCaRecord | null>(null);
  const [issuerName, setIssuerName] = useState('');
  const [issuerType, setIssuerType] = useState('synthetic');
  const [issuerEndpoint, setIssuerEndpoint] = useState('');
  const [issuerId, setIssuerId] = useState('');
  const [issuer, setIssuer] = useState<PrivateCaRecord | null>(null);

  async function createTrustDomain() {
    const body: Record<string, string> = { name: trustDomainName.trim() };
    if (organizationId.trim()) body.organization_id = organizationId.trim();
    const result = await request<PrivateCaRecord>(
      '创建信任域', 'POST', '/v1/admin/private-ca/trust-domains', body
    );
    if (result) {
      setTrustDomain(result);
      setTrustDomainId(result.id);
    }
  }

  async function readTrustDomain() {
    const id = trustDomainId.trim();
    if (!id) return;
    const result = await request<PrivateCaRecord>(
      '读取信任域', 'GET', `/v1/admin/private-ca/trust-domains/${encodeURIComponent(id)}`
    );
    if (result) setTrustDomain(result);
  }

  async function createProfile() {
    const result = await request<PrivateCaRecord>(
      '创建证书配置', 'POST', '/v1/admin/private-ca/profiles', {
        trust_domain_id: trustDomainId.trim(),
        name: profileName.trim(),
        version: 1,
        profile_type: profileType
      }
    );
    if (result) {
      setProfile(result);
      setProfileId(result.id);
    }
  }

  async function readProfile() {
    const id = profileId.trim();
    if (!id) return;
    const result = await request<PrivateCaRecord>(
      '读取证书配置', 'GET', `/v1/admin/private-ca/profiles/${encodeURIComponent(id)}`
    );
    if (result) setProfile(result);
  }

  async function activateProfile() {
    const id = profileId.trim();
    if (!id) return;
    const result = await request<PrivateCaRecord>(
      '启用证书配置', 'POST', `/v1/admin/private-ca/profiles/${encodeURIComponent(id)}/activate`
    );
    if (result) setProfile(result);
  }

  async function createIssuer() {
    const body: Record<string, string> = {
      trust_domain_id: trustDomainId.trim(),
      name: issuerName.trim(),
      provider_type: issuerType.trim()
    };
    if (issuerEndpoint.trim()) body.endpoint = issuerEndpoint.trim();
    const result = await request<PrivateCaRecord>(
      '登记签发方', 'POST', '/v1/admin/private-ca/issuers', body
    );
    if (result) {
      setIssuer(result);
      setIssuerId(result.id);
    }
  }

  async function readIssuer() {
    const id = issuerId.trim();
    if (!id) return;
    const result = await request<PrivateCaRecord>(
      '读取签发方', 'GET', `/v1/admin/private-ca/issuers/${encodeURIComponent(id)}`
    );
    if (result) setIssuer(result);
  }

  return {
    trustDomainName, setTrustDomainName, organizationId, setOrganizationId,
    trustDomainId, setTrustDomainId, trustDomain, createTrustDomain, readTrustDomain,
    profileName, setProfileName, profileType, setProfileType,
    profileId, setProfileId, profile, createProfile, readProfile, activateProfile,
    issuerName, setIssuerName, issuerType, setIssuerType, issuerEndpoint, setIssuerEndpoint,
    issuerId, setIssuerId, issuer, createIssuer, readIssuer
  };
}

function usePrivateCaIssuance(request: Requester, configuration: ReturnType<typeof usePrivateCaConfiguration>) {
  const [subject, setSubject] = useState('');
  const [enrollmentKey, setEnrollmentKey] = useState(() => newIdempotencyKey('enrollment'));
  const [enrollmentId, setEnrollmentId] = useState('');
  const [enrollment, setEnrollment] = useState<PrivateCaRecord | null>(null);
  const [requestDigest, setRequestDigest] = useState('');
  const [orderKey, setOrderKey] = useState(() => newIdempotencyKey('order'));
  const [orderId, setOrderId] = useState('');
  const [order, setOrder] = useState<PrivateCaRecord | null>(null);
  const [serialNumber, setSerialNumber] = useState('');
  const [certificateDigest, setCertificateDigest] = useState('');
  const [notBefore, setNotBefore] = useState(() => new Date().toISOString());
  const [notAfter, setNotAfter] = useState(() => new Date(Date.now() + 60 * 60 * 1000).toISOString());
  const [certificateId, setCertificateId] = useState('');
  const [revokeReason, setRevokeReason] = useState('keyCompromise');
  const [certificate, setCertificate] = useState<PrivateCaRecord | null>(null);

  async function createEnrollment() {
    const result = await request<PrivateCaRecord>(
      '创建证书申请', 'POST', '/v1/admin/private-ca/enrollments', {
        trust_domain_id: configuration.trustDomainId.trim(),
        profile_id: configuration.profileId.trim(),
        issuer_provider_id: configuration.issuerId.trim(),
        subject: subject.trim(),
        idempotency_key: enrollmentKey.trim()
      }
    );
    if (result) {
      setEnrollment(result);
      setEnrollmentId(result.id);
    }
  }

  async function readEnrollment() {
    const id = enrollmentId.trim();
    if (!id) return;
    const result = await request<PrivateCaRecord>(
      '读取证书申请', 'GET', `/v1/admin/private-ca/enrollments/${encodeURIComponent(id)}`
    );
    if (result) setEnrollment(result);
  }

  async function createOrder() {
    const result = await request<PrivateCaRecord>(
      '创建证书订单', 'POST', '/v1/admin/private-ca/orders', {
        enrollment_id: enrollmentId.trim(),
        request_digest: requestDigest.trim(),
        idempotency_key: orderKey.trim()
      }
    );
    if (result) {
      setOrder(result);
      setOrderId(result.id);
    }
  }

  async function readOrder() {
    const id = orderId.trim();
    if (!id) return;
    const result = await request<PrivateCaRecord>(
      '读取证书订单', 'GET', `/v1/admin/private-ca/orders/${encodeURIComponent(id)}`
    );
    if (result) setOrder(result);
  }

  async function recordCertificate() {
    const result = await request<PrivateCaRecord>(
      '记录签发证书', 'POST', '/v1/admin/private-ca/certificates', {
        order_id: orderId.trim(),
        serial_number: serialNumber.trim(),
        certificate_sha256: certificateDigest.trim(),
        subject: subject.trim(),
        not_before: notBefore.trim(),
        not_after: notAfter.trim()
      }
    );
    if (result) {
      setCertificate(result);
      setCertificateId(result.id);
    }
  }

  async function readCertificate() {
    const id = certificateId.trim();
    if (!id) return;
    const result = await request<PrivateCaRecord>(
      '读取签发证书', 'GET', `/v1/admin/private-ca/certificates/${encodeURIComponent(id)}`
    );
    if (result) setCertificate(result);
  }

  async function revokeCertificate() {
    const id = certificateId.trim();
    if (!id) return;
    const result = await request<PrivateCaRecord>(
      '撤销证书', 'POST', `/v1/admin/private-ca/certificates/${encodeURIComponent(id)}/revoke`,
      { reason: revokeReason.trim() }
    );
    if (result) await readCertificate();
  }

  return {
    subject, setSubject, enrollmentKey, setEnrollmentKey, enrollmentId, setEnrollmentId,
    enrollment, createEnrollment, readEnrollment, requestDigest, setRequestDigest,
    orderKey, setOrderKey, orderId, setOrderId, order, createOrder, readOrder,
    serialNumber, setSerialNumber, certificateDigest, setCertificateDigest,
    notBefore, setNotBefore, notAfter, setNotAfter, certificateId, setCertificateId,
    revokeReason, setRevokeReason, certificate, createCertificate: recordCertificate,
    readCertificate, revokeCertificate
  };
}

export function usePrivateCaWorkflow(token: string, onSessionExpired: () => void) {
  const api = usePrivateCaApi(token, onSessionExpired);
  const configuration = usePrivateCaConfiguration(api.request);
  const issuance = usePrivateCaIssuance(api.request, configuration);
  return { ...api, ...configuration, ...issuance };
}

export type PrivateCaWorkflowState = ReturnType<typeof usePrivateCaWorkflow>;
