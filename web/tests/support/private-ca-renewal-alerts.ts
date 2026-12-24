import { createHash } from 'node:crypto';
import { expect, type APIRequestContext, type Page } from '@playwright/test';

type Seed = { domainId: string; profileId: string; suffix: string; token: string };

async function createRecord(request: APIRequestContext, path: string, token: string, data: unknown) {
  const response = await request.post(`/v1/admin/private-ca/${path}`, {
    headers: { Authorization: `Bearer ${token}` }, data
  });
  expect(response.ok(), `create ${path}`).toBe(true);
  return await response.json() as { id: string };
}

// These records contain synthetic public metadata. The test does not sign certificates.
export async function exerciseRenewalAlerts(page: Page, request: APIRequestContext, seed: Seed) {
  const { domainId, profileId, suffix, token } = seed;
  const issuer = await createRecord(request, 'issuers', token, {
    trust_domain_id: domainId, name: `alerts-${suffix}`, provider_type: 'synthetic'
  });
  const subjects: string[] = [];
  let expiringCertificateId = '';
  for (const [label, end] of [['expired', -3600000], ['expiring', 3600000]] as const) {
    const subject = `alert-${label}-${suffix}`;
    subjects.push(subject);
    const enrollment = await createRecord(request, 'enrollments', token, {
      trust_domain_id: domainId, profile_id: profileId, issuer_provider_id: issuer.id,
      subject, idempotency_key: `alert-enrollment-${label}-${suffix}`
    });
    const order = await createRecord(request, 'orders', token, {
      enrollment_id: enrollment.id, request_digest: '11'.repeat(32),
      idempotency_key: `alert-order-${label}-${suffix}`
    });
    const now = Date.now();
    const certificate = await createRecord(request, 'certificates', token, {
      order_id: order.id, serial_number: `alert-${label}-${suffix}`,
      certificate_sha256: createHash('sha256').update(subject).digest('hex'), subject,
      not_before: new Date(now - 86400000).toISOString(), not_after: new Date(now + end).toISOString()
    });
    if (label === 'expiring') expiringCertificateId = certificate.id;
  }
  const panel = page.getByRole('region', { name: '证书续期告警' });
  await panel.getByRole('button', { name: '查询续期告警' }).click();
  for (const subject of subjects) await expect(panel.getByRole('heading', { name: subject })).toBeVisible();
  await expect(panel.getByText('已过期').first()).toBeVisible();
  await expect(panel.getByText('即将到期').first()).toBeVisible();
  for (const subject of subjects) {
    const card = panel.getByRole('listitem').filter({ has: page.getByRole('heading', { name: subject, exact: true }) });
    await expect(card.getByRole('button', { name: '查询恢复结果' })).toHaveCount(0);
  }

  const unauthenticated = await request.get('/v1/admin/private-ca/renewals/alerts');
  expect(unauthenticated.status()).toBe(401);
  const missing = await request.post(`/v1/admin/private-ca/renewals/missing-${suffix}/recover`, {
    headers: { Authorization: `Bearer ${token}` }, data: { request_id: crypto.randomUUID() }
  });
  expect(missing.status()).toBe(409);
  return { certificateId: expiringCertificateId, subject: subjects[1] };
}
