import { createHash } from 'node:crypto';
import { expect, type APIRequestContext, type Page } from '@playwright/test';

type Seed = { domainId: string; profileId: string; suffix: string; token: string };
const base = '/v1/admin/private-ca';

async function post(request: APIRequestContext, path: string, token: string, data: unknown) {
  const response = await request.post(`${base}/${path}`, {
    headers: { Authorization: `Bearer ${token}` }, data
  });
  expect(response.ok(), `create ${path}`).toBe(true);
  return await response.json() as { id: string };
}

// Create public metadata in the isolated service. No certificate or private key is generated.
export async function exerciseCertificateInventory(
  page: Page, request: APIRequestContext, seed: Seed, stage: (value: string) => void
) {
  const { domainId, profileId, suffix, token } = seed;
  stage('inventory_seed');
  const issuer = await post(request, 'issuers', token, {
    trust_domain_id: domainId, name: `inventory-${suffix}`, provider_type: 'synthetic'
  });
  const certificates: Array<{ id: string; subject: string; serial: string }> = [];
  for (let index = 0; index < 11; index++) {
    const subject = `inventory-${index}-${suffix}`;
    const serial = `inventory-serial-${index}-${suffix}`;
    const enrollment = await post(request, 'enrollments', token, {
      trust_domain_id: domainId, profile_id: profileId, issuer_provider_id: issuer.id,
      subject, idempotency_key: `inventory-enrollment-${index}-${suffix}`
    });
    const order = await post(request, 'orders', token, {
      enrollment_id: enrollment.id, request_digest: '22'.repeat(32),
      idempotency_key: `inventory-order-${index}-${suffix}`
    });
    const now = Date.now();
    const certificate = await post(request, 'certificates', token, {
      order_id: order.id, serial_number: serial, subject,
      certificate_sha256: createHash('sha256').update(subject).digest('hex'),
      not_before: new Date(now - 60000).toISOString(), not_after: new Date(now + 86400000).toISOString()
    });
    certificates.push({ id: certificate.id, subject, serial });
  }
  const panel = page.getByRole('region', { name: '证书库存' });
  const query = async () => {
    const response = page.waitForResponse((r) =>
      new URL(r.url()).pathname === `${base}/certificates` && r.request().method() === 'GET'
    );
    await panel.getByRole('button', { name: '查询证书' }).click();
    expect((await response).status()).toBe(200);
  };
  stage('inventory_search');
  await panel.getByLabel('证书状态').selectOption('issued');
  await panel.getByLabel('信任域筛选 ID').fill(domainId);
  await panel.getByLabel('每页数量').selectOption('10');
  await query();
  await expect(panel.getByRole('row', { name: new RegExp(certificates[10].subject) })).toBeVisible();
  await expect(panel.getByRole('row', { name: new RegExp(certificates[9].subject) })).toBeVisible();
  stage('inventory_next_page');
  const next = page.waitForResponse((r) =>
    new URL(r.url()).pathname === `${base}/certificates` && new URL(r.url()).searchParams.has('after_id')
  );
  await panel.getByRole('button', { name: '下一页' }).click();
  expect((await next).status()).toBe(200);
  await expect(panel.getByText(certificates[0].subject)).toBeVisible();
  stage('inventory_detail');
  const detail = page.waitForResponse((r) =>
    new URL(r.url()).pathname === `${base}/certificates/${certificates[0].id}`
  );
  await panel.getByRole('button', { name: `查看证书 ${certificates[0].id}` }).click();
  expect((await detail).status()).toBe(200);
  await expect(panel.getByText(certificates[0].serial)).toBeVisible();
  await expect(panel.locator('time')).toHaveCount(4);
  stage('inventory_return');
  await panel.getByRole('button', { name: '返回列表' }).click();
  await expect(panel.getByText('第 2 页')).toBeVisible();
  await expect(panel.getByLabel('信任域筛选 ID')).toHaveValue(domainId);
  await panel.getByRole('button', { name: '上一页' }).click();
  await expect(panel.getByText('第 1 页')).toBeVisible();
  stage('inventory_revoked');
  await post(request, `certificates/${certificates[0].id}/revoke`, token, { reason: 'keyCompromise' });
  stage('inventory_revoked_filter');
  await panel.getByLabel('证书状态').selectOption('revoked');
  await query();
  const revoked = panel.getByRole('row', { name: new RegExp(certificates[0].subject) });
  await expect(revoked).toBeVisible();
  await expect(revoked.getByText('已撤销')).toBeVisible();
  stage('inventory_empty');
  await panel.getByLabel('信任域筛选 ID').fill(`missing-${suffix}`);
  await query();
  await expect(panel.getByText('没有符合条件的证书。')).toBeVisible();
  expect((await request.get(`${base}/certificates`)).status()).toBe(401);
}
