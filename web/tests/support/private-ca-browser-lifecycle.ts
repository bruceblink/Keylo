import { expect, type Locator, type Page } from '@playwright/test';
import { createHash } from 'node:crypto';

type RecordResult = { id: string; status?: string; certificate_id?: string };
type Stage = (value: string) => void;

// Exercise the real metadata workflow. The test does not perform CA signing.
async function clickResponse(
  page: Page, panel: Locator, button: string, path: string, method: 'GET' | 'POST', status = 200
): Promise<RecordResult> {
  const responsePromise = page.waitForResponse((response) =>
    new URL(response.url()).pathname === path && response.request().method() === method
  );
  await panel.getByRole('button', { name: button, exact: true }).click();
  const response = await responsePromise;
  expect(response.status()).toBe(status);
  return await response.json() as RecordResult;
}

function panel(page: Page, name: string): Locator {
  return page.getByRole('region', { name, exact: true });
}

async function exerciseIssuer(page: Page, suffix: string, stage: Stage): Promise<string> {
  const issuer = panel(page, '签发方');
  const base = '/v1/admin/private-ca/issuers';
  stage('missing_issuer');
  await issuer.getByLabel('签发方 ID').fill(`missing-${suffix}`);
  await clickResponse(page, issuer, '读取签发方', `${base}/missing-${suffix}`, 'GET', 404);
  await expect(page.getByRole('alert')).toHaveText('未找到此记录，或记录当前不可用。');

  stage('register_issuer');
  await issuer.getByLabel('名称', { exact: true }).fill(`issuer-${suffix}`);
  const created = await clickResponse(page, issuer, '登记签发方', base, 'POST');
  await expect(issuer.getByLabel('签发方 ID')).toHaveValue(created.id);
  await expect(page.getByRole('alert')).toHaveCount(0);
  stage('read_issuer');
  expect((await clickResponse(page, issuer, '读取签发方', `${base}/${created.id}`, 'GET')).id).toBe(created.id);
  await expect(issuer.getByLabel('签发方结果')).toContainText(created.id);
  return created.id;
}

async function exerciseOrder(page: Page, suffix: string, stage: Stage): Promise<string> {
  const enrollment = panel(page, '证书申请');
  const enrollmentBase = '/v1/admin/private-ca/enrollments';
  stage('create_enrollment');
  await enrollment.getByLabel('主题').fill(`spiffe://keylo.test/workload/${suffix}`);
  const created = await clickResponse(page, enrollment, '创建证书申请', enrollmentBase, 'POST');
  await expect(enrollment.getByLabel('申请 ID')).toHaveValue(created.id);
  stage('read_enrollment');
  expect((await clickResponse(page, enrollment, '读取申请', `${enrollmentBase}/${created.id}`, 'GET')).id)
    .toBe(created.id);
  await expect(enrollment.getByLabel('证书申请结果')).toContainText(created.id);

  const order = panel(page, '证书订单');
  const orderBase = '/v1/admin/private-ca/orders';
  stage('create_order');
  await order.getByLabel('请求摘要（64 位十六进制）').fill('11'.repeat(32));
  const createdOrder = await clickResponse(page, order, '创建证书订单', orderBase, 'POST');
  await expect(order.getByLabel('订单 ID')).toHaveValue(createdOrder.id);
  stage('read_order');
  expect((await clickResponse(page, order, '读取订单', `${orderBase}/${createdOrder.id}`, 'GET')).id)
    .toBe(createdOrder.id);
  await expect(order.getByLabel('证书订单结果')).toContainText(createdOrder.id);
  return createdOrder.id;
}

async function exerciseCertificate(page: Page, suffix: string, stage: Stage): Promise<void> {
  const certificate = panel(page, '签发证书记录');
  const base = '/v1/admin/private-ca/certificates';
  // These values are synthetic public metadata. No CA signature is produced.
  stage('record_certificate_metadata');
  await certificate.getByLabel('序列号').fill(`serial-${suffix}`);
  await certificate.getByLabel('证书 SHA-256（64 位十六进制）')
    .fill(createHash('sha256').update(suffix).digest('hex'));
  const created = await clickResponse(page, certificate, '记录签发证书', base, 'POST');
  expect(created.status).toBe('issued');
  await expect(certificate.getByLabel('证书 ID')).toHaveValue(created.id);
  stage('read_certificate');
  expect((await clickResponse(page, certificate, '读取证书', `${base}/${created.id}`, 'GET')).status)
    .toBe('issued');
  await expect(certificate.getByLabel('签发证书结果')).toContainText('issued');

  stage('revoke_certificate');
  const revoked = await clickResponse(page, certificate, '撤销证书', `${base}/${created.id}/revoke`, 'POST');
  expect(revoked.certificate_id).toBe(created.id);
  await expect(certificate.getByLabel('签发证书结果')).toContainText('revoked');
  stage('read_revoked_certificate');
  expect((await clickResponse(page, certificate, '读取证书', `${base}/${created.id}`, 'GET')).status)
    .toBe('revoked');
}

/** Verify the actual browser forms, HTTP responses and persisted lifecycle state. */
export async function exercisePrivateCaLifecycle(page: Page, suffix: string, stage: Stage): Promise<void> {
  await exerciseIssuer(page, suffix, stage);
  await exerciseOrder(page, suffix, stage);
  await exerciseCertificate(page, suffix, stage);
}
