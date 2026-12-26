import { expect, type Page } from '@playwright/test';
import { pkiReaderFixture } from './pki-reader-fixture';

type RecoveryResponse = { data: { task: { id: string; status: string }; idempotent: boolean } };

/** Drop one real response after the server commits, then verify the UI retries it. */
export async function exerciseRecoveryRetry(page: Page, suffix: string) {
  await pkiReaderFixture('seed_recovery', { KEYLO_REAL_FIXTURE_SUFFIX: suffix });
  const panel = page.getByRole('region', { name: '证书续期告警' });
  await panel.getByRole('button', { name: '刷新告警' }).click();
  const card = panel.getByRole('listitem').filter({
    has: page.getByRole('heading', { name: `browser-recovery-${suffix}`, exact: true })
  });
  await expect(card).toBeVisible();
  const renewalTask = card.locator('dl > div').filter({ has: page.getByText('续期任务', { exact: true }) });
  const originalId = await renewalTask.locator('dd code').textContent();
  expect(originalId).toBeTruthy();
  const path = `/v1/admin/private-ca/renewals/${originalId}/recover`;
  const ids: string[] = [];
  let first: RecoveryResponse | undefined;
  await page.route(`**${path}`, async (route) => {
    ids.push((route.request().postDataJSON() as { request_id: string }).request_id);
    if (ids.length === 1) {
      const response = await route.fetch();
      expect(response.ok()).toBe(true);
      first = await response.json() as RecoveryResponse;
      await route.abort('failed');
    } else {
      await route.continue();
    }
  });
  await card.getByRole('button', { name: '查询恢复结果' }).click();
  await expect(panel.getByRole('alert')).toContainText('连接服务失败');
  expect(first?.data.idempotent).toBe(false);
  expect(first?.data.task.status).toBe('queued');
  const retryResponse = page.waitForResponse((response) => new URL(response.url()).pathname === path);
  await card.getByRole('button', { name: '重试恢复请求' }).click();
  const response = await retryResponse;
  expect(response.ok()).toBe(true);
  const retry = await response.json() as RecoveryResponse;
  expect(retry.data.idempotent).toBe(true);
  expect(retry.data.task.id).toBe(first?.data.task.id);
  expect(ids).toHaveLength(2);
  expect(ids[0]).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  expect(ids[1]).toBe(ids[0]);
  await expect(panel.getByRole('status')).toContainText(`恢复任务已入队。任务 ID ${retry.data.task.id}`);
  await pkiReaderFixture('assert_recovery', {
    KEYLO_REAL_FIXTURE_ORIGINAL_ID: originalId!, KEYLO_REAL_FIXTURE_REQUEST_ID: ids[0],
    KEYLO_REAL_FIXTURE_RECOVERY_ID: retry.data.task.id
  });
}
