import { createServer, type Server } from 'node:http';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { expect, test, type APIRequestContext, type Page } from '@playwright/test';

const baseURL = new URL(process.env.KEYLO_REAL_BASE_URL!).origin;

async function sensitiveFlow(action: (setStage: (stage: string) => void) => Promise<void>) {
  let currentStage = 'initialization';
  try {
    await action((stage) => { currentStage = stage; });
  } catch {
    throw new Error(`Real-service check failed: OIDC consent callback at ${currentStage}. Sensitive diagnostics suppressed.`);
  }
}

async function post(api: APIRequestContext, route: string, data?: unknown, bearer?: string) {
  const response = await api.post(route, {
    data,
    headers: bearer ? { Authorization: `Bearer ${bearer}` } : undefined,
    timeout: 10_000
  });
  if (!response.ok()) throw new Error('Unexpected API status');
  return response.json();
}

function watchRuntime(page: Page, errors: boolean[]) {
  page.on('pageerror', () => errors.push(true));
  page.on('console', (message) => {
    if (message.type() === 'error' || message.type() === 'warning') errors.push(true);
  });
}

function authorizationParams(clientID: string, redirectURI: string, state: string) {
  const codeVerifier = randomBytes(32).toString('base64url');
  return {
    codeVerifier,
    query: new URLSearchParams({
      response_type: 'code',
      client_id: clientID,
      redirect_uri: redirectURI,
      scope: 'openid profile',
      state,
      nonce: `nonce-${state}`,
      code_challenge: createHash('sha256').update(codeVerifier).digest('base64url'),
      code_challenge_method: 'S256'
    })
  };
}

async function waitForCallback(page: Page, callbackOrigin: string) {
  await page.waitForURL((url) => url.origin === callbackOrigin && url.pathname === '/oidc/callback');
  await expect(page.getByText('Callback received')).toBeVisible();
  return new URL(page.url());
}

test('OIDC consent reaches the registered callback and preserves denial and code replay checks', async ({ page, request, context }) => {
  let callbackServer: Server | undefined;
  try {
    await sensitiveFlow(async (setStage) => {
      const callbacks: Array<{ path: string }> = [];
      let callbackOrigin = '';
      setStage('start_isolated_loopback_callback');
      callbackServer = createServer((incoming, outgoing) => {
        const callback = new URL(incoming.url ?? '/', callbackOrigin);
        callbacks.push({ path: callback.pathname });
        const status = callback.pathname === '/oidc/callback' ? 200 : 404;
        outgoing.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
        outgoing.end(status === 200
          ? '<!doctype html><html><body><p>Callback received</p></body></html>'
          : '<!doctype html><html><body><p>Not found</p></body></html>');
      });
      await new Promise<void>((resolve, reject) => {
        callbackServer?.once('error', reject);
        callbackServer?.listen(0, '127.0.0.1', resolve);
      });
      const address = callbackServer.address();
      if (!address || typeof address === 'string') throw new Error('Loopback callback did not bind');
      callbackOrigin = `http://127.0.0.1:${address.port}`;
      const redirectURI = `${callbackOrigin}/oidc/callback`;

      setStage('create_registered_oidc_client');
      const admin = await post(request, '/v1/admin/token', {
        client_id: process.env.KEYLO_REAL_ADMIN_ID,
        client_secret: process.env.KEYLO_REAL_ADMIN_SECRET
      });
      const clientID = `consent-${randomUUID()}`;
      await post(request, '/v1/admin/oidc/clients', {
        client_id: clientID,
        name: 'Real OIDC Consent Regression',
        client_type: 'public',
        redirect_uris: [redirectURI],
        scopes: ['openid', 'profile'],
        grant_types: ['authorization_code']
      }, admin.access_token);

      setStage('register_synthetic_user');
      const username = `oidc-consent-${randomUUID()}`;
      const password = `Consent#${randomBytes(18).toString('hex')}aA1`;
      await post(request, '/v1/auth/register', {
        username,
        email: `${username}@example.test`,
        password
      });

      const errors: boolean[] = [];
      watchRuntime(page, errors);
      const approved = authorizationParams(clientID, redirectURI, 'approved-state');
      setStage('open_authorization_login');
      await page.goto(`/v1/oidc/authorize?${approved.query}`);
      await expect(page.getByRole('heading', { name: 'Sign in to authorize Real OIDC Consent Regression' })).toBeVisible();
      await page.getByLabel('Username').fill(username);
      await page.getByLabel('Password').fill(password);
      const loginResponse = page.waitForResponse((response) =>
        response.url() === `${baseURL}/v1/oidc/login` && response.request().method() === 'POST'
      );
      await page.getByRole('button', { name: 'Sign in' }).click();
      expect((await loginResponse).status()).toBe(200);
      await expect(page.getByRole('heading', { name: 'Authorize Real OIDC Consent Regression' })).toBeVisible();
      expect((await context.cookies()).some((cookie) => cookie.name === 'keylo_oidc_session')).toBe(true);

      setStage('approve_and_reach_registered_callback');
      await page.getByRole('button', { name: 'Approve' }).click();
      const approvedCallback = await waitForCallback(page, callbackOrigin);
      expect(approvedCallback.searchParams.get('code')).toBeTruthy();
      expect(approvedCallback.searchParams.get('state')).toBe('approved-state');
      expect(approvedCallback.searchParams.get('iss')).toBe(baseURL);
      expect(callbacks).toHaveLength(1);
      expect(callbacks[0].path).toBe('/oidc/callback');

      setStage('exchange_authorization_code');
      const code = approvedCallback.searchParams.get('code')!;
      const tokenRequest = {
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectURI,
        client_id: clientID,
        code_verifier: approved.codeVerifier
      };
      const tokenResponse = await request.post('/v1/oidc/token', { form: tokenRequest, timeout: 10_000 });
      expect(tokenResponse.status()).toBe(200);
      const tokenBody = await tokenResponse.json();
      expect(typeof tokenBody.access_token).toBe('string');
      const idTokenParts = String(tokenBody.id_token).split('.');
      expect(idTokenParts).toHaveLength(3);
      const idTokenClaims = JSON.parse(Buffer.from(idTokenParts[1], 'base64url').toString('utf8')) as { nonce?: string };
      expect(idTokenClaims.nonce).toBe('nonce-approved-state');

      setStage('reject_authorization_code_replay');
      const replayResponse = await request.post('/v1/oidc/token', { form: tokenRequest, timeout: 10_000 });
      expect(replayResponse.status()).toBe(400);
      expect((await replayResponse.json()).error).toBe('invalid_grant');

      setStage('deny_and_reach_registered_callback');
      const denied = authorizationParams(clientID, redirectURI, 'denied-state');
      await page.goto(`/v1/oidc/authorize?${denied.query}`);
      await expect(page.getByRole('heading', { name: 'Authorize Real OIDC Consent Regression' })).toBeVisible();
      await page.getByRole('button', { name: 'Deny' }).click();
      const deniedCallback = await waitForCallback(page, callbackOrigin);
      expect(deniedCallback.searchParams.get('code')).toBeNull();
      expect(deniedCallback.searchParams.get('error')).toBe('access_denied');
      expect(deniedCallback.searchParams.get('state')).toBe('denied-state');
      expect(deniedCallback.searchParams.get('iss')).toBe(baseURL);
      expect(callbacks).toHaveLength(2);
      expect(errors).toEqual([]);
    });
  } finally {
    if (callbackServer?.listening) {
      await new Promise<void>((resolve) => callbackServer?.close(() => resolve()));
    }
  }
});
