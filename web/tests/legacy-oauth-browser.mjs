// Explicit Linux browser acceptance, invoked by the isolated Rust DB test.
// No browser interception, manual Cookie injection, or TLS verification bypass.
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { chromium } from '@playwright/test';

const [directory, keyloOrigin, providerOrigin, providerName] = process.argv.slice(2);
assert.ok(directory && providerName, 'Missing private fixture arguments');
const keylo = new URL(keyloOrigin);
const provider = new URL(providerOrigin);
assert.ok(keylo.protocol === 'https:' && keylo.hostname === 'keylo-r15.test');
assert.ok(provider.protocol === 'https:' && provider.hostname === 'provider-r15.test');
assert.ok(keylo.port === provider.port);
const callbackPath = '/v1/auth/oauth/callback/' + providerName;
const loginUrl = keylo.origin + '/v1/auth/oauth/login/' + providerName;
const home = path.join(directory, 'browser-home');
const dataHome = path.join(home, '.local', 'share');
const configHome = path.join(home, '.config');
for (const location of [home, dataHome, configHome]) {
  mkdirSync(location, { recursive: true, mode: 0o700 });
}
const browserEnv = {
  ...process.env, HOME: home, XDG_DATA_HOME: dataHome, XDG_CONFIG_HOME: configHome,
};
const launchOptions = {
  headless: true,
  env: browserEnv,
  args: [
    '--no-proxy-server',
    '--host-resolver-rules=MAP keylo-r15.test 127.0.0.1, MAP provider-r15.test 127.0.0.1',
  ],
};
const contextOptions = { ignoreHTTPSErrors: false };
function certutil(args) {
  const result = spawnSync('certutil', args, {
    env: browserEnv, timeout: 10000, stdio: ['ignore', 'ignore', 'pipe'],
  });
  assert.ok(result.status === 0, 'Private NSS certificate database operation failed: ' + args[0] + ' (' + (result.error?.code ?? result.status) + ') ' + String(result.stderr ?? '').trim().slice(0, 250));
}

// Prove this fresh browser profile does not already trust the fixture.
const untrusted = await chromium.launch(launchOptions);
try {
  const context = await untrusted.newContext(contextOptions);
  const page = await context.newPage();
  await assert.rejects(
    () => page.goto(provider.origin + '/', { timeout: 10000 }),
    /ERR_CERT_AUTHORITY_INVALID/,
  );
  await context.close();
} finally {
  await untrusted.close();
}

// Chromium Linux releases use one of these per-user NSS locations. Neither
// location is the real user's home; both are removed with the fixture.
const passwordFile = path.join(home, 'empty-nss-password');
writeFileSync(passwordFile, '\n', { mode: 0o600 });
for (const nss of [path.join(home, '.pki', 'nssdb'), path.join(dataHome, 'pki', 'nssdb')]) {
  mkdirSync(nss, { recursive: true, mode: 0o700 });
  // Chromium may initialize a fresh database during the untrusted run.
  // Reuse that empty database rather than prompting to reset its password.
  if (!existsSync(path.join(nss, 'cert9.db'))) {
    certutil(['-N', '--empty-password', '-d', 'sql:' + nss]);
  }
  certutil(['-A', '-d', 'sql:' + nss, '-f', passwordFile, '-n', 'Keylo isolated browser test CA',
    '-t', 'C,,', '-i', path.join(directory, 'ca.pem')]);
}

const browser = await chromium.launch(launchOptions);
try {
  const context = await browser.newContext(contextOptions);
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  const navigationEvents = [];
  page.on('response', (response) => {
    if (response.request().isNavigationRequest()) {
      const url = new URL(response.url());
      navigationEvents.push({ origin: url.origin, pathname: url.pathname, status: response.status() });
    }
  });
  page.on('requestfailed', (request) => {
    if (request.isNavigationRequest()) {
      const url = new URL(request.url());
      navigationEvents.push({ origin: url.origin, pathname: url.pathname, error: request.failure()?.errorText });
    }
  });


  async function start() {
    const response = await page.goto(loginUrl);
    assert.ok(response?.ok(), 'Authorization navigation failed');
    const upstream = new URL(page.url());
    assert.equal(upstream.origin, provider.origin);
    assert.equal(upstream.pathname, '/authorize');
    assert.ok(await page.evaluate(() => window.isSecureContext));
    const state = upstream.searchParams.get('state');
    assert.ok(state && /^[0-9a-f-]{36}$/.test(state), 'Missing transaction state');
    const name = '__Host-keylo_oauth_tx_' + state.replaceAll('-', '');
    const cookies = await context.cookies(keylo.origin);
    const cookie = cookies.find((item) => item.name === name);
    assert.ok(cookie, 'Browser did not retain transaction cookie');
    assert.ok(cookie.secure && cookie.httpOnly && cookie.sameSite === 'Lax');
    assert.equal(cookie.domain, keylo.hostname);
    assert.equal(cookie.path, '/');
    assert.ok(cookie.value.length === 64 && cookie.value !== state);
    const providerCookies = await context.cookies(provider.origin);
    assert.ok(providerCookies.every((item) => !item.name.startsWith('__Host-keylo_oauth_tx_')),
      'Transaction cookie escaped its host');
    return name;
  }

  async function complete(label, name, status) {
    const callback = (response) => {
      const url = new URL(response.url());
      return url.origin === keylo.origin && url.pathname === callbackPath
        && response.request().isNavigationRequest();
    };
    const link = page.getByRole('link', { name: label, exact: true });
    const bounds = await link.boundingBox();
    assert.ok(bounds && bounds.width > 0 && bounds.height > 0,
      'The provider action must have a visible clickable box');
    let response;
    try {
      [response] = await Promise.all([
        page.waitForResponse(callback),
        link.click(),
      ]);
    } catch (error) {
      console.error('Browser navigation events:', JSON.stringify(navigationEvents));
      console.error('Provider action bounds:', JSON.stringify(bounds));
      throw error;
    }
    assert.equal(response.status(), status);
    await response.finished();
    await page.waitForURL((url) => url.origin === keylo.origin && url.pathname === callbackPath);
    assert.ok(await page.evaluate(() => window.isSecureContext));
    assert.equal(await response.headerValue('cache-control'), 'no-store');
    const cookies = await context.cookies(keylo.origin);
    assert.ok(cookies.every((item) => item.name !== name), 'Terminal callback did not clear cookie');
    return { body: await response.json(), url: response.url() };
  }

  const loginCookie = await start();
  const login = await complete('Continue', loginCookie, 200);
  assert.ok(typeof login.body.access_token === 'string' && login.body.access_token.length > 0);
  assert.ok(typeof login.body.user?.id === 'string');
  const replay = await page.goto(login.url);
  assert.equal(replay.status(), 400);
  assert.equal((await replay.json()).error, 'Invalid or expired OAuth state');
  const cancelCookie = await start();
  const cancelled = await complete('Cancel', cancelCookie, 400);
  assert.equal(cancelled.body.error, 'OAuth authorization cancelled');
  assert.ok(!cancelled.body.access_token);
  const cancelReplay = await page.goto(cancelled.url);
  assert.equal(cancelReplay.status(), 400);
  assert.equal((await cancelReplay.json()).error, 'Invalid or expired OAuth state');
  assert.ok((await context.cookies(keylo.origin)).every(
    (item) => !item.name.startsWith('__Host-keylo_oauth_tx_')));
  // Only return the synthetic local user identity and fixed assertions.
  console.log(JSON.stringify({ user_id: login.body.user.id, tls_verified: true,
    login: true, cancelled: true, replay_rejected: true, cookie_cleared: true }));
  await context.close();
} finally {
  await browser.close();
}
