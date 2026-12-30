import assert from 'node:assert/strict'
import test from 'node:test'
import worker from './console-worker.mjs'

const origin = 'https://keylo.likanug.top'

function assets() {
  const paths = []
  return {
    paths,
    async fetch(request) {
      const path = new URL(request.url).pathname
      paths.push([path, request.method])
      if (path === '/index.html') return new Response('<html>Console</html>')
      if (path === '/assets/app.js') return new Response('console.log("app")')
      return new Response(null, { status: 404 })
    },
  }
}

test('serves Console pages and public entry points with static security headers', async (t) => {
  const upstream = t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('unexpected origin request')
  })
  const binding = assets()
  for (const path of [
    '/', '/setup', '/setup/admin', '/setup/account', '/sign-in?return=%2Fsetup%2Fadmin',
    '/accept-invitation', '/announcements', '/inbox', '/oidc/authorize',
    '/account/password-reset', '/account/email-verification', '/organization/applications',
    '/platform/workload-identities',
  ]) {
    const response = await worker.fetch(new Request(origin + path), { ASSETS: binding })
    assert.equal(response.status, 200, path)
    assert.equal(await response.text(), '<html>Console</html>', path)
    assert.equal(response.headers.get('X-Frame-Options'), 'DENY')
    assert.match(response.headers.get('Content-Security-Policy'), /frame-ancestors 'none'/)
  }
  const head = await worker.fetch(new Request(origin + '/setup', { method: 'HEAD' }), { ASSETS: binding })
  assert.equal(await head.text(), '')
  assert.equal(upstream.mock.callCount(), 0)
  assert.ok(binding.paths.every(([path]) => path === '/index.html'))
})

test('serves static files and keeps missing assets at 404', async (t) => {
  const upstream = t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('unexpected origin request')
  })
  const binding = assets()
  const script = await worker.fetch(new Request(origin + '/assets/app.js'), { ASSETS: binding })
  assert.equal(await script.text(), 'console.log("app")')
  assert.equal(script.headers.get('X-Content-Type-Options'), 'nosniff')
  for (const path of ['/assets/missing.js', '/images/missing.png', '/licenses/missing.txt']) {
    const response = await worker.fetch(new Request(origin + path), { ASSETS: binding })
    assert.equal(response.status, 404, path)
  }
  assert.equal(upstream.mock.callCount(), 0)
})

test('preserves backend requests, credentials, query and body with manual redirects', async (t) => {
  const binding = assets()
  const upstream = t.mock.method(globalThis, 'fetch', async (request) => {
    assert.equal(request.url, origin + '/v1/oidc/login?client_id=example')
    assert.equal(request.method, 'POST')
    assert.equal(request.redirect, 'manual')
    assert.equal(request.cache, 'no-store')
    assert.equal(request.headers.get('Origin'), origin)
    assert.equal(request.headers.get('Cookie'), 'session=test')
    assert.equal(request.headers.get('Authorization'), 'Bearer test')
    assert.equal(request.headers.get('X-CSRF-Token'), 'test-csrf')
    assert.equal(await request.text(), 'username=test')
    const headers = new Headers({ Location: 'https://client.example/callback?code=test' })
    headers.append('Set-Cookie', '__Host-keylo-session=one; Path=/; Secure; HttpOnly')
    headers.append('Set-Cookie', 'other=two; Path=/; Secure')
    return new Response(null, { status: 303, headers })
  })
  const response = await worker.fetch(new Request(origin + '/v1/oidc/login?client_id=example', {
    method: 'POST',
    headers: {
      Origin: origin, Cookie: 'session=test', Authorization: 'Bearer test', 'X-CSRF-Token': 'test-csrf',
    },
    body: 'username=test',
  }), { ASSETS: binding })
  assert.equal(response.status, 303)
  assert.equal(response.headers.get('Location'), 'https://client.example/callback?code=test')
  assert.deepEqual(response.headers.getSetCookie(), [
    '__Host-keylo-session=one; Path=/; Secure; HttpOnly', 'other=two; Path=/; Secure',
  ])
  assert.equal(upstream.mock.callCount(), 1)
  assert.deepEqual(binding.paths, [])
})

test('forwards backend and unknown paths unchanged without SPA fallback', async (t) => {
  const paths = [
    '/api/v1/bootstrap', '/api/v1/installation', '/api/unknown', '/v1/oidc/authorize?state=test',
    '/.well-known/openid-configuration', '/.well-known/jwks.json', '/healthz', '/readyz',
    '/setup/status', '/setup/initialize', '/metrics', '/future/backend',
  ]
  const upstream = t.mock.method(globalThis, 'fetch', async (request) => {
    assert.equal(request.method, 'GET')
    assert.equal(request.cache, 'no-store')
    return new Response(request.url, { status: 404 })
  })
  const binding = assets()
  for (const path of paths) {
    const response = await worker.fetch(new Request(origin + path), { ASSETS: binding })
    assert.equal(response.status, 404, path)
    assert.equal(await response.text(), origin + path)
  }
  assert.equal(upstream.mock.callCount(), paths.length)
  assert.deepEqual(binding.paths, [])
})

test('forwards non-navigation methods even on Console paths and reports origin failures', async (t) => {
  const upstream = t.mock.method(globalThis, 'fetch', async (request) => {
    assert.equal(request.method, 'POST')
    return new Response(null, { status: 405 })
  })
  const binding = assets()
  const response = await worker.fetch(new Request(origin + '/setup', { method: 'POST' }), { ASSETS: binding })
  assert.equal(response.status, 405)
  upstream.mock.mockImplementation(async () => { throw new Error('origin unavailable') })
  const unavailable = await worker.fetch(new Request(origin + '/healthz'), { ASSETS: binding })
  assert.equal(unavailable.status, 502)
  assert.equal(unavailable.headers.get('Cache-Control'), 'no-store')
  assert.deepEqual(binding.paths, [])
})
