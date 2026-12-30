import assert from 'node:assert/strict'
import test from 'node:test'
import worker from './console-preview.mjs'

const preview = 'https://console-preview.example.workers.dev'

function assets() {
  const paths = []
  return {
    paths,
    async fetch(request) {
      const path = new URL(request.url).pathname
      paths.push(path)
      if (path === '/index.html') return new Response('<html>Console</html>')
      if (path === '/assets/app.js') return new Response('console.log("app")')
      return new Response(null, { status: 404 })
    },
  }
}

test('serves Console assets and falls back to the entry page for deep links', async () => {
  const binding = assets()
  const page = await worker.fetch(new Request(`${preview}/system/users`), { ASSETS: binding })
  assert.equal(await page.text(), '<html>Console</html>')
  assert.equal(page.headers.get('X-Frame-Options'), 'DENY')
  assert.deepEqual(binding.paths, ['/system/users', '/index.html'])
  const missing = await worker.fetch(new Request(`${preview}/assets/missing.js`), { ASSETS: binding })
  assert.equal(missing.status, 404)
})

test('forwards only fixed read routes without browser credentials or forwarding headers', async (t) => {
  const upstream = t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.equal(url, 'https://keylo.likanug.top/api/v1/bootstrap')
    assert.equal(options.method, 'GET')
    assert.equal(options.redirect, 'manual')
    assert.equal(options.cache, 'no-store')
    assert.deepEqual(Object.keys(options.headers).sort(), ['Accept', 'User-Agent'])
    return new Response('{"installation":"setup_required"}', {
      headers: {
        'Content-Type': 'application/json',
        'Set-Cookie': '__Host-keylo-session=opaque; Path=/; Secure; HttpOnly; SameSite=Strict',
        'Cache-Control': 'public',
      },
    })
  })
  const response = await worker.fetch(new Request(`${preview}/api/v1/bootstrap`, {
    headers: { Cookie: 'session=private', Authorization: 'Bearer private', 'X-Forwarded-For': 'private' },
  }), { ASSETS: assets() })
  assert.equal(upstream.mock.callCount(), 1)
  assert.equal(response.headers.get('Cache-Control'), 'no-store')
  assert.equal(response.headers.get('Set-Cookie'), '__Host-keylo-session=opaque; Path=/; Secure; HttpOnly; SameSite=Strict')
  assert.deepEqual(await response.json(), { installation: 'setup_required' })
})

test('rejects writes and other API paths before fetching assets or Keylo', async (t) => {
  const upstream = t.mock.method(globalThis, 'fetch', async () => { throw new Error('unexpected request') })
  const binding = assets()
  for (const path of ['/api', '/api/v1/users', '/v1/oidc/authorize', '/.well-known/other', '/%61pi/v1/users', '/api%2fv1/users', '/api/v1/bootstrap?extra=1']) {
    const response = await worker.fetch(new Request(`${preview}${path}`), { ASSETS: binding })
    assert.equal(response.status, 404, path)
  }
  const write = await worker.fetch(new Request(`${preview}/api/v1/bootstrap`, { method: 'POST' }), { ASSETS: binding })
  assert.equal(write.status, 405)
  assert.equal(upstream.mock.callCount(), 0)
  assert.deepEqual(binding.paths, [])
})

test('preserves read statuses and HEAD while rejecting upstream redirects and failures', async (t) => {
  const upstream = t.mock.method(globalThis, 'fetch', async () => new Response('{"error_code":"setup_incomplete"}', { status: 503 }))
  const response = await worker.fetch(new Request(`${preview}/readyz`, { method: 'HEAD' }), { ASSETS: assets() })
  assert.equal(response.status, 503)
  assert.equal(await response.text(), '')
  upstream.mock.mockImplementation(async () => new Response(null, { status: 302, headers: { Location: 'https://example.org' } }))
  const redirect = await worker.fetch(new Request(`${preview}/.well-known/openid-configuration`), { ASSETS: assets() })
  assert.equal(redirect.status, 502)
  assert.equal(redirect.headers.get('Location'), null)
  upstream.mock.mockImplementation(async () => { throw new Error('upstream unavailable') })
  const unavailable = await worker.fetch(new Request(`${preview}/healthz`), { ASSETS: assets() })
  assert.equal(unavailable.status, 502)
})
