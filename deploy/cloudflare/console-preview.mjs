// Read-only Console preview. The upstream remains fixed to the published Keylo host.
const KEYLO_ORIGIN = 'https://keylo.likanug.top'
const READ_PATHS = new Set([
  '/healthz',
  '/readyz',
  '/api/v1/bootstrap',
  '/.well-known/openid-configuration',
  '/.well-known/jwks.json',
])

function responseHeaders(headers = new Headers()) {
  headers.set('X-Content-Type-Options', 'nosniff')
  headers.set('X-Frame-Options', 'DENY')
  headers.set('Referrer-Policy', 'no-referrer')
  if (!headers.has('Content-Security-Policy')) {
    headers.set('Content-Security-Policy', "frame-ancestors 'none'; base-uri 'self'; object-src 'none'")
  }
  return headers
}

function errorResponse(status) {
  const headers = responseHeaders()
  headers.set('Cache-Control', 'no-store')
  return new Response(null, { status, headers })
}

function reservedPath(path) {
  return ['/api', '/v1', '/.well-known'].some(
    (prefix) => path === prefix || path.startsWith(`${prefix}/`),
  )
}

async function readKeylo(path, method) {
  // Build a new request so browser cookies, credentials and forwarding headers never reach Keylo.
  let upstream
  try {
    upstream = await fetch(`${KEYLO_ORIGIN}${path}`, {
      method: 'GET',
      redirect: 'manual',
      cache: 'no-store',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'Keylo Console preview (+https://github.com/bruceblink/Keylo)',
      },
    })
  } catch {
    return errorResponse(502)
  }
  if (upstream.status >= 300 && upstream.status < 400) return errorResponse(502)

  const headers = responseHeaders()
  for (const name of ['Content-Type', 'Content-Security-Policy', 'Permissions-Policy']) {
    const value = upstream.headers.get(name)
    if (value) headers.set(name, value)
  }
  // The bootstrap cookie is host-only and retains its Secure and HttpOnly attributes.
  if (path === '/api/v1/bootstrap') {
    const cookie = upstream.headers.get('Set-Cookie')
    if (cookie) headers.set('Set-Cookie', cookie)
  }
  headers.set('Cache-Control', 'no-store')
  return new Response(method === 'HEAD' ? null : upstream.body, {
    status: upstream.status,
    headers,
  })
}

async function serveConsole(request, env, url) {
  let asset = await env.ASSETS.fetch(request)
  const lastSegment = url.pathname.split('/').at(-1)
  if (asset.status === 404 && !url.pathname.startsWith('/assets/') && !lastSegment.includes('.')) {
    asset = await env.ASSETS.fetch(new Request(new URL('/index.html', url), { method: request.method }))
  }
  return new Response(request.method === 'HEAD' ? null : asset.body, {
    status: asset.status,
    headers: responseHeaders(new Headers(asset.headers)),
  })
}

export default {
  async fetch(request, env) {
    if (request.method !== 'GET' && request.method !== 'HEAD') return errorResponse(405)
    const url = new URL(request.url)
    // Reject encoded separators and nested encoding before deciding how to route a request.
    if (/%(?:2f|5c|25)/i.test(url.pathname)) return errorResponse(404)
    let path
    try {
      path = decodeURIComponent(url.pathname)
    } catch {
      return errorResponse(404)
    }
    if (READ_PATHS.has(url.pathname) && !url.search) return readKeylo(url.pathname, request.method)
    if (reservedPath(path) || READ_PATHS.has(path)) return errorResponse(404)
    return serveConsole(request, env, url)
  },
}
