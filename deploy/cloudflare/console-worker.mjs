// Cloudflare routes this Worker on the Keylo hostname. Fetching the original
// URL sends backend requests to the DNS origin behind that route.
const CONSOLE_PAGES = new Set([
  '/',
  '/setup',
  '/setup/admin',
  '/setup/account',
  '/sign-in',
  '/accept-invitation',
  '/announcements',
  '/inbox',
  '/oidc/authorize',
  '/account/password-reset',
  '/account/email-verification',
  // Keep these paths in sync with Console's keylo/console-routes.ts.
  '/organization/applications',
  '/organization/departments',
  '/organization/members',
  '/organization/roles',
  '/organization/audit',
  '/organization/dictionaries',
  '/organization/files',
  '/organization/dictionary-jobs',
  '/organization/approvals',
  '/organization/approval-workflow',
  '/organization/parameters',
  '/organization/announcements',
  '/platform/accounts',
  '/platform/certificates',
  '/platform/trust-domains',
  '/platform/certificate-profiles',
  '/platform/identity-sources',
  '/platform/workload-identities',
  '/platform/dictionaries',
  '/platform/parameters',
  '/platform/announcements',
  '/platform/audit',
])

function isBackendPath(path) {
  return (
    ['/api', '/v1', '/.well-known', '/setup/status', '/setup/initialize'].some(
      (prefix) => path === prefix || path.startsWith(`${prefix}/`),
    ) || ['/healthz', '/readyz'].includes(path)
  )
}

function isStaticPath(path) {
  return (
    ['/assets/', '/images/', '/licenses/'].some((prefix) => path.startsWith(prefix)) ||
    ['/index.html', '/favicon.ico', '/keylo-favicon.ico'].includes(path)
  )
}

function staticResponse(asset, method) {
  const headers = new Headers(asset.headers)
  headers.set('X-Content-Type-Options', 'nosniff')
  headers.set('X-Frame-Options', 'DENY')
  headers.set('Referrer-Policy', 'no-referrer')
  headers.set('Content-Security-Policy', "frame-ancestors 'none'; base-uri 'self'; object-src 'none'")
  return new Response(method === 'HEAD' ? null : asset.body, {
    status: asset.status,
    headers,
  })
}

async function servePage(request, assets) {
  const url = new URL('/index.html', request.url)
  const asset = await assets.fetch(new Request(url, { method: request.method }))
  return staticResponse(asset, request.method)
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname
    const navigation = request.method === 'GET' || request.method === 'HEAD'
    if (navigation && !isBackendPath(path)) {
      if (CONSOLE_PAGES.has(path)) return servePage(request, env.ASSETS)
      if (isStaticPath(path)) return staticResponse(await env.ASSETS.fetch(request), request.method)
    }

    // Preserve the original request, including its body and browser state.
    // Return the origin response directly to retain redirects and all cookies.
    try {
      return await fetch(new Request(request, { redirect: 'manual', cache: 'no-store' }))
    } catch {
      return new Response(null, { status: 502, headers: { 'Cache-Control': 'no-store' } })
    }
  },
}
