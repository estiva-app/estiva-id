import type { MiddlewareHandler } from 'hono'
import { config } from '../../config.js'
import { forbidden } from '../../errors.js'
import type { AppEnv } from '../app.js'
import { CROSS_ORIGIN_WRITES } from '../cors.js'

/**
 * A change reaches this service only from its own pages (PEEKS-21).
 *
 * The session cookie is `SameSite=Lax`, and "site" means `estiva.app`, not
 * `id.estiva.app`: a page on `peek.estiva.app` or any other estiva.app address
 * is the same site, so a form or a `no-cors` fetch it sends here carries the
 * cookie. The browser hides the answer, which is no comfort when the request
 * itself signs other devices out or changes someone's role — and right after a
 * passkey tap, `requireRecentTap` asks for nothing more.
 *
 * So every POST, PUT, PATCH and DELETE is refused when the browser says it came
 * from another page, unless it is one of the endpoints apps call from their own
 * address ({@link CROSS_ORIGIN_WRITES}), which authenticate with what the
 * caller sends and never with the cookie. Refused by default rather than
 * per route, like `requireSession`, so the next route added is closed without
 * anybody remembering to close it.
 *
 * How the browser says so:
 * - `Sec-Fetch-Site`, which the page cannot set: anything but `same-origin` is
 *   refused, `none` too (a navigation the person started; no write of ours is
 *   one), as the signer's own routes do.
 * - Without it (a browser older than Safari 16.4), the `Origin` every browser
 *   sends on a POST: anything but this service's own origin is another page.
 * - With neither, the caller is not a browser — the command line, a script, a
 *   server — and has no cookie of anybody's to borrow.
 */
export const sameOriginWrites: MiddlewareHandler<AppEnv> = async (c, next) => {
  if (isWrite(c.req.method) && !CROSS_ORIGIN_WRITES.has(c.req.path)) {
    if (fromAnotherPage(c.req.header('sec-fetch-site'), c.req.header('origin'))) {
      throw forbidden('Changes to Estiva ID are made on its own pages', {
        reason: 'cross_origin',
      })
    }
  }
  await next()
}

function isWrite(method: string): boolean {
  return method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS'
}

function fromAnotherPage(fetchSite: string | undefined, origin: string | undefined): boolean {
  if (fetchSite !== undefined) return fetchSite !== 'same-origin'
  if (origin === undefined) return false
  return !ownOrigins().has(origin)
}

/** Estiva ID's own addresses. */
export function ownOrigins(): Set<string> {
  const cfg = config()
  return new Set([new URL(cfg.ISSUER_URL).origin, ...cfg.RP_ORIGINS.map((o) => new URL(o).origin)])
}
