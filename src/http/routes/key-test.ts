/**
 * The key test (PEEKS-1): Miky and Katerina open `/key-test` on each device.
 *
 *     POST /key-test/result   one step's result, from the page or its frame → Sentry
 *     GET  /key-test/frame    the signer frame, the one page Peek, Ship and Leaf may frame
 *
 * Signed in only, and from this origin only: the page and its frame both live
 * here, so no other site can write a result. Removed when the signer ships.
 */
import { Hono } from 'hono'
import { bodyLimit } from 'hono/body-limit'
import { config } from '../../config.js'
import { query } from '../../db/pool.js'
import {
  ESTIVA_ID_WEB,
  readBrowser,
  sendEventToSentry,
  sentryDsnFor,
} from '../../domain/error-reports.js'
import { findOwnPasskey, keyTestEvent, readSystem, rebuildKeyTest } from '../../domain/key-test.js'
import { getActivePubkey } from '../../domain/keys.js'
import { findUserById } from '../../domain/users.js'
import { badRequest, forbidden, notFound, rateLimited, unauthenticated } from '../../errors.js'
import type { AppEnv } from '../app.js'
import { requireSession } from '../middleware/session.js'
import { createRateLimiter } from '../rate-limit.js'
import { readUiFile } from '../ui.js'

const MAX_BODY_BYTES = 8 * 1024

/** A run sends about six results; a few devices in an hour stay well inside. */
const PER_PERSON_PER_HOUR = 120
const limiter = createRateLimiter(PER_PERSON_PER_HOUR, 60 * 60_000)

/**
 * Who may show the frame inside theirs: the registered apps on this service's
 * own domain, over https (and plain http on a local machine). Read from the
 * redirect allowlist, the one place that says which apps exist, so a loopback
 * address a command-line sign-in registered never qualifies.
 */
export async function framingOrigins(): Promise<string[]> {
  const domain = config().RP_ID
  const local = domain === 'localhost' || domain === '127.0.0.1'
  const result = await query<{ uri: string }>(
    `select distinct uri from app_credentials, unnest(redirect_uris) as uri where status = 'active'`,
  )
  const origins = new Set<string>()
  for (const { uri } of result.rows) {
    try {
      const url = new URL(uri)
      const ours = url.hostname === domain || url.hostname.endsWith(`.${domain}`)
      if (ours && (url.protocol === 'https:' || local)) origins.add(url.origin)
    } catch {
      // Not a URL: not an app anyone can frame from.
    }
  }
  return [...origins].sort()
}

export function keyTestRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>()

  routes.get('/key-test/frame', async (c) => {
    const html = await readUiFile('key-test-frame.html')
    if (!html) throw notFound('No key test here')
    c.set('frameAncestors', await framingOrigins())
    c.header('cache-control', 'no-store')
    return c.html(html)
  })

  const sizeCap = bodyLimit({
    maxSize: MAX_BODY_BYTES,
    onError: () => {
      throw badRequest('Result too large')
    },
  })

  routes.post('/key-test/result', sizeCap, requireSession, async (c) => {
    if (c.req.header('origin') !== new URL(config().ISSUER_URL).origin) {
      throw forbidden('Only the key test page sends its results')
    }
    const session = c.get('session')
    if (!limiter.check(session.userId).allowed) throw rateLimited('Too many key test results')

    let body: unknown
    try {
      body = await c.req.json()
    } catch {
      throw badRequest('Expected JSON')
    }
    const result = rebuildKeyTest(body)
    if (!result) throw badRequest('Not a key test result')

    const [pubkey, user] = await Promise.all([
      getActivePubkey(session.userId),
      findUserById(session.userId),
    ])
    if (!pubkey || !user) throw unauthenticated('No active key for this session')
    const passkey =
      result.step === 'device'
        ? await findOwnPasskey(session.userId, result.passkey.credentialId)
        : undefined

    const dsn = sentryDsnFor(ESTIVA_ID_WEB)
    if (!dsn) return c.json({ sent: false }, 202)
    const userAgent = c.req.header('user-agent')
    const sender = {
      pubkey,
      name: user.display_name ?? user.email ?? 'unnamed',
      browser: readBrowser(userAgent),
      system: readSystem(userAgent),
    }
    const outcome = await sendEventToSentry(
      (eventId) => keyTestEvent(result, sender, { passkey }, eventId, Date.now()),
      dsn,
    ).catch((error: unknown) => {
      c.get('log').warn({ err: error }, 'key test result not sent to Sentry')
      return { sent: false }
    })
    return c.json({ sent: outcome.sent }, 202)
  })

  return routes
}
