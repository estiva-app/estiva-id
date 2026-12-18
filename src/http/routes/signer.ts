/**
 * The signer on the person's device (deabcb2d).
 *
 *     GET /signer          the signer page, the one page Peek, Ship and Leaf show in a frame
 *     GET /signer/limits   who is signed in here, and what each app may sign; this origin only
 *     PUT|GET|DELETE /signer-copies/:id
 *                          this sign-in's key copy, locked to the phone's half; this origin only
 *
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-key-lives-only-on-their-devices-and-a-lost-key-is-replaced-not-restored.md
 *
 * The page holds the person's open key and answers the apps in Nostr's
 * remote-signer words (NIP-46 method names) over `postMessage`; no app
 * receives the key. It applies the same rules as `/sign` (`domain/policy.ts`,
 * imported by both), so it reads here what `/sign` reads from its database
 * and settings: each app's limits and the deployment's outer bounds.
 *
 * The limits are read by the signer page only, with the sign-in cookie, from
 * this origin: not a public list of a company's apps and where each may send a
 * credential (kickoff of deabcb2d, 11 Dec 2026). An answer of 401 is the one
 * the page treats as "signed out" and wipes the key on; it never wipes on a
 * network error.
 *
 * Signing on the device reports nothing back here (Miky, 11 Dec 2026): the
 * relay keeps every signed event, and the identity service not seeing what a
 * person signs is the point of the move.
 */
import { Hono } from 'hono'
import { bodyLimit } from 'hono/body-limit'
import { config } from '../../config.js'
import {
  deleteDeviceCopy,
  findDeviceCopy,
  isCopyId,
  readCopy,
  saveDeviceCopy,
} from '../../domain/device-copies.js'
import { getActivePubkey } from '../../domain/keys.js'
import { deviceKeysFor } from '../../domain/locked-keys.js'
import { loadSignerApps } from '../../domain/signer-apps.js'
import { findUserById } from '../../domain/users.js'
import { badRequest, forbidden, notFound, unauthenticated } from '../../errors.js'
import type { AppEnv } from '../app.js'
import { requireAnySession, requireSession } from '../middleware/session.js'
import { readUiFile } from '../ui.js'
import { framingOrigins } from './key-test.js'

export function signerRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>()

  routes.get('/signer', async (c) => {
    const html = await readUiFile('signer.html')
    if (!html) throw notFound('No signer here')
    c.set('frameAncestors', await framingOrigins())
    c.header('cache-control', 'no-store')
    return c.html(html)
  })

  // A bot's sign-in as its person is answered too (PEEKS-26): refused, the signer
  // knew nobody and stayed silent, which an app takes for unreachable.
  // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-sign-in-held-by-an-agent-as-its-person-is-a-developers-test-tool.md
  routes.get('/signer/limits', requireAnySession, async (c) => {
    // Read by the signer page on this origin only. A browser marks every
    // request with where it came from; anything else is not the signer.
    if (c.req.header('sec-fetch-site') !== 'same-origin') {
      throw forbidden('Only the signer page reads this')
    }
    c.header('cache-control', 'no-store')

    const { userId, delegate } = c.get('session')
    const [user, pubkey] = await Promise.all([findUserById(userId), getActivePubkey(userId)])
    // Offboarded, or no key: signed out as far as the signer is concerned.
    if (!user || user.status !== 'active' || !pubkey) {
      throw unauthenticated('That identity is no longer active')
    }

    const cfg = config()
    const { apps, ambiguous } = await loadSignerApps()
    if (ambiguous.length) {
      c.get('log').warn(
        { ambiguous },
        'signer: an address two apps registered is answered for nobody',
      )
    }
    return c.json({
      pubkey,
      deviceKeys: await deviceKeysFor(userId),
      // The signer answers a bot `not_on_device` whatever key is open here, and the
      // app asks `/sign`, which checks the delegation and stamps what the bot signs.
      delegated: delegate !== undefined,
      deployment: {
        nip98UrlPrefixes: cfg.SIGN_NIP98_ALLOWED_URL_PREFIXES,
        relayAuthUrls: cfg.SIGN_RELAY_AUTH_ALLOWED_URLS,
      },
      apps,
    })
  })

  // The phone's copy of the key, locked to the half its cookie keeps (PEEKS-6).
  // This sign-in's own, from the signer page on this origin only.
  routes.use('/signer-copies/:id', requireSession, async (c, next) => {
    if (c.req.header('sec-fetch-site') !== 'same-origin') {
      throw forbidden('Only the signer page keeps a copy')
    }
    if (!isCopyId(c.req.param('id') ?? '')) throw notFound('No such copy')
    c.header('cache-control', 'no-store')
    await next()
  })

  routes.put('/signer-copies/:id', bodyLimit({ maxSize: 1024 }), async (c) => {
    const copy = readCopy(await c.req.json().catch(() => undefined))
    if (!copy) throw badRequest('Not a key copy')
    const { id: sessionId, userId } = c.get('session')
    const saved = await saveDeviceCopy(sessionId, userId, c.req.param('id'), copy)
    if (saved === 'refused') throw forbidden('Not a copy of your key for this sign-in')
    return c.body(null, 204)
  })

  routes.get('/signer-copies/:id', async (c) => {
    const copy = await findDeviceCopy(c.get('session').id, c.req.param('id'))
    if (!copy) throw notFound('No such copy')
    return c.json(copy)
  })

  routes.delete('/signer-copies/:id', async (c) => {
    await deleteDeviceCopy(c.get('session').id, c.req.param('id'))
    return c.body(null, 204)
  })

  return routes
}
