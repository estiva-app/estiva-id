/**
 * The signer on the person's device (deabcb2d).
 *
 *     GET /signer          the signer page, the one page Peek, Ship and Leaf show in a frame
 *     GET /signer/limits   who is signed in here, and what each app may sign; this origin only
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
import { config } from '../../config.js'
import { getActivePubkey } from '../../domain/keys.js'
import { deviceKeysFor } from '../../domain/locked-keys.js'
import { loadSignerApps } from '../../domain/signer-apps.js'
import { findUserById } from '../../domain/users.js'
import { forbidden, notFound, unauthenticated } from '../../errors.js'
import type { AppEnv } from '../app.js'
import { requireSession } from '../middleware/session.js'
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

  routes.get('/signer/limits', requireSession, async (c) => {
    // Read by the signer page on this origin only. A browser marks every
    // request with where it came from; anything else is not the signer.
    if (c.req.header('sec-fetch-site') !== 'same-origin') {
      throw forbidden('Only the signer page reads this')
    }
    c.header('cache-control', 'no-store')

    const { userId } = c.get('session')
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
      deployment: {
        nip98UrlPrefixes: cfg.SIGN_NIP98_ALLOWED_URL_PREFIXES,
        relayAuthUrls: cfg.SIGN_RELAY_AUTH_ALLOWED_URLS,
      },
      apps,
    })
  })

  return routes
}
