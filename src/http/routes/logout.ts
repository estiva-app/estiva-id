/**
 * `GET /logout` — RP-initiated end session (PEEK-122).
 *
 * `POST /auth/logout` already ends a session, and an app on another origin
 * cannot use it: a write from another page is refused (`middleware/same-origin.ts`,
 * PEEKS-21) — the `SameSite=Lax` cookie alone would not stop one from another
 * estiva.app address, which is the same site — and an app on another site
 * gets no cookie sent at all. That is the same
 * constraint that made `/authorize` a redirect (PEEK-90), and it has the same
 * answer — a top-level navigation, which is the only thing that carries the
 * cookie.
 *
 * ## Why this had to exist
 *
 * Before the auth shell, an app "signing out" by dropping its own token was
 * narrow but defensible: signing back in was silent, which is what single
 * sign-on means. Once entry became automatic that turned into a button that
 * visibly does nothing — clear the token, reload, and the shell's silent probe
 * puts you straight back in against the untouched cookie.
 *
 * So sign-out in an app now means sign out of Estiva ID, and therefore out of
 * every app. That is a real behaviour change and it was decided deliberately,
 * not inherited.
 *
 * ## What it does not do
 *
 * **It does not revoke access tokens that have already been issued.** They are
 * stateless JWTs living up to `JWT_TTL_SECONDS`, so an app tab that is already
 * open keeps working until its token expires. Ending that properly needs either
 * short access tokens with a refresh grant (PEEK-108) or a revocation check on
 * every call, and neither is in scope here. What this guarantees is narrower and
 * worth stating exactly: **no new entry succeeds**, and every app asks for a
 * passkey the next time it boots.
 *
 * ## CSRF
 *
 * A `GET` end-session endpoint can be triggered by a third party — an `<img>`
 * tag is enough — which force-logs-out the person. That is the accepted shape of
 * OIDC RP-initiated logout: the impact is annoyance rather than compromise,
 * nothing is disclosed, and the alternative (a form POST from the app's origin)
 * cannot carry the cookie here for the reasons above. It is a deliberate
 * trade-off rather than an oversight.
 */
import { Hono } from 'hono'
import { deleteCookie, getCookie } from 'hono/cookie'
import { z } from 'zod'
import { findAppPolicy } from '../../domain/apps.js'
import { recordAudit } from '../../domain/audit.js'
import { isRegisteredRedirectUri } from '../../domain/authorization.js'
import { deviceKeysFor } from '../../domain/locked-keys.js'
import { SESSION_COOKIE, resolveSession, revokeSession } from '../../domain/sessions.js'
import { badRequest } from '../../errors.js'
import type { AppEnv } from '../app.js'
import { DEVICE_HALF_COOKIE, DEVICE_HALF_PATH } from '../middleware/device-half.js'

/** The channel Estiva ID's pages and its signer frames share on a browser (`web/src/deviceKey.ts`, `CHANNEL`). */
export const DEVICE_KEY_CHANNEL = 'estiva-device-key'

/**
 * A page that tells the signers on this browser the sign-in changed, then goes on to `target` (already checked as
 * the app's registered address). Without script it goes on all the same.
 */
export function signedOutPage(target: string): string {
  // As a script string: no "</script>" can end it early.
  const inScript = JSON.stringify(target).replace(/</g, '\\u003c')
  const inAttribute = target.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;')
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Signed out</title>
<noscript><meta http-equiv="refresh" content="0;url=${inAttribute}"></noscript></head><body>
<script>try{var c=new BroadcastChannel(${JSON.stringify(DEVICE_KEY_CHANNEL)});c.postMessage('changed');c.close()}catch(e){}location.replace(${inScript})</script>
</body></html>`
}

const requestSchema = z.object({
  client_id: z.string().min(1),
  post_logout_redirect_uri: z.string().url(),
  state: z.string().min(1).max(512).optional(),
})

export function logoutRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>()

  routes.get('/logout', async (c) => {
    const parsed = requestSchema.safeParse(c.req.query())
    if (!parsed.success) {
      throw badRequest('Invalid logout request', {
        issues: parsed.error.issues.map((issue) => ({
          path: issue.path.join('.'),
          message: issue.message,
        })),
      })
    }
    const { client_id, post_logout_redirect_uri, state } = parsed.data

    const app = await findAppPolicy(client_id)
    if (!app || app.status !== 'active') {
      throw badRequest('Unknown or disabled app', { clientId: client_id })
    }

    /**
     * The same allowlist `/authorize` uses, and for the same reason.
     *
     * An end-session endpoint that redirects wherever it is told is an open
     * redirector — one that anybody can reach without a session, since logging
     * out an anonymous browser succeeds. Validating before redirecting is what
     * stops that, so it happens here rather than after the revocation.
     */
    if (!(await isRegisteredRedirectUri(client_id, post_logout_redirect_uri))) {
      throw badRequest('That post_logout_redirect_uri is not registered for this app')
    }

    // --- From here the redirect URI is trusted -------------------------------

    /**
     * Logging out when already logged out is a success, not a `401`.
     *
     * The caller's intent is "make there be no session", and there being none
     * already satisfies it. Refusing would make a double-click an error page.
     */
    const token = getCookie(c, SESSION_COOKIE)
    const session = token ? await resolveSession(token) : undefined

    if (token) await revokeSession(token)
    deleteCookie(c, SESSION_COOKIE, { path: '/' })
    // The phone's half goes too: its copy went with the sign-in (PEEKS-6).
    deleteCookie(c, DEVICE_HALF_COOKIE, { path: DEVICE_HALF_PATH, secure: true })
    // Sign-out wipes the key opened on this browser (7c249c6b). The apps reach
    // this only by a top-level navigation, which runs no page of ours, so the
    // browser is told to clear Estiva ID's storage on the way through. Only for
    // a person whose key opens on their device, so nobody else's is touched.
    const wipesKey = Boolean(session && !session.delegate && (await deviceKeysFor(session.userId)))
    if (wipesKey) c.header('Clear-Site-Data', '"storage"')

    if (session) {
      await recordAudit({
        actorType: 'user',
        actorUserId: session.userId,
        actorClientId: client_id,
        action: 'session.revoke',
        outcome: 'success',
        detail: { via: 'end_session' },
        requestId: c.get('requestId'),
      })
    }

    const target = new URL(post_logout_redirect_uri)
    if (state) target.searchParams.set('state', state)
    // Where a key was wiped, the signers in the person's other app tabs are told on the way through, so those apps
    // show their sign-in screen at once rather than at their signer's next check (PEEKS-20; SPEC §4.4). A redirect
    // runs no page of ours, so this one says it and goes on to the app.
    if (wipesKey) {
      // Never kept: a replayed copy would go on to the app without ending the session.
      c.header('Cache-Control', 'no-store')
      return c.html(signedOutPage(target.toString()))
    }
    return c.redirect(target.toString(), 302)
  })

  return routes
}
