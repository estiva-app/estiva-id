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
 * ## The apps clear what they keep (LEAFO-12)
 *
 * The tab then goes through each registered app's own signed-out page, open or
 * closed, before it ends where the app asked (`sign-out-pages.ts`; SPEC §4.4).
 *
 * ## CSRF
 *
 * A `GET` end-session endpoint can be reached by any page or link, and a
 * sign-out deletes what the person typed and never sent. So only a tab that
 * comes from the app it names signs out at once: from anywhere else the person
 * is asked first, as OIDC RP-Initiated Logout §2 has it. The answer, like Estiva
 * ID's own Sign out, is a POST only our own page can make
 * (`middleware/same-origin.ts`).
 */
import { type Context, Hono } from 'hono'
import { deleteCookie, getCookie } from 'hono/cookie'
import { z } from 'zod'
import { findAppPolicy } from '../../domain/apps.js'
import { recordAudit } from '../../domain/audit.js'
import { isRegisteredRedirectUri } from '../../domain/authorization.js'
import { deviceKeysFor } from '../../domain/locked-keys.js'
import { SESSION_COOKIE, resolveSession, revokeSession } from '../../domain/sessions.js'
import { loadPagesToClear } from '../../domain/signed-out-pages.js'
import { badRequest } from '../../errors.js'
import type { AppEnv } from '../app.js'
import { DEVICE_HALF_COOKIE, DEVICE_HALF_PATH } from '../middleware/device-half.js'
import { signOutNextPage, signOutPage } from '../sign-out-pages.js'

const requestSchema = z.object({
  client_id: z.string().min(1),
  post_logout_redirect_uri: z.string().url(),
  state: z.string().min(1).max(512).optional(),
})

/** Where Estiva ID's own Sign out ends: its sign-in screen. */
const OWN_END = '/'

interface SignOutRequest {
  clientId?: string
  end: string
}

/**
 * Who asked, and where the sign-out ends. Estiva ID's own Sign out names no app.
 *
 * The same allowlist `/authorize` uses, and for the same reason: an end-session
 * endpoint that sends people wherever it is told is an open redirector, one
 * that needs no session to reach. So this runs before anything is revoked.
 */
async function readRequest(params: Record<string, string>): Promise<SignOutRequest> {
  if (Object.keys(params).length === 0) return { end: OWN_END }
  const parsed = requestSchema.safeParse(params)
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
  if (!(await isRegisteredRedirectUri(client_id, post_logout_redirect_uri))) {
    throw badRequest('That post_logout_redirect_uri is not registered for this app')
  }
  const end = new URL(post_logout_redirect_uri)
  if (state) end.searchParams.set('state', state)
  return { clientId: client_id, end: end.toString() }
}

/**
 * The origin that sent the tab here, when it is one that may sign the person
 * out without asking: the app's that the sign-out names. A picture or a script in an app's
 * page is not the tab. Not Estiva ID's own either: `/unlock?return=…` goes on to
 * an address the link named, so a link could borrow it. Our own Sign out posts.
 */
function senderToTrust(c: Context<AppEnv>, request: SignOutRequest): string | undefined {
  const loadedAs = c.req.header('sec-fetch-dest')
  if (loadedAs !== undefined && loadedAs !== 'document') return undefined
  const referrer = c.req.header('referer')
  if (!referrer || !URL.canParse(referrer)) return undefined
  const { origin } = new URL(referrer)
  // The app names itself, and the sign-out ends on its own registered address: another app's page cannot do it for it.
  return request.clientId && origin === new URL(request.end).origin ? origin : undefined
}

export function logoutRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>()

  async function signOut(c: Context<AppEnv>, request: SignOutRequest, startedBy?: string) {
    /**
     * Logging out when already logged out is a success, not a `401`.
     *
     * The caller's intent is "make there be no session", and there being none
     * already satisfies it. Refusing would make a double-click an error page.
     * The apps are gone through all the same: a session that was already over
     * says nothing about what they still keep.
     */
    const token = getCookie(c, SESSION_COOKIE)
    const session = token ? await resolveSession(token) : undefined

    if (token) await revokeSession(token)
    deleteCookie(c, SESSION_COOKIE, { path: '/' })
    // The phone's half goes too: its copy went with the sign-in (PEEKS-6).
    deleteCookie(c, DEVICE_HALF_COOKIE, { path: DEVICE_HALF_PATH, secure: true })
    // Sign-out wipes the key opened on this browser (7c249c6b): the browser is
    // told to clear Estiva ID's storage before our page runs. Only for a person
    // whose key opens on their device, so nobody else's is touched.
    const wipesKey = Boolean(session && !session.delegate && (await deviceKeysFor(session.userId)))
    if (wipesKey) c.header('Clear-Site-Data', '"storage"')

    if (session) {
      await recordAudit({
        actorType: 'user',
        actorUserId: session.userId,
        ...(request.clientId ? { actorClientId: request.clientId } : {}),
        action: 'session.revoke',
        outcome: 'success',
        detail: { via: 'end_session' },
        requestId: c.get('requestId'),
      })
    }

    // Never kept: a replayed copy would go through the apps without ending the session.
    c.header('Cache-Control', 'no-store')
    const pages = await loadPagesToClear(startedBy)
    // The page wipes that key as well: Safari clears nothing on the header, and a session already over sends none.
    const forgetKey = !session?.delegate
    return c.html(signOutPage({ pages, end: request.end, forgetKey }))
  }

  routes.get('/logout', async (c) => {
    const request = await readRequest(c.req.query())
    const sender = senderToTrust(c, request)
    if (!sender) return c.redirect(`/sign-out${new URL(c.req.url).search}`, 302)
    return signOut(c, request, sender)
  })

  /** Sign out pressed on a page of ours: `sameOriginWrites` refuses it from any other. */
  routes.post('/logout', async (c) => signOut(c, await readRequest(c.req.query())))

  routes.get('/logout/next', (c) => {
    c.header('Cache-Control', 'no-store')
    return c.html(signOutNextPage())
  })

  return routes
}
