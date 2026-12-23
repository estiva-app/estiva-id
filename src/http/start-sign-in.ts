import type { Context } from 'hono'
import { getCookie, setCookie } from 'hono/cookie'
import { config } from '../config.js'
import { recordAudit } from '../domain/audit.js'
import {
  SESSION_COOKIE,
  type SignIn,
  createSession,
  peekSession,
  renewSignIn,
  revokeSession,
  secondsUntil,
} from '../domain/sessions.js'
import type { AppEnv } from './app.js'

/**
 * Sign this browser in. It holds one sign-in at a time (PEEKS-31): one left
 * behind has nothing to end it, and its apps would outlast a sign-out.
 *
 * `carryOn`: a plain sign-in by the person who is signed in here already
 * carries their sign-in on, so the apps they have open keep renewing. Anything
 * else ends the sign-in it replaces: another person's, a bot's, and one from
 * before an invite or a recovery, whose passkey may never open the key.
 */
export async function startSignIn(
  c: Context<AppEnv>,
  input: SignIn & { carryOn: boolean },
): Promise<{ id: string; token: string; expiresAt: Date }> {
  const { carryOn, ...signIn } = input
  const held = getCookie(c, SESSION_COOKIE)

  let session = held && carryOn ? await renewSignIn(held, signIn) : undefined
  if (!session) {
    session = await createSession(signIn)
    if (held) await endReplaced(c, held)
  }

  setSessionCookie(c, session.token, session.expiresAt)
  return session
}

async function endReplaced(c: Context<AppEnv>, token: string): Promise<void> {
  const replaced = await peekSession(token, 'end')
  if (!replaced) return
  await revokeSession(token)
  await recordAudit({
    actorType: 'user',
    actorUserId: replaced.userId,
    action: 'session.revoke',
    outcome: 'success',
    detail: {
      via: 'replaced',
      ...(replaced.delegate ? { delegate: replaced.delegate.clientId } : {}),
    },
    requestId: c.get('requestId'),
  })
}

/**
 * The session cookie, set at a sign-in to last until the session's 14-day end.
 * Using the sign-in never re-sets it: renewals reach `/token` without it, so the
 * idle end lives on the session row instead (see `SESSION_IDLE_SECONDS`).
 */
function setSessionCookie(c: Context<AppEnv>, token: string, expiresAt: Date): void {
  setCookie(c, SESSION_COOKIE, token, {
    httpOnly: true,
    sameSite: 'Lax',
    secure: config().NODE_ENV === 'production',
    path: '/',
    maxAge: secondsUntil(expiresAt),
  })
}
