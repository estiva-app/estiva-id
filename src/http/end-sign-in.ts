import type { Context } from 'hono'
import { deleteCookie, getCookie } from 'hono/cookie'
import { recordAudit } from '../domain/audit.js'
import { deviceKeysFor } from '../domain/locked-keys.js'
import { SESSION_COOKIE, type Session, peekSession, revokeSession } from '../domain/sessions.js'
import type { AppEnv } from './app.js'
import { DEVICE_HALF_COOKIE, DEVICE_HALF_PATH } from './middleware/device-half.js'

/** End the sign-in this browser holds, and answer whose it was. None is no error. */
export async function endSignIn(
  c: Context<AppEnv>,
  clientId?: string,
): Promise<Session | undefined> {
  const token = getCookie(c, SESSION_COOKIE)
  const session = token ? await peekSession(token, 'end') : undefined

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
      ...(clientId ? { actorClientId: clientId } : {}),
      action: 'session.revoke',
      outcome: 'success',
      detail: { via: 'end_session' },
      requestId: c.get('requestId'),
    })
  }
  return session
}
