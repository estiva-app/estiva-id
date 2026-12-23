/**
 * The note a sign-out leaves on the browser for the apps it could not reach (LEAFO-12; SPEC §4.4).
 *
 * A cookie on the domain Estiva ID shares with its apps (`@estiva-app/identity`, `sign-out-note.ts`). It holds one
 * number, new at every sign-out. An app that signs somebody out writes it itself, ending in `.unheard`, because Estiva ID
 * may be out of reach: the next request to arrive here with one ends the sign-in this browser still holds, before
 * any route reads it.
 *
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/signing-out-clears-what-every-app-keeps-on-that-computer-what-you-read-and-what-you-typed.md
 */
import type { Context, MiddlewareHandler } from 'hono'
import { getCookie, setCookie } from 'hono/cookie'
import { config } from '../../config.js'
import type { AppEnv } from '../app.js'
import { endSignIn } from '../end-sign-in.js'

export const SIGN_OUT_NOTE = 'estiva_signed_out'
const NOTE = /^(\d{1,16})(\.unheard)?$/
const YEAR_S = 365 * 24 * 60 * 60

/** `estiva.app` for `id.estiva.app`; none where Estiva ID runs on one name, as on a laptop. */
function sharedDomain(): string | undefined {
  const host = new URL(config().ISSUER_URL).hostname
  const parts = host.split('.')
  if (parts.length < 2 || /^[\d.]+$/.test(host)) return undefined
  return parts.length === 2 ? host : parts.slice(1).join('.')
}

/** Heard: the number an app already wrote for this sign-out, or a new one. */
export function noteSignOut(c: Context<AppEnv>): void {
  const written = NOTE.exec(getCookie(c, SIGN_OUT_NOTE) ?? '')
  const domain = sharedDomain()
  setCookie(c, SIGN_OUT_NOTE, written?.[2] ? (written[1] as string) : String(Date.now()), {
    path: '/',
    sameSite: 'Lax',
    secure: config().NODE_ENV === 'production',
    maxAge: YEAR_S,
    ...(domain ? { domain } : {}),
  })
}

/** A sign-out pressed with no network ends here, at the first request that can. */
export const finishSignOut: MiddlewareHandler<AppEnv> = async (c, next) => {
  // `/logout` is that sign-out arriving as it should, and answers for itself.
  if (c.req.path !== '/logout' && NOTE.exec(getCookie(c, SIGN_OUT_NOTE) ?? '')?.[2]) {
    await endSignIn(c)
    noteSignOut(c)
  }
  await next()
}
