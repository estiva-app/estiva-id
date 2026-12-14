/**
 * The phone's half of its key copy, dropped from every request on arrival
 * (PEEKS-6; Miky, 14 Dec 2026: "Yes, strip it on arrival").
 *
 * The signer keeps the half in a cookie it reads itself, and a browser sends a
 * cookie with each request for the page that reads it. So this runs first,
 * before anything routes, logs or stores the request: Estiva ID never reads or
 * keeps the half, and the copy it keeps (`domain/device-copies.ts`) stays
 * locked to it.
 *
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-key-lives-only-on-their-devices-and-a-lost-key-is-replaced-not-restored.md
 */
import type { MiddlewareHandler } from 'hono'

/** The cookie's name; the signer (web/src/deviceKey.ts) writes it under the same one. */
export const DEVICE_HALF_COOKIE = 'estiva_half'
/** The signer page's path. The copy itself lives at `/signer-copies/`, where this cookie never rides. */
export const DEVICE_HALF_PATH = '/signer'

export function withoutDeviceHalf(cookie: string): string {
  return cookie
    .split(';')
    .map((pair) => pair.trim())
    .filter((pair) => pair && !pair.startsWith(`${DEVICE_HALF_COOKIE}=`))
    .join('; ')
}

export const dropDeviceHalf: MiddlewareHandler = async (c, next) => {
  const cookie = c.req.raw.headers.get('cookie')
  if (cookie?.includes(`${DEVICE_HALF_COOKIE}=`)) {
    const rest = withoutDeviceHalf(cookie)
    if (rest) c.req.raw.headers.set('cookie', rest)
    else c.req.raw.headers.delete('cookie')
  }
  await next()
}
