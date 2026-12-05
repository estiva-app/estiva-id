/**
 * A deadline for one route (EST-7).
 *
 * A `/sign` that Estiva ID never answered left a person's write on "Sending…"
 * for minutes: the tunnel held it open and nothing on this side ended it. Past
 * the deadline the caller gets a 503 `unavailable`, which the apps' signer reads
 * as "no answer" and retries once. The work itself is not cancelled (Postgres
 * has its own statement timeout); only the caller stops waiting for it.
 */
import type { MiddlewareHandler } from 'hono'
import { unavailable } from '../errors.js'
import type { AppEnv } from './app.js'

/** Under the apps' own 15 s wait (identity `SIGN_ANSWER_MS`), so they hear a 503 rather than give up. */
export const SIGN_DEADLINE_MS = 10_000

export function deadline(ms: number): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    let timer: ReturnType<typeof setTimeout> | undefined
    const late = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(
          unavailable(`Estiva ID did not finish within ${ms / 1000} s; try again`, {
            deadlineMs: ms,
          }),
        )
      }, ms)
    })
    const work = next()
    // The work goes on after the deadline answers; its own end is not an error.
    work.catch(() => {})
    try {
      await Promise.race([work, late])
    } finally {
      clearTimeout(timer)
    }
  }
}
