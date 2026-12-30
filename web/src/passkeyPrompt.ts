/**
 * What a passkey prompt that closed without an answer means, and asking again
 * on Windows (PEEKS-16).
 *
 * Asked for its lock, Windows Hello fails the whole prompt ("Something went
 * wrong"), and the browser reports exactly what it reports for a cancel. So on
 * Windows a sign-in whose prompt closed asks once more by itself, without the
 * lock (Miky, 22 Dec 2026): Windows Hello then signs the person in, and the
 * unlock page shows the card for a passkey that can't lock. Someone who did
 * cancel has one more prompt to dismiss. Saving a passkey does the same (Miky,
 * 30 Dec 2026, ESTI-1).
 */
import {
  type PublicKeyCredentialCreationOptionsJSON,
  startRegistration,
} from '@simplewebauthn/browser'
import { prfRequest } from './deviceKey'

/**
 * Asks for a passkey that can lock the person's key (PEEKS-17). Some places,
 * such as a security key, only make one that can when told now: made without
 * it, the passkey signs in and never opens the apps. This asks only that it be
 * able to lock, never for the lock itself, which Windows Hello refuses. Not for
 * a recovery link's passkey, which may not open the key.
 *
 * `withLock` asks for the lock too, to lock the key open here as the passkey is
 * saved (ESTI-1): only through {@link signInAsker}, which asks again without it
 * when Windows Hello refuses.
 */
export const createKeyPasskey = (
  options: PublicKeyCredentialCreationOptionsJSON,
  withLock = false,
) => {
  const extensions = { ...options.extensions, ...(withLock ? prfRequest() : { prf: {} }) }
  return startRegistration({ optionsJSON: { ...options, extensions } })
}

/** The prompt closed with no answer: cancelled, timed out, or Windows Hello asked for its lock. */
export const promptClosed = (error: unknown): boolean =>
  // By name alone: @simplewebauthn wraps the browser's error in its own class.
  error instanceof Error && (error.name === 'NotAllowedError' || error.name === 'AbortError')

const isWindows = () => /Windows/.test(navigator.userAgent)

/**
 * Asks for a sign-in tap (or a passkey being saved), and on Windows once more
 * without the lock when the first prompt closed. When that second one closes too, the next press asks
 * without the lock from the start: a browser that refuses a prompt nobody
 * clicked for would otherwise never let Windows Hello through.
 */
export function signInAsker() {
  let withoutLockNext = false
  return async <T>(tap: (withLock: boolean) => Promise<T>, asksForLock: boolean): Promise<T> => {
    const withLock = asksForLock && !withoutLockNext
    withoutLockNext = false
    try {
      return await tap(withLock)
    } catch (error) {
      if (!withLock || !promptClosed(error) || !isWindows()) throw error
    }
    try {
      return await tap(false)
    } catch (error) {
      withoutLockNext = promptClosed(error)
      throw error
    }
  }
}
