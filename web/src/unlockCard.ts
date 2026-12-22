/**
 * Which card `/unlock` shows (PEEKS-16), from the person's passkeys and what
 * the ones tapped here answered.
 */
import type { KeyStage } from './KeyOnDevice'
import type { Credential } from './api'

export interface UnlockCard {
  stage: KeyStage
  /** Whether they have another passkey to choose; if not, saving one is the only way on. */
  others: boolean
  /** The store to name, when it is known. */
  store?: string
}

export function unlockCard(credentials: Credential[], gaveNoLock: number): UnlockCard {
  const signedInWith = credentials.find((credential) => credential.signedInWith)
  const canStillOpen = credentials.filter((credential) => !credential.cannotLock).length
  // No passkey at all is a test account's sign-in: today's card.
  const noneCan = credentials.length > 0 && canStillOpen === 0
  // Estiva ID knows one store that can't lock.
  const windowsHello = noneCan || signedInWith?.cannotLock === true
  return {
    stage: windowsHello || gaveNoLock > 0 ? 'cant-lock' : 'continue',
    others: canStillOpen > gaveNoLock,
    ...(windowsHello ? { store: 'Windows Hello' } : {}),
  }
}
