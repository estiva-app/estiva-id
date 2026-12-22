/**
 * The signer page's life in an app's frame (deabcb2d): who is signed in, when
 * that is checked, and the requests held while the key is locked.
 *
 * The sign-in is checked when the page loads, when the app's tab comes back
 * into view, every few minutes whether the tab is in view or not, and before
 * answering a request when the last check is that old (Miky, 11 Dec 2026:
 * after "Sign out other devices" the other device stops signing within
 * minutes once online, an open tab in the background included). The key is wiped only on a definite answer: signed out
 * (401), or another person signed in. A network error, a server error or an
 * offline open keeps the key and the last known sign-in.
 *
 * When a check finds the sign-in ended, the app that framed this page hears it
 * unasked, `{ error: "not_signed_in" }` with no id (8f51dd07; SPEC §4.3), so it
 * shows its sign-in screen at once even when it has nothing to ask: Leaf, back
 * in view with nothing to read, kept showing the page until its next read. Only
 * an app this page has answered hears it, and only when a sign-in it answered
 * for ends.
 */
import {
  type Limits,
  type OpenKey,
  type Reply,
  type Request,
  type SignIn,
  answer,
  appAt,
} from './signer'

/** How often the sign-in is checked, and how old a check may be when a request is answered. */
export const CHECK_EVERY_MS = 3 * 60_000

/**
 * The requests answered as a person: who they are, signing and encrypting. A page is answered as one person for
 * its whole life (NIP-46: a connection is one person's); `connect` and `ping` are not answered as anyone.
 */
const ACTS_AS_PERSON = new Set(['get_public_key', 'sign_event', 'nip44_encrypt', 'nip44_decrypt'])

/** A "signed out" this old is checked again before it refuses a request: the person may have signed back in. */
export const RECHECK_SIGNED_OUT_MS = 10_000

export type LimitsAnswer =
  | { kind: 'signed-in'; limits: Limits }
  /** `half`: the phone's half when this was asked, the only one a sign-out may drop (`wipe`). */
  | { kind: 'signed-out'; half?: string | null }
  | { kind: 'unknown' }

/** Told unasked when the sign-in ends: no id, since it answers no request (an app may send any id, "" included). */
export interface SignedOutNotice {
  error: 'not_signed_in'
}

export interface FrameDeps {
  fetchLimits: () => Promise<LimitsAnswer>
  openKey: () => Promise<OpenKey | undefined>
  wipe: (half?: string | null) => Promise<void>
  unlockUrl: (appName: string) => string
  /** Send a reply, or the unasked notice, to the app at `origin`. */
  post: (reply: Reply | SignedOutNotice, origin: string) => void
  now?: () => number
}

interface Held {
  request: Request
  origin: string
  /** Who was signed in when it was held: it is never answered as anyone else. */
  pubkey: string
}

export class SignerFrame {
  private signIn: SignIn = { state: 'unknown' }
  private checking: Promise<void> | undefined
  private held: Held[] = []
  private checkedAt = Number.NEGATIVE_INFINITY
  /** The app that framed this page, once it has been answered as a registered app: who hears the sign-in end. */
  private answered: string | undefined
  /**
   * The person this page first answered the app as (its `get_public_key`, signature or encryption): the only person
   * it answers as for that app (PEEKS-20; Miky, 21 Dec 2026). While another person is signed in, each such request
   * is refused as `not_signed_in`; the app starts over with a new page of this signer.
   */
  private answeredAs: string | undefined
  /** Whether the app has heard, unasked, that the person it was answered as is no longer the one signed in. */
  private toldSwitched = false

  constructor(private readonly deps: FrameDeps) {}

  private now(): number {
    return (this.deps.now ?? Date.now)()
  }

  /** Whether the last check is too old to answer a request on. */
  private stale(): boolean {
    const age = this.now() - this.checkedAt
    if (this.signIn.state === 'unknown') return true
    if (this.signIn.state === 'signed-out') return age >= RECHECK_SIGNED_OUT_MS
    return age >= CHECK_EVERY_MS
  }

  /** Who the signer believes is signed in, for tests and the probe. */
  get state(): SignIn['state'] {
    return this.signIn.state
  }

  /**
   * Check the sign-in now; concurrent callers share one check. A call during a
   * check (the key opened in another frame meanwhile) runs one more right after,
   * so what it held is not left for the next interval.
   */
  check(): Promise<void> {
    if (this.checking) {
      this.again = true
      return this.checking
    }
    this.checking = (async () => {
      do {
        this.again = false
        await this.runCheck()
      } while (this.again)
    })().finally(() => {
      this.checking = undefined
    })
    return this.checking
  }

  private again = false

  private async runCheck(): Promise<void> {
    let found: LimitsAnswer
    try {
      found = await this.deps.fetchLimits()
    } catch {
      found = { kind: 'unknown' }
    }
    this.checkedAt = this.now()
    if (found.kind === 'unknown') {
      // Keep what we knew: an offline open must not cost a passkey tap.
      if (this.signIn.state === 'unknown') return
      return this.retryHeld()
    }
    if (found.kind === 'signed-out') {
      const ended = this.signIn.state === 'signed-in'
      this.signIn = { state: 'signed-out' }
      await this.deps.wipe(found.half)
      const held = this.held
      this.held = []
      for (const { request, origin } of held) {
        this.deps.post({ id: request.id, error: 'not_signed_in' }, origin)
      }
      // Once per sign-in that ends: the app may have nothing to ask, and would not learn until it did.
      if (ended && this.answered) this.deps.post({ error: 'not_signed_in' }, this.answered)
      return
    }
    this.signIn = { state: 'signed-in', limits: found.limits }
    // Another person signed in in the app's person's place: that sign-in has ended too (SPEC §4.3), once per switch.
    if (
      this.answered &&
      this.answeredAs &&
      this.answeredAs !== found.limits.pubkey &&
      !this.toldSwitched
    ) {
      this.toldSwitched = true
      this.deps.post({ error: 'not_signed_in' }, this.answered)
    }
    // The app's person is signed in again: a later switch away is told again.
    if (this.answeredAs === found.limits.pubkey) this.toldSwitched = false
    this.settling = this.dropOtherKey(found.limits.pubkey)
    try {
      await this.settling
    } finally {
      this.settling = undefined
    }
    await this.retryHeld()
  }

  /** While a key left by another person is being dropped: a request that arrives then waits, rather than ask for a tap. */
  private settling: Promise<void> | undefined

  private async dropOtherKey(pubkey: string): Promise<void> {
    const key = await this.deps.openKey()
    // The key alone: the phone's half may be the new person's, and an old one opens nothing for them.
    if (key && key.pubkey !== pubkey) await this.deps.wipe(null)
  }

  /** The key may have opened: answer what was waiting on it. */
  async retryHeld(): Promise<void> {
    const held = this.held
    this.held = []
    for (const { request, origin, pubkey } of held) await this.handle(request, origin, pubkey)
  }

  /**
   * One request from the page that framed this one. `heldFor` marks a held
   * request being retried, with who it was held for: it is answered only once
   * the key opens, never challenged twice, and never as another person.
   */
  async handle(request: Request, origin: string, heldFor?: string): Promise<void> {
    if (heldFor === undefined && this.stale()) await this.check()
    if (heldFor === undefined) await this.settling?.catch(() => undefined)
    if (this.signIn.state === 'unknown') {
      // Never known who is signed in (offline from the start): no answer, and
      // the app keeps asking Estiva ID.
      return
    }
    if (this.signIn.state === 'signed-out') {
      this.deps.post({ id: request.id, error: 'not_signed_in' }, origin)
      return
    }
    const { limits } = this.signIn
    const app = appAt(this.signIn, origin)
    if (!app) return // not a registered app: no answer at all
    this.answered = origin
    if (ACTS_AS_PERSON.has(request.method)) {
      // A held request binds the page to the person it was held for, not to whoever is signed in by its retry.
      this.answeredAs ??= heldFor ?? limits.pubkey
      if (this.answeredAs !== limits.pubkey) {
        // Never as the person signed in since, and not even who that is: the page starts over with a new signer
        // (PEEKS-20; Miky, 21 Dec 2026). Every sign-in in Peek, Ship and Leaf loads one, via Estiva ID and back.
        this.deps.post({ id: request.id, error: 'not_signed_in' }, origin)
        return
      }
    }
    if (heldFor !== undefined && heldFor !== limits.pubkey) {
      // Another person signed in while it waited: the app asked for someone else.
      this.deps.post({ id: request.id, error: 'not_signed_in' }, origin)
      return
    }
    const { reply, waiting } = await answer(request, app, limits, {
      openKey: this.deps.openKey,
      unlockUrl: (a) => this.deps.unlockUrl(a.name.replace(/^Estiva /, '')),
    })
    if (waiting) {
      this.held.push({ request, origin, pubkey: limits.pubkey })
      if (heldFor !== undefined) return
    }
    this.deps.post(reply, origin)
  }
}
