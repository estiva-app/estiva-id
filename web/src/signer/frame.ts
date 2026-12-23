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
 *
 * An app on its sign-in screen hears the opposite, `{ result: "signed_in" }` with no id (PEEKS-32; SPEC §4.3): somebody
 * signed in on this browser after it was told nobody was, or in another person's place. It names nobody: the app asks.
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

/** How soon a key store that did not answer is read again (PEE-107). */
export const READ_AGAIN_MS = 1_000

/**
 * How long a request nobody was told about is kept while the store stays silent. The app gives up before this (30 s,
 * and 15 s more after it loads this page again), so a later answer would reach nobody.
 */
export const KEEP_UNTOLD_MS = 60_000

/** A "signed out" this old is checked again before it refuses a request: the person may have signed back in. */
export const RECHECK_SIGNED_OUT_MS = 10_000

export type LimitsAnswer =
  | { kind: 'signed-in'; limits: Limits }
  /** `half`: the phone's half when this was asked, the only one a sign-out may drop (`wipe`). */
  /** `askedAt`: when it was asked. A key kept since belongs to a newer sign-in, and stays. */
  | { kind: 'signed-out'; half?: string | null; askedAt?: number }
  | { kind: 'unknown' }

/** Told unasked when the sign-in ends: no id, since it answers no request (an app may send any id, "" included). */
export interface SignedOutNotice {
  error: 'not_signed_in'
}

/** Told unasked when somebody is signed in again: a hint to ask who, never proof of it. No id, as above. */
export interface SignedInNotice {
  result: 'signed_in'
}

export interface FrameDeps {
  fetchLimits: () => Promise<LimitsAnswer>
  openKey: () => Promise<OpenKey | 'no-answer' | undefined>
  wipe: (half?: string | null, askedAt?: number) => Promise<void>
  unlockUrl: (appName: string) => string
  /** Send a reply, or an unasked notice, to the app at `origin`. */
  post: (reply: Reply | SignedOutNotice | SignedInNotice, origin: string) => void
  now?: () => number
}

interface Held {
  request: Request
  origin: string
  /** Who was signed in when it was held: it is never answered as anyone else. */
  pubkey: string
  /** When it was first held. */
  since: number
  /** Whether the app was sent the challenge: once, never again. */
  told: boolean
  /** Whether it waits for the key's store to answer, not for a tap. */
  silent: boolean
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
  /** Who framed this page and asked it something, answered or not: told of a sign-in only once known as a registered app. */
  private asker: string | undefined
  /** Who the last definite check found signed in: null for nobody, undefined before the first. */
  private lastFound: string | null | undefined
  /** Somebody signed in since a check found nobody, or another person, and the app has not heard. */
  private signInUntold = false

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

  private keyGone: Promise<void> | undefined

  /** One check for every request that finds no key meanwhile: each asking for its own would put off all their answers. */
  private checkKeyGone(): Promise<void> {
    this.keyGone ??= this.check().finally(() => {
      this.keyGone = undefined
    })
    return this.keyGone
  }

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
      this.storeSilent = false // tried again, with the sign-in we know
      return this.retryHeld()
    }
    if (found.kind === 'signed-out') {
      const ended = this.signIn.state === 'signed-in'
      this.signIn = { state: 'signed-out' }
      this.lastFound = null
      await this.deps.wipe(found.half, found.askedAt)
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
    if (this.lastFound !== undefined && this.lastFound !== found.limits.pubkey)
      this.signInUntold = true
    this.lastFound = found.limits.pubkey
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
    const dropping = this.dropOtherKey(found.limits.pubkey)
    this.settling = dropping.then(() => undefined)
    let open: boolean
    try {
      open = await dropping
    } finally {
      this.settling = undefined
    }
    this.tellSignedIn(found.limits, open)
    await this.retryHeld()
  }

  /**
   * Somebody signed in again: the app hears it, once. Only when it can go on without a tap: the key is open, or never
   * opens on devices. Told earlier, a tab nobody looks at would end up on the Continue card. A page that already
   * answered as one person tells of that person only, since it would refuse to say who anybody else is.
   */
  private tellSignedIn(limits: Limits, open: boolean): void {
    if (!this.signInUntold || !this.asker || !appAt(this.signIn, this.asker)) return
    if (this.answeredAs && this.answeredAs !== limits.pubkey) return
    if (!open && limits.deviceKeys && !limits.delegated) return
    this.signInUntold = false
    this.deps.post({ result: 'signed_in' }, this.asker)
  }

  /** While a key left by another person is being dropped: a request that arrives then waits, rather than ask for a tap. */
  private settling: Promise<void> | undefined

  /**
   * The key's store did not answer when it was last read (PEE-107). Nobody knows whose key it holds, so a request that
   * needs it waits, unread, until the store answers and a check has dropped a key left by another person.
   */
  private storeSilent = false

  /** Whether the key open now is this person's. */
  private async dropOtherKey(pubkey: string): Promise<boolean> {
    const key = await this.deps.openKey()
    this.storeSilent = key === 'no-answer'
    if (key === 'no-answer' || !key) return false
    if (key.pubkey === pubkey) return true
    // The key alone: the phone's half may be the new person's, and an old one opens nothing for them.
    await this.deps.wipe(null)
    return false
  }

  /** The key may have opened: answer what was waiting on it. */
  async retryHeld(): Promise<void> {
    const held = this.held
    this.held = []
    for (const before of held) await this.attempt(before.request, before.origin, before)
  }

  private reading = false

  /** While a request waits on a store that did not answer, the store is read again; its answer runs a whole check. */
  private async readAgain(): Promise<void> {
    if (this.reading) return
    this.reading = true
    try {
      while (this.held.some((held) => held.silent)) {
        this.held = this.held.filter(
          (held) => held.told || this.now() - held.since < KEEP_UNTOLD_MS,
        )
        if (!this.held.some((held) => held.silent)) return
        // Another person may have signed in meanwhile: only a check knows whether this key is theirs.
        if ((await this.deps.openKey()) !== 'no-answer') await this.check()
        await new Promise((resolve) => setTimeout(resolve, READ_AGAIN_MS))
      }
    } finally {
      this.reading = false
    }
  }

  /** One request from the page that framed this one. */
  async handle(request: Request, origin: string): Promise<void> {
    this.asker = origin
    await this.attempt(request, origin)
  }

  /** The open key for a request; not read at all while its store is known to be silent. */
  private async keyForRequest(): Promise<OpenKey | 'no-answer' | undefined> {
    if (this.storeSilent) return 'no-answer'
    const key = await this.deps.openKey()
    if (key === 'no-answer') this.storeSilent = true
    return key
  }

  /**
   * Answer a request, or hold it. `before` is a held request being retried: it
   * is never challenged twice, and never answered as another person. `checked`:
   * the sign-in was just checked because no key was open.
   */
  private async attempt(
    request: Request,
    origin: string,
    before?: Held,
    checked = false,
  ): Promise<void> {
    const heldFor = before?.pubkey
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
      openKey: () => this.keyForRequest(),
      storeSilent: () => this.storeSilent,
      unlockUrl: (a) => this.deps.unlockUrl(a.name.replace(/^Estiva /, '')),
    })
    /**
     * A sign-out takes the key a moment before this page hears of it. Asked for a tap then, the app would go to our
     * unlock page instead of its own sign-in screen (LEAFO-12). So a key found gone is checked against the sign-in
     * first, and the request starts over with what that found: the key may have opened meanwhile, or the limits
     * changed. Not when the app already waits for a tap, and never for a held request: a check is what retries it.
     */
    if (waiting && reply && !before && !checked && !this.held.some((held) => held.told)) {
      await this.checkKeyGone()
      return this.attempt(request, origin, undefined, true)
    }
    // Reading the key can take seconds: a sign-out or another person's sign-in learnt meanwhile ends this request too.
    const now = this.signIn as SignIn
    if (now.state !== 'signed-in' || now.limits.pubkey !== limits.pubkey) {
      this.deps.post({ id: request.id, error: 'not_signed_in' }, origin)
      return
    }
    if (waiting) {
      this.held.push({
        request,
        origin,
        pubkey: limits.pubkey,
        since: before?.since ?? this.now(),
        told: before?.told === true || reply !== undefined,
        silent: reply === undefined,
      })
      if (reply === undefined) {
        void this.readAgain().catch(() => undefined)
        return
      }
      if (before?.told) return
    }
    this.deps.post(reply, origin)
  }
}
