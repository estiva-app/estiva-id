/**
 * The signer page's life in an app's frame (deabcb2d): who is signed in, when
 * that is checked, and the requests held while the key is locked.
 *
 * The sign-in is checked when the page loads, when the app's tab comes back
 * into view, and every few minutes while it is in view (Miky, 11 Dec 2026:
 * after "Sign out other devices" the other device stops signing within
 * minutes once online). The key is wiped only on a definite answer: signed out
 * (401), or another person signed in. A network error, a server error or an
 * offline open keeps the key and the last known sign-in.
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

/** How often the sign-in is checked while an app's tab is in view. */
export const CHECK_EVERY_MS = 3 * 60_000

export type LimitsAnswer =
  | { kind: 'signed-in'; limits: Limits }
  | { kind: 'signed-out' }
  | { kind: 'unknown' }

export interface FrameDeps {
  fetchLimits: () => Promise<LimitsAnswer>
  openKey: () => Promise<OpenKey | undefined>
  wipe: () => Promise<void>
  unlockUrl: (appName: string) => string
  /** Send a reply to the app at `origin`. */
  post: (reply: Reply, origin: string) => void
}

interface Held {
  request: Request
  origin: string
}

export class SignerFrame {
  private signIn: SignIn = { state: 'unknown' }
  private checking: Promise<void> | undefined
  private held: Held[] = []

  constructor(private readonly deps: FrameDeps) {}

  /** Who the signer believes is signed in, for tests and the probe. */
  get state(): SignIn['state'] {
    return this.signIn.state
  }

  /** Check the sign-in now; concurrent callers share one check. */
  check(): Promise<void> {
    this.checking ??= this.runCheck().finally(() => {
      this.checking = undefined
    })
    return this.checking
  }

  private async runCheck(): Promise<void> {
    let found: LimitsAnswer
    try {
      found = await this.deps.fetchLimits()
    } catch {
      found = { kind: 'unknown' }
    }
    if (found.kind === 'unknown') {
      // Keep what we knew: an offline open must not cost a passkey tap.
      if (this.signIn.state === 'unknown') return
      return this.retryHeld()
    }
    if (found.kind === 'signed-out') {
      this.signIn = { state: 'signed-out' }
      await this.deps.wipe()
      const held = this.held
      this.held = []
      for (const { request, origin } of held) {
        this.deps.post({ id: request.id, error: 'not_signed_in' }, origin)
      }
      return
    }
    this.signIn = { state: 'signed-in', limits: found.limits }
    const key = await this.deps.openKey()
    if (key && key.pubkey !== found.limits.pubkey) await this.deps.wipe()
    await this.retryHeld()
  }

  /** The key may have opened: answer what was waiting on it. */
  async retryHeld(): Promise<void> {
    const held = this.held
    this.held = []
    for (const { request, origin } of held) await this.handle(request, origin, true)
  }

  /**
   * One request from the page that framed this one. `again` is a held request
   * being retried: it is answered only once the key opens, never challenged twice.
   */
  async handle(request: Request, origin: string, again = false): Promise<void> {
    if (this.signIn.state === 'unknown') await this.check()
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
    const { reply, waiting } = await answer(request, app, limits, {
      openKey: this.deps.openKey,
      unlockUrl: (a) => this.deps.unlockUrl(a.name.replace(/^Estiva /, '')),
    })
    if (waiting) {
      this.held.push({ request, origin })
      if (again) return
    }
    this.deps.post(reply, origin)
  }
}
