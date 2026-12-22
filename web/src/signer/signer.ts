/**
 * The signer on the person's device (deabcb2d): what it answers, and to whom.
 *
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-key-lives-only-on-their-devices-and-a-lost-key-is-replaced-not-restored.md
 *
 * An app asks in Nostr's remote-signer words (NIP-46 method names and
 * parameters), as a browser message to this page in its frame:
 *
 *     { id, method, params: string[] }   →   { id, result } | { id, error, message? }
 *
 * - `connect` → "ack", `ping` → "pong": an app is known by its address, not a secret.
 * - `get_public_key` → the signed-in person's pubkey, key open or not. An app
 *   compares it once with its own sign-in, and treats a difference as signed out.
 * - `sign_event` [event JSON] → the signed event JSON, under `/sign`'s rules
 *   for that app (`src/domain/policy.ts`, imported here as is).
 * - `nip44_encrypt` / `nip44_decrypt` [peer, text] → the person encrypting to
 *   themselves only, as `/nip44/*` does: any other peer is refused.
 *
 * Refusals carry `/sign`'s and `/nip44/*`'s reason codes as `error`, plus
 * `not_signed_in` (the app signs in again), `peer_not_allowed`, and
 * `not_on_device` (this person's key does not open on devices yet: the app
 * keeps asking `/sign`).
 *
 * With no open key the answer is NIP-46's challenge, `{ id, result: "auth_url",
 * error: <Continue card address> }`; the request waits, and is answered with
 * its own id once the key opens. An address that is not a registered app gets
 * no answer at all.
 */
import { evaluateEncryptionPolicy, evaluateSignPolicy } from '../../../src/domain/policy'
import type { SignerApp } from '../../../src/domain/signer-apps'
import { type EventTemplate, nip44Decrypt, nip44Encrypt, signEvent } from '../keyTest/signer'

export interface Limits {
  pubkey: string
  /** Whether this person's key opens on their devices yet (`DEVICE_KEYS`). */
  deviceKeys: boolean
  /** A bot signed in as this person: it never signs here, where nothing would name the bot (PEEKS-26). */
  delegated: boolean
  deployment: { nip98UrlPrefixes: string[]; relayAuthUrls: string[] }
  apps: SignerApp[]
}

/** What the signer last learnt of the sign-in. */
export type SignIn =
  | { state: 'unknown' }
  | { state: 'signed-out' }
  | { state: 'signed-in'; limits: Limits }

export interface Request {
  id: string
  method: string
  params?: unknown[]
}

export type Reply =
  | { id: string; result: string; error?: string }
  | { id: string; error: string; message?: string }

export interface OpenKey {
  pubkey: string
  secretKey: Uint8Array
}

export interface SignerDeps {
  /** The open key on this browser, if any; `'no-answer'` while its store has not said (PEE-107). */
  openKey: () => Promise<OpenKey | 'no-answer' | undefined>
  /** Whether the key's store is known not to answer now. */
  storeSilent?: () => boolean
  /** Where an app sends the person to open the key. */
  unlockUrl: (app: SignerApp) => string
}

type Answer = { reply: Reply; waiting: boolean } | { reply?: undefined; waiting: true }

const refuse = (id: string, error: string, message?: string): Reply =>
  message ? { id, error, message } : { id, error }

function parseTemplate(raw: unknown): EventTemplate | undefined {
  if (typeof raw !== 'string') return undefined
  try {
    const value = JSON.parse(raw) as Record<string, unknown>
    if (typeof value.kind !== 'number' || !Number.isInteger(value.kind)) return undefined
    if (value.kind < 0 || value.kind > 65535) return undefined
    const tags = value.tags ?? []
    if (
      !Array.isArray(tags) ||
      !tags.every((t) => Array.isArray(t) && t.every((v) => typeof v === 'string'))
    ) {
      return undefined
    }
    const content = value.content ?? ''
    if (typeof content !== 'string') return undefined
    const createdAt = value.created_at ?? Math.floor(Date.now() / 1000)
    if (typeof createdAt !== 'number' || !Number.isInteger(createdAt) || createdAt <= 0)
      return undefined
    return { kind: value.kind, created_at: createdAt, tags: tags as string[][], content }
  } catch {
    return undefined
  }
}

/**
 * The app at `origin`, if it is one this signer answers. Undefined for an
 * address nobody registered, or one two apps registered (the server leaves
 * those out), and while the signer does not know who is signed in.
 */
export function appAt(signIn: SignIn, origin: string): SignerApp | undefined {
  if (signIn.state !== 'signed-in') return undefined
  return signIn.limits.apps.find((app) => app.origin === origin)
}

/**
 * Answer one request from `app`. Returns `waiting` with the challenge when the
 * key is not open, and `waiting` with no reply while nobody knows whether it
 * is; the caller answers the request again later.
 */
export async function answer(
  request: Request,
  app: SignerApp,
  limits: Limits,
  deps: SignerDeps,
): Promise<Answer> {
  const { id, method } = request
  const params = request.params ?? []
  const done = (reply: Reply) => ({ reply, waiting: false })

  switch (method) {
    case 'connect':
      return done({ id, result: 'ack' })
    case 'ping':
      return done({ id, result: 'pong' })
    case 'get_public_key':
      // Silent with the rest: an app that hears this answer takes the signer for reachable, and then waits 30 s for
      // a signature before it says anything (PEE-107).
      if (deps.storeSilent?.() && limits.deviceKeys && !limits.delegated) return { waiting: true }
      return done({ id, result: limits.pubkey })
    case 'sign_event': {
      const template = parseTemplate(params[0])
      if (!template) return done(refuse(id, 'bad_request', 'Expected an event template as JSON'))
      const decision = evaluateSignPolicy(
        { ...template, pubkey: limits.pubkey },
        app,
        limits.deployment.nip98UrlPrefixes,
        limits.deployment.relayAuthUrls,
      )
      if (!decision.allowed) return done(refuse(id, decision.reason, decision.message))
      const key = await keyFor(limits, deps)
      if (!key || key === 'no-answer') return locked(id, app, limits, deps, key)
      return done({ id, result: JSON.stringify(signEvent(template, key.secretKey)) })
    }
    case 'nip44_encrypt':
    case 'nip44_decrypt': {
      const decision = evaluateEncryptionPolicy(app)
      if (!decision.allowed) return done(refuse(id, decision.reason, decision.message))
      const [peer, text] = params
      if (typeof peer !== 'string' || typeof text !== 'string') {
        return done(refuse(id, 'bad_request', 'Expected [peer pubkey, text]'))
      }
      // Self-encryption only, as `/nip44/*`: a signer that decrypts for any
      // peer would read the person's direct messages for any app that asks.
      if (peer.toLowerCase() !== limits.pubkey) {
        return done(refuse(id, 'peer_not_allowed', 'Only your own data is encrypted here'))
      }
      const key = await keyFor(limits, deps)
      if (!key || key === 'no-answer') return locked(id, app, limits, deps, key)
      if (method === 'nip44_encrypt') {
        const bytes = new TextEncoder().encode(text).length
        if (bytes < 1 || bytes > 65535) {
          return done(
            refuse(id, 'invalid_plaintext', 'Plaintext must be 1 to 65535 bytes of UTF-8'),
          )
        }
        return done({ id, result: nip44Encrypt(key.secretKey, key.pubkey, text) })
      }
      try {
        return done({ id, result: nip44Decrypt(key.secretKey, key.pubkey, text) })
      } catch {
        return done(refuse(id, 'undecryptable', 'Could not decrypt that ciphertext'))
      }
    }
    default:
      return done(refuse(id, 'unknown_method', `No method ${method}`))
  }
}

/** The open key, only if it is the signed-in person's, and they signed in themselves. */
async function keyFor(
  limits: Limits,
  deps: SignerDeps,
): Promise<OpenKey | 'no-answer' | undefined> {
  if (limits.delegated) return undefined
  const key = await deps.openKey()
  if (key === 'no-answer') return key
  return key && key.pubkey === limits.pubkey ? key : undefined
}

/**
 * No open key: NIP-46's challenge, or, for a person whose key does not open on
 * devices yet or whose bot is asking, `not_on_device`, on which the app keeps
 * asking `/sign`. While the key's store has not answered, nothing is said: the
 * app reads silence as "unreachable" and waits (SPEC §4.3), where a challenge
 * would ask for a tap nobody needs.
 */
function locked(
  id: string,
  app: SignerApp,
  limits: Limits,
  deps: SignerDeps,
  key: 'no-answer' | undefined,
): Answer {
  if (!limits.deviceKeys || limits.delegated) {
    return {
      reply: refuse(id, 'not_on_device', 'This key does not open on devices yet'),
      waiting: false,
    }
  }
  if (key === 'no-answer') return { waiting: true }
  return { reply: { id, result: 'auth_url', error: deps.unlockUrl(app) } as Reply, waiting: true }
}
