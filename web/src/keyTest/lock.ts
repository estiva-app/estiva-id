/**
 * Locking a throwaway key with a passkey (WebAuthn PRF), for the key test
 * (PEEKS-1). The salt is this test's own, never the one the signer will use, so
 * nothing the test learns or reports says anything about a real lock.
 */
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils'

/** The passkey's relying party: the registrable domain, so `id.` and the apps share it. */
export function rpId(): string {
  const host = window.location.hostname
  if (host === 'localhost' || host === '127.0.0.1') return host
  return host.split('.').slice(-2).join('.')
}

const SALT = new Uint8Array(sha256(utf8ToBytes('estiva key test v1')))
const INFO = new Uint8Array(utf8ToBytes('estiva key test lock'))

export type How = 'this-device' | 'other-device' | 'unknown'

export interface PasskeyAnswer {
  /** base64url of the credential id; the server looks it up, nobody shows it. */
  credentialId: string
  /** The 32-byte PRF output, or nothing when the passkey cannot lock a key. */
  secret?: Uint8Array
  how: How
  /** The prompt failed when asked to lock, and answered without (Windows Hello). */
  lockRefused?: boolean
}

function toBase64Url(bytes: ArrayBuffer): string {
  let binary = ''
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/')
  return Uint8Array.from(atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4)), (c) => c.charCodeAt(0))
}

function random(length: number): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(length))
}

/**
 * Ask a passkey for its lock. The challenge is the page's own: nothing is
 * checked by the server, so this signs nobody in.
 *
 * `lock: false` asks without the lock request. Windows Hello fails the whole
 * prompt ("Something went wrong") for a passkey that was not made to lock,
 * where other systems answer without the lock; asking again without it tells
 * that apart from a cancel.
 */
export async function askPasskey(
  credentialId?: string,
  { lock = true }: { lock?: boolean } = {},
): Promise<PasskeyAnswer> {
  const credential = (await navigator.credentials.get({
    publicKey: {
      challenge: random(32),
      rpId: rpId(),
      userVerification: 'preferred',
      allowCredentials: credentialId
        ? [{ type: 'public-key', id: fromBase64Url(credentialId) }]
        : [],
      ...(lock ? { extensions: { prf: { eval: { first: SALT } } } } : {}),
    },
  })) as PublicKeyCredential | null
  if (!credential) throw new Error('No passkey answered')
  const first = credential.getClientExtensionResults().prf?.results?.first
  return {
    credentialId: toBase64Url(credential.rawId),
    secret: first ? new Uint8Array(first as ArrayBuffer) : undefined,
    how:
      credential.authenticatorAttachment === 'platform'
        ? 'this-device'
        : credential.authenticatorAttachment === 'cross-platform'
          ? 'other-device'
          : 'unknown',
  }
}

/**
 * Make a test passkey that can lock a key, for a device whose own passkey
 * cannot. A random user id, so it never replaces the person's real passkey.
 */
export async function makeTestPasskey(): Promise<{
  credentialId: string
  prfEnabled: boolean
  aaguid: string | undefined
}> {
  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge: random(32),
      rp: { id: rpId(), name: 'Estiva ID' },
      user: {
        id: random(16),
        name: 'Estiva key test',
        displayName: 'Estiva key test (you can delete this)',
      },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
      extensions: { prf: {} },
    },
  })) as PublicKeyCredential | null
  if (!credential) throw new Error('No passkey was made')
  return {
    credentialId: toBase64Url(credential.rawId),
    prfEnabled: credential.getClientExtensionResults().prf?.enabled === true,
    aaguid: aaguidOf(credential.response as AuthenticatorAttestationResponse),
  }
}

/**
 * Who stores the new passkey (Windows Hello, a password manager, iCloud
 * Keychain…): the maker's id in its authenticator data, bytes 37–52. Missing
 * where the browser does not hand the data out, or the maker hides it (zeros).
 */
export function aaguidOf(response: AuthenticatorAttestationResponse): string | undefined {
  const data = new Uint8Array(response.getAuthenticatorData?.() ?? new ArrayBuffer(0))
  if (data.length < 53) return undefined
  const hex = Array.from(data.slice(37, 53), (b) => b.toString(16).padStart(2, '0')).join('')
  if (/^0+$/.test(hex)) return undefined
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

type SignalUnknown = (options: { rpId: string; credentialId: string }) => Promise<void>

/** Tell the browser the test passkey is unknown, so it removes it. False where it cannot. */
export async function forgetTestPasskey(credentialId: string): Promise<boolean> {
  const signal = (PublicKeyCredential as unknown as { signalUnknownCredential?: SignalUnknown })
    .signalUnknownCredential
  if (typeof signal !== 'function') return false
  try {
    await signal.call(PublicKeyCredential, { rpId: rpId(), credentialId })
    return true
  } catch {
    return false
  }
}

async function aesKey(secret: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: INFO },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

export async function lock(secret: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  const iv = random(12)
  const sealed = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    await aesKey(new Uint8Array(secret)),
    new Uint8Array(key),
  )
  const out = new Uint8Array(12 + sealed.byteLength)
  out.set(iv)
  out.set(new Uint8Array(sealed), 12)
  return out
}

/** The key again, or nothing when this lock does not open it. */
export async function unlock(
  secret: Uint8Array,
  locked: Uint8Array,
): Promise<Uint8Array | undefined> {
  try {
    const opened = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: new Uint8Array(locked.subarray(0, 12)) },
      await aesKey(new Uint8Array(secret)),
      new Uint8Array(locked.subarray(12)),
    )
    return new Uint8Array(opened)
  } catch {
    return undefined
  }
}

/** Eight hex characters that tell two locks apart, and say nothing else. */
export function fingerprint(secret: Uint8Array): string {
  return bytesToHex(sha256(secret)).slice(0, 8)
}
