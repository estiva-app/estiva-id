/**
 * The person's key on this browser (7c249c6b).
 *
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-key-lives-only-on-their-devices-and-a-lost-key-is-replaced-not-restored.md
 *
 * A passkey's lock (WebAuthn PRF) opens the person's key here at sign-in. The
 * locked copy Estiva ID keeps is made and opened only in this page: the lock
 * itself never leaves the browser. The open key is kept in this origin's
 * IndexedDB, sealed by a WebCrypto key the page cannot export, until sign-out.
 * The signer (`/signer`, deabcb2d) reads it from here; nothing else does.
 */
import { schnorr } from '@noble/curves/secp256k1'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils'
import { type KeyProofClaim, keyProofDigest } from '../../src/domain/key-proof'

/** The lock format; the server refuses any other. */
export const LOCK_VERSION = 1

const SALT = new Uint8Array(sha256(utf8ToBytes('estiva key lock v1')))
const INFO = new Uint8Array(utf8ToBytes('estiva key lock'))
/** A copy on a plain ArrayBuffer, which WebCrypto's types ask for. */
const buf = (bytes: Uint8Array) => new Uint8Array(bytes)
// The server's sign-out page empties this store too (src/http/sign-out-pages.ts, DEVICE_KEY_DB): rename both together.
const DB = 'estiva-device-key'
const STORE = 'key'
const ENTRY = 'current'
/**
 * A plain note kept beside the sealed key: whose key, and when. A key that is
 * gone while this note stays was deleted on its own; a key that cannot be read
 * back is the browser failing to restore its sealing key (PEEKS-6, Safari).
 */
const MARK = 'kept'

/** What went wrong with the key kept here, reported once by the page that reads it. */
export type KeyTrouble =
  | 'unreadable'
  | 'undecryptable'
  | 'gone-mark-kept'
  | 'gone-store'
  | `open-failed-${ErrorKind}`
  | `read-failed-${ErrorKind}`
/** At most 12 letters: Peek reports a reason of up to 24 characters (`read-failed-` + this). */
type ErrorKind =
  | 'unknown'
  | 'invalidstate'
  | 'abort'
  | 'notfound'
  | 'notreadable'
  | 'timeout'
  | 'dataclone'
  | 'quota'
  | 'version'
  | 'other'

/** A browser's error, as a word the app may put in a report (no message text: it can carry anything). */
function errorKind(error: unknown): ErrorKind {
  const name = error instanceof DOMException ? error.name : ''
  const kinds: Record<string, ErrorKind> = {
    UnknownError: 'unknown',
    InvalidStateError: 'invalidstate',
    AbortError: 'abort',
    NotFoundError: 'notfound',
    NotReadableError: 'notreadable',
    TimeoutError: 'timeout',
    TransactionInactiveError: 'invalidstate',
    DataCloneError: 'dataclone',
    QuotaExceededError: 'quota',
    VersionError: 'version',
  }
  return kinds[name] ?? 'other'
}
let reportTrouble: (what: KeyTrouble) => void = () => {}

/**
 * Who hears of {@link KeyTrouble}: the signer page, which tells the app on the
 * Continue card's address. It reports nothing to Estiva ID itself
 * (a-persons-key-lives-only-on-their-devices…: "the signer reports nothing back").
 */
export function onKeyTrouble(report: (what: KeyTrouble) => void): void {
  reportTrouble = report
}

export interface LockedCopy {
  pubkey: string
  version: number
  iv: string
  ciphertext: string
}

/**
 * What `/auth/login/verify` and `/auth/reauth/verify` add for a tap that carried
 * the lock. `proof`: a one-time challenge for the opened key to sign (ESTI-1).
 * With neither a copy nor the key, only a browser that holds the key can lock it
 * for this passkey.
 */
export interface DeviceKeyAnswer {
  credential: string
  proof: string
  locked?: LockedCopy
  handOver?: { secretKey: string; pubkey: string }
}

/** The challenge a {@link DeviceKeyAnswer} gave, signed with the person's key. */
export interface KeyProof {
  challenge: string
  signature: string
}

/** What the page tells Estiva ID about the copy of a key: see `api.ts`. */
export interface CopyReports {
  /** `kept`: the passkey has a copy that has opened the key before, and that one stays. */
  save: (
    credential: string,
    copy: LockedCopy,
    proof: KeyProof,
  ) => Promise<{ outcome: 'saved' | 'kept' }>
  /** The stored copy opened: said without waiting, so a sign-in is never held up. */
  opened: (credential: string, proof: KeyProof) => unknown
  didNotOpen: (credential: string, challenge: string) => Promise<unknown>
}

/** The extension that asks a passkey for its lock. */
export const prfRequest = () => ({ prf: { eval: { first: SALT } } })

/** The lock a passkey answered with, if it did. */
export function prfSecret(results: unknown): Uint8Array | undefined {
  const first = (results as { prf?: { results?: { first?: ArrayBuffer | Uint8Array } } } | null)
    ?.prf?.results?.first
  if (!first) return undefined
  return new Uint8Array(first instanceof Uint8Array ? first : new Uint8Array(first))
}

/** A copy of client extension results with the lock taken out, for the server. */
export function withoutLock<T extends { clientExtensionResults?: object }>(response: T): T {
  if (!response.clientExtensionResults) return response
  const { prf: _drop, ...rest } = response.clientExtensionResults as Record<string, unknown>
  return { ...response, clientExtensionResults: rest }
}

const b64u = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '')
const fromB64u = (text: string) => {
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/')
  return Uint8Array.from(atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4)), (c) => c.charCodeAt(0))
}

async function lockKeyFrom(secret: Uint8Array, info = INFO): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey('raw', buf(secret), 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: SALT, info },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

/** Binds a copy to the key it holds and to its passkey, so it cannot be moved. */
const aad = (pubkey: string, credential: string) =>
  buf(utf8ToBytes(`estiva key lock v${LOCK_VERSION}:${pubkey}:${credential}`))

export const pubkeyOf = (secretKey: Uint8Array) => bytesToHex(schnorr.getPublicKey(secretKey))

export async function lock(
  secret: Uint8Array,
  secretKey: Uint8Array,
  credential: string,
): Promise<LockedCopy> {
  const pubkey = pubkeyOf(secretKey)
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const sealed = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad(pubkey, credential) },
    await lockKeyFrom(secret),
    buf(secretKey),
  )
  return { pubkey, version: LOCK_VERSION, iv: b64u(iv), ciphertext: b64u(new Uint8Array(sealed)) }
}

/** Open a locked copy; throws when the lock, the passkey or the key do not match. */
export async function open(
  secret: Uint8Array,
  copy: LockedCopy,
  credential: string,
): Promise<Uint8Array> {
  if (copy.version !== LOCK_VERSION) throw new Error('Unknown lock version')
  const plain = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromB64u(copy.iv), additionalData: aad(copy.pubkey, credential) },
      await lockKeyFrom(secret),
      fromB64u(copy.ciphertext),
    ),
  )
  if (pubkeyOf(plain) !== copy.pubkey) throw new Error('The locked copy holds another key')
  return plain
}

const prove = (
  secretKey: Uint8Array,
  challenge: string,
  credential: string,
  claim: KeyProofClaim,
): KeyProof => ({
  challenge,
  signature: bytesToHex(schnorr.sign(keyProofDigest(challenge, credential, claim), secretKey)),
})

async function lockAndSave(
  secret: Uint8Array,
  secretKey: Uint8Array,
  { credential, proof }: Pick<DeviceKeyAnswer, 'credential' | 'proof'>,
  save: CopyReports['save'],
): Promise<boolean> {
  const copy = await lock(secret, secretKey, credential)
  const proven = prove(secretKey, proof, credential, { made: copy })
  return (await save(credential, copy, proven)).outcome === 'saved'
}

/**
 * Lock the key this browser already holds to another of the person's passkeys,
 * with no help from Estiva ID (ESTI-1). False when it does not hold theirs, or
 * Estiva ID kept another copy.
 */
export async function lockHeldKey(
  secret: Uint8Array,
  answer: Pick<DeviceKeyAnswer, 'credential' | 'proof'>,
  signedIn: string,
  save: CopyReports['save'],
): Promise<boolean> {
  const held = await openSecret()
  if (!held || held === 'no-answer') return false
  try {
    if (pubkeyOf(held.secretKey) !== signedIn) return false
    return await lockAndSave(secret, held.secretKey, answer, save)
  } finally {
    held.secretKey.fill(0)
  }
}

// --- Kept on this browser -----------------------------------------------------

interface Entry {
  pubkey: string
  seal: CryptoKey
  iv: Uint8Array
  sealed: ArrayBuffer
}

function db(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB, 1)
    request.onupgradeneeded = () => request.result.createObjectStore(STORE)
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })
}

async function run<T>(
  mode: IDBTransactionMode,
  op: (store: IDBObjectStore) => IDBRequest,
): Promise<T> {
  const conn = await db()
  try {
    return await new Promise<T>((resolve, reject) => {
      const request = op(conn.transaction(STORE, mode).objectStore(STORE))
      request.onsuccess = () => resolve(request.result as T)
      request.onerror = () => reject(request.error)
    })
  } finally {
    conn.close()
  }
}

/** Keep the open key here, sealed by a key this page can use but never export. */
export async function keep(secretKey: Uint8Array): Promise<string> {
  const seal = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ])
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, seal, buf(secretKey))
  const pubkey = pubkeyOf(secretKey)
  // The key and its note together: a signer reading meanwhile sees both or neither.
  await writeTogether((store) => {
    store.put({ pubkey, seal, iv, sealed } satisfies Entry, ENTRY)
    store.put({ pubkey, at: Date.now() }, MARK)
  })
  setWitness(true)
  announce()
  return pubkey
}

/**
 * The open key itself, for the signer page (deabcb2d) and nothing else: the
 * one place on this origin that signs with it. Undefined when none is open.
 *
 * `'no-answer'` when the store said nothing in time: a loaded computer can take
 * seconds to open it, and the key is most likely there (PEE-107: Edge, 18 Dec
 * 2026, asked for a passkey tap it did not need). Never the same as "no key".
 */
export async function openSecret(): Promise<
  { pubkey: string; secretKey: Uint8Array } | 'no-answer' | undefined
> {
  const found = await readKeyAndMark()
  if (found.silent) return 'no-answer'
  if (found.failed) {
    // The store would not open or be read, twice: said, never taken for "no key".
    reportTrouble(`${found.failed.at}-failed-${errorKind(found.failed.error)}`)
    return undefined
  }
  if (found.unreadable) {
    // There, but the browser cannot give it back (its sealing key did not
    // survive). Left alone: the next tap's keep() writes over it.
    reportTrouble('unreadable')
    return undefined
  }
  const { entry } = found
  if (!entry) {
    // Safari's quit wiped this frame's storage: the phone's half and Estiva ID's copy bring the key back.
    const recalled = await recall()
    if (recalled) {
      const pubkey = await keep(recalled).catch(() => pubkeyOf(recalled))
      return { pubkey, secretKey: recalled }
    }
    if (found.mark) {
      reportTrouble('gone-mark-kept')
      // Said once: both notes go, so the next read finds nothing to say.
      setWitness(false)
      await run('readwrite', (store) => store.delete(MARK)).catch(() => undefined)
    } else if (witnessed()) {
      // The whole store went or was emptied, while this page's plain storage kept its note.
      reportTrouble('gone-store')
      setWitness(false)
    }
    return undefined
  }
  try {
    const secretKey = new Uint8Array(
      await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf(entry.iv) }, entry.seal, entry.sealed),
    )
    rememberOnce(secretKey)
    return { pubkey: entry.pubkey, secretKey }
  } catch {
    reportTrouble('undecryptable')
    return undefined
  }
}

interface KeyRead {
  entry?: Entry
  mark?: unknown
  unreadable?: boolean
  /** The store could not be opened or read: never the same as "no key". */
  failed?: { at: 'open' | 'read'; error: unknown }
  /** The store has not answered yet, neither way. */
  silent?: true
}

/** Before the one retry of a failed read: iOS Safari's lost IndexedDB connection comes back on a fresh one. */
const RETRY_READ_MS = 300

/**
 * The key and its note, read in one transaction so another tab's keep() is
 * seen whole or not at all. A failed or unanswered read is tried once more.
 */
async function readKeyAndMark(): Promise<KeyRead> {
  const first = await readInTime()
  if (!first.failed && !first.silent) return first
  await new Promise((resolve) => setTimeout(resolve, RETRY_READ_MS))
  return readInTime()
}

/** An open can hang (WebKit) or take long (a loaded computer): the signer goes on with its checks meanwhile. */
const READ_WITHIN_MS = 3_000

function readInTime(): Promise<KeyRead> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve({ silent: true }), READ_WITHIN_MS)
    void readOnce().then((read) => {
      clearTimeout(timer)
      resolve(read)
    })
  })
}

async function readOnce(): Promise<KeyRead> {
  let conn: IDBDatabase
  try {
    conn = await db()
  } catch (error) {
    return { failed: { at: 'open', error } }
  }
  try {
    return await new Promise<KeyRead>((resolve) => {
      const out: KeyRead = {}
      const tx = conn.transaction(STORE, 'readonly')
      const store = tx.objectStore(STORE)
      const entry = store.get(ENTRY)
      entry.onsuccess = () => {
        out.entry = entry.result as Entry | undefined
      }
      entry.onerror = (event) => {
        // A value the browser cannot rebuild fails this request alone; a lost
        // connection (iOS) is a failed read, tried again.
        event.preventDefault()
        const kind = errorKind(entry.error)
        if (kind === 'unknown' || kind === 'invalidstate')
          out.failed = { at: 'read', error: entry.error }
        else out.unreadable = true
      }
      const mark = store.get(MARK)
      mark.onsuccess = () => {
        out.mark = mark.result
      }
      mark.onerror = (event) => event.preventDefault()
      tx.oncomplete = () => resolve(out)
      // The whole read failed: not a missing key.
      tx.onabort = () => resolve({ failed: { at: 'read', error: tx.error } })
    })
  } catch (error) {
    return { failed: { at: 'read', error } }
  } finally {
    conn.close()
  }
}

/** Delete the key and its note together, whatever state they are in. */
async function forget(half: string | null): Promise<void> {
  // First: a signer in another tab that sees the emptied store must not see the note still set.
  setWitness(false)
  forgetHalf(half)
  try {
    await writeTogether((store) => {
      store.delete(ENTRY)
      store.delete(MARK)
    })
  } catch {
    // No store means nothing to forget.
  }
}

/**
 * A second note that a key is kept here, outside the key's own store
 * (PEEKS-6): on Miky's iPhone a plain value in this page's storage outlived a
 * Safari restart while the key did not. When the store comes back new or empty
 * and this note is still here, the store itself was dropped.
 */
const WITNESS = 'estiva.deviceKey.kept'

function setWitness(kept: boolean): void {
  try {
    if (kept) localStorage.setItem(WITNESS, '1')
    else localStorage.removeItem(WITNESS)
  } catch {
    // No storage: the reason is simply not told.
  }
}

function witnessed(): boolean {
  try {
    return localStorage.getItem(WITNESS) === '1'
  } catch {
    return false
  }
}

/** Several writes in one transaction: all of them land, or none. */
async function writeTogether(ops: (store: IDBObjectStore) => void): Promise<void> {
  const conn = await db()
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = conn.transaction(STORE, 'readwrite')
      ops(tx.objectStore(STORE))
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error)
      tx.onabort = () => reject(tx.error)
    })
  } finally {
    conn.close()
  }
}

/**
 * Tell the other pages of this origin, in this browser's same storage, that
 * the key opened or was wiped: the signer in an app's frame answers the
 * request it held as "locked" as soon as the Continue card opens the key.
 */
// The server's sign-out page posts on it too (src/http/sign-out-pages.ts, DEVICE_KEY_CHANNEL): rename both together.
const CHANNEL = 'estiva-device-key'

// --- Remembered by this phone (PEEKS-6) -----------------------------------------
//
// Safari, and every browser on iPhone, wipes this frame's storage inside an
// app's page when it quits, while Estiva ID's cookies outlive the quit. So the
// signer keeps a random half in a cookie, and Estiva ID keeps the key locked to
// it, which it cannot open: the half rides the signer page's request and is
// dropped there on arrival (src/http/middleware/device-half.ts). After a quit
// the two together bring the key back, and nothing asks for a tap. A week
// without use, cleared history or a sign-out loses a half, and a tap is asked.
//
// The tap that signs a person in happens on Estiva ID's own page, whose storage
// no app's frame shares, and only a page at HALF_PATH can write the half. So
// that page loads the signer once in a frame of its own (rememberPhone.ts), and
// the apps open with no tap of their own (PEEKS-24).
//
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-key-lives-only-on-their-devices-and-a-lost-key-is-replaced-not-restored.md

/** The cookie's name; the server drops it from every request under the same one. */
const HALF = 'estiva_half'
const HALF_PATH = '/signer'
/** Safari keeps a cookie a page writes for at most 7 days: each open writes it again. */
const HALF_DAYS = 7
const HALF_INFO = new Uint8Array(utf8ToBytes('estiva device half'))
const COPY_ID = /^[0-9a-f]{32}$/

/** Binds a copy to the key it holds and to its id, so it cannot be moved. */
const copyAad = (pubkey: string, id: string) =>
  buf(utf8ToBytes(`estiva device copy v1:${pubkey}:${id}`))

/** Safari, and every browser on iPhone. */
export function isWebKit(): boolean {
  try {
    const agent = navigator.userAgent
    return /AppleWebKit\//.test(agent) && !/(Chrome|Chromium|Edg|OPR|Firefox)\//.test(agent)
  } catch {
    return false
  }
}

/** In a frame, on a browser that wipes the frame's storage when it quits (WebKit). */
function wipesOnQuit(): boolean {
  try {
    return window.parent !== window && isWebKit()
  } catch {
    return false
  }
}

function readHalf(): { id: string; half: Uint8Array; value: string } | undefined {
  try {
    const pair = document.cookie.split('; ').find((p) => p.startsWith(`${HALF}=`))
    const value = pair?.slice(HALF.length + 1) ?? ''
    const [id, half] = value.split('.')
    if (!id || !half || !COPY_ID.test(id)) return undefined
    const bytes = fromB64u(half)
    // Only a half this signer made: anything else is dropped and a new one made.
    if (bytes.length !== 32) return undefined
    return { id, half: bytes, value }
  } catch {
    return undefined
  }
}

function writeHalf(value: string | undefined): void {
  try {
    const secure = location.protocol === 'https:' ? '; Secure' : ''
    document.cookie = value
      ? `${HALF}=${value}; Path=${HALF_PATH}; Max-Age=${HALF_DAYS * 86_400}; SameSite=Lax${secure}`
      : `${HALF}=; Path=${HALF_PATH}; Max-Age=0; SameSite=Lax${secure}`
  } catch {
    // No cookies here: the key is kept as before, and a quit asks for a tap.
  }
}

/** Drop a half that opens nothing, unless a new sign-in has put another in its place meanwhile. */
function dropHalf(value: string): void {
  if (readHalf()?.value === value) writeHalf(undefined)
}

const copyUrl = (id: string) => `/signer-copies/${id}`

let remembered = false

/** Once per page: write the half again so its week starts over, or make one where there is none. */
function rememberOnce(secretKey: Uint8Array): void {
  if (remembered || !wipesOnQuit()) return
  remembered = true
  const kept = readHalf()
  if (kept) writeHalf(kept.value)
  else void remember(secretKey).catch(() => undefined)
}

/** `over`: write the half over one already here; otherwise one written meanwhile, by a new sign-in, stays. */
async function remember(secretKey: Uint8Array, over = false): Promise<void> {
  const id = bytesToHex(crypto.getRandomValues(new Uint8Array(16)))
  const half = crypto.getRandomValues(new Uint8Array(32))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const pubkey = pubkeyOf(secretKey)
  const sealed = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: copyAad(pubkey, id) },
    await lockKeyFrom(half, HALF_INFO),
    buf(secretKey),
  )
  const response = await fetch(copyUrl(id), {
    method: 'PUT',
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ pubkey, iv: b64u(iv), ciphertext: b64u(new Uint8Array(sealed)) }),
  })
  // The half is kept only once Estiva ID holds what it opens.
  if (response.ok && (over || !readHalf())) writeHalf(`${id}.${b64u(half)}`)
}

/**
 * In the frame Estiva ID's own page loads after a tap that opened the key
 * (rememberPhone.ts): a new half and copy, made for the sign-in that tap
 * started. A half already here belongs to an earlier sign-in, whose copy is
 * gone, so it is never kept.
 */
export async function rememberThisPhone(): Promise<void> {
  if (!wipesOnQuit()) return
  remembered = true
  const open = await openSecret()
  if (!open || open === 'no-answer') return
  try {
    await remember(open.secretKey, true)
  } finally {
    open.secretKey.fill(0)
  }
}

/** After a failed ask, the signer's checks wait this long before asking Estiva ID again with the same half. */
const RECALL_AGAIN_MS = 60_000
let recallFailed: { value: string; at: number } | undefined

/** The key, from the phone's half and Estiva ID's copy; undefined when either is gone. */
async function recall(): Promise<Uint8Array | undefined> {
  if (!wipesOnQuit()) return undefined
  const kept = readHalf()
  if (!kept) return undefined
  if (recallFailed?.value === kept.value && Date.now() - recallFailed.at < RECALL_AGAIN_MS)
    return undefined
  try {
    const response = await fetch(copyUrl(kept.id), { credentials: 'same-origin' })
    if (!response.ok) {
      recallFailed = { value: kept.value, at: Date.now() }
      // Gone with a sign-out or a new key: this half opens nothing now. A network error keeps it.
      if (response.status === 404 || response.status === 401) dropHalf(kept.value)
      return undefined
    }
    const copy = (await response.json()) as LockedCopy
    const secretKey = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: fromB64u(copy.iv), additionalData: copyAad(copy.pubkey, kept.id) },
        await lockKeyFrom(kept.half, HALF_INFO),
        fromB64u(copy.ciphertext),
      ),
    )
    if (pubkeyOf(secretKey) !== copy.pubkey) throw new DOMException('Another key', 'OperationError')
    remembered = true
    if (readHalf()?.value === kept.value) writeHalf(kept.value)
    return secretKey
  } catch (error) {
    recallFailed = { value: kept.value, at: Date.now() }
    // A half that does not open its copy opens nothing: dropped, so the next open makes a new one.
    // A network error keeps it.
    if (error instanceof DOMException && error.name === 'OperationError') dropHalf(kept.value)
    return undefined
  }
}

/** The half this phone keeps now, as `wipe` takes it; null when there is none. */
export const keptHalf = (): string | null => readHalf()?.value ?? null

/** Sign-out: both halves go (Estiva ID also deletes the copy with the sign-in), unless a new sign-in's is here. */
function forgetHalf(half: string | null): void {
  remembered = false
  const kept = readHalf()
  if (!kept || kept.value !== half) return
  writeHalf(undefined)
  void fetch(copyUrl(kept.id), { method: 'DELETE', credentials: 'same-origin' }).catch(
    () => undefined,
  )
}

export function announce(): void {
  try {
    const channel = new BroadcastChannel(CHANNEL)
    channel.postMessage('changed')
    channel.close()
  } catch {
    // No BroadcastChannel: the signer still checks when its tab comes back.
  }
}

/** Call `onChange` whenever another page of this origin opens or wipes the key. */
export function onKeyChange(onChange: () => void): () => void {
  try {
    const channel = new BroadcastChannel(CHANNEL)
    channel.onmessage = () => onChange()
    return () => channel.close()
  } catch {
    return () => {}
  }
}

/** Whose key is open on this browser, if any. */
export async function openPubkey(): Promise<string | undefined> {
  try {
    const entry = await run<Entry | undefined>('readonly', (store) => store.get(ENTRY))
    return entry?.pubkey
  } catch {
    return undefined
  }
}

/**
 * Whether this person's key is open and usable here. A store that does not
 * answer, or gives back a key this browser can no longer read, holds nothing.
 */
export async function holdsKeyOf(person: string): Promise<boolean> {
  const held = await openSecret()
  if (!held || held === 'no-answer') return false
  held.secretKey.fill(0)
  return held.pubkey === person
}

/** Whether the key here was kept at or after `when`. A note from the future (the clock was set back) says nothing. */
async function keptSince(when: number): Promise<boolean> {
  try {
    const mark = await run<{ at?: number } | undefined>('readonly', (store) => store.get(MARK))
    return mark?.at !== undefined && mark.at >= when && mark.at <= Date.now()
  } catch {
    return false
  }
}

/**
 * Forget the key on this browser, and the phone's half when it is still `half`:
 * a new sign-in may have written its own meanwhile, and that one stays
 * (PEEKS-24). Null leaves any half alone. `askedAt`: when Estiva ID was asked
 * and found nobody signed in. A key kept since is a newer sign-in's: a slow
 * answer from before the tap must not take it (PEEKS-32).
 */
export async function wipe(half: string | null = keptHalf(), askedAt?: number): Promise<void> {
  if (askedAt !== undefined && (await keptSince(askedAt))) return
  // Announced only when there was a key, so a page that hears its own wipe
  // (the signer) checks once more and stops, rather than wiping in a loop.
  if (!(await openPubkey())) {
    await forget(half) // an unreadable key, or only its note: nothing to announce
    return
  }
  await forget(half)
  announce()
}

/**
 * Whether to ask a passkey for its lock at sign-in. Until the key opens on
 * everyone's devices, only a browser marked for it asks (test accounts and the
 * production probe). Asking makes Windows Hello fail the whole prompt; the
 * sign-in then asks again without it (`passkeyPrompt.ts`).
 */
export function asksForLock(mode: string | undefined): boolean {
  if (mode === 'all') return true
  if (mode !== 'test') return false
  try {
    return localStorage.getItem('estiva.deviceKeys') === 'try'
  } catch {
    return false
  }
}

/**
 * Act on what the server answered a tap that carried the lock: open the locked
 * copy, or lock the key (the one handed over, or the one held here) and give
 * Estiva ID the copy. The key is kept here only if it is the signed-in person's.
 * False when there is no key to open or lock. A stored copy that does not open
 * with this passkey's lock is said, so the passkey can be made ready again.
 */
export async function receive(
  answer: DeviceKeyAnswer,
  secret: Uint8Array,
  signedIn: string,
  tell: CopyReports,
): Promise<boolean> {
  const { credential, proof, locked, handOver } = answer
  if (locked) {
    let secretKey: Uint8Array
    try {
      secretKey = await open(secret, locked, credential)
    } catch (error) {
      if (await lockHeldKey(secret, answer, signedIn, tell.save).catch(() => false)) return true
      await tell.didNotOpen(credential, proof).catch(() => undefined)
      throw error
    }
    try {
      if (pubkeyOf(secretKey) !== signedIn) throw new Error('The key is not the signed-in person’s')
      await keep(secretKey)
      tell.opened(credential, prove(secretKey, proof, credential, { opened: locked.ciphertext }))
    } finally {
      secretKey.fill(0)
    }
    return true
  }
  if (!handOver) return lockHeldKey(secret, answer, signedIn, tell.save)
  const secretKey = hexToBytes(handOver.secretKey)
  try {
    const pubkey = pubkeyOf(secretKey)
    if (pubkey !== handOver.pubkey || pubkey !== signedIn) {
      throw new Error('The key handed over is not the signed-in person’s')
    }
    await keep(secretKey)
    await lockAndSave(secret, secretKey, answer, tell.save)
  } finally {
    secretKey.fill(0)
  }
  return true
}
