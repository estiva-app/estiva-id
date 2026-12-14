/**
 * The key test's signer frame (PEEKS-1), served at `/key-test/frame` and the
 * only Estiva ID page that Peek, Ship and Leaf may show inside theirs.
 *
 * As a signer (`?mode=signer`) it answers in Nostr's remote-signer words
 * (NIP-46 method names) over `postMessage`, so the page can time the hop a
 * real signer will add. As a check (`?check=<app>`) it says whether it still
 * holds what an earlier run stored, and offers one passkey tap inside the
 * frame: on Peek always, on Ship and Leaf where nothing was kept. A tap that
 * works where nothing was kept stores this app's own copy. It only ever holds
 * a throwaway key.
 */
import { askPasskey, fingerprint, rpId } from './lock'
import {
  type EventTemplate,
  bytesToHex,
  hexToBytes,
  nip44Decrypt,
  nip44Encrypt,
  publicKeyOf,
  signEvent,
} from './signer'

const STORE = 'estiva-key-test'

/**
 * What the check looks for: 32 random bytes, the size of a key, stored the way
 * a device key would be. Not the key itself: the signer keeps that in memory.
 */
interface Stored {
  sample: string
  savedAt: number
  /** Stored by a tap inside an app, not shared from id.estiva.app. */
  own?: boolean
}

let secretKey: Uint8Array | undefined

/** Same registrable domain as this frame: the only parents it answers. */
function isOurs(origin: string): boolean {
  try {
    const url = new URL(origin)
    const domain = rpId()
    const local = domain === 'localhost' || domain === '127.0.0.1'
    if (!local && url.protocol !== 'https:') return false
    return url.hostname === domain || url.hostname.endsWith(`.${domain}`)
  } catch {
    return false
  }
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(STORE, 1)
    request.onupgradeneeded = () => request.result.createObjectStore('keys')
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })
}

async function idbGet(): Promise<Stored | undefined> {
  const db = await openDb()
  return new Promise((resolve, reject) => {
    const request = db.transaction('keys').objectStore('keys').get('throwaway')
    request.onsuccess = () => resolve(request.result as Stored | undefined)
    request.onerror = () => reject(request.error)
  })
}

async function idbPut(value: Stored): Promise<void> {
  const db = await openDb()
  return new Promise((resolve, reject) => {
    const tx = db.transaction('keys', 'readwrite')
    tx.objectStore('keys').put(value, 'throwaway')
    tx.oncomplete = () => resolve()
    tx.onerror = () => reject(tx.error)
  })
}

function lsGet(): Stored | undefined {
  try {
    const raw = localStorage.getItem(STORE)
    return raw ? (JSON.parse(raw) as Stored) : undefined
  } catch {
    return undefined
  }
}

async function store(own = false): Promise<void> {
  const value: Stored = {
    sample: bytesToHex(crypto.getRandomValues(new Uint8Array(32))),
    savedAt: Date.now(),
    ...(own ? { own } : {}),
  }
  try {
    localStorage.setItem(STORE, JSON.stringify(value))
  } catch {
    // Reported by the check, not here.
  }
  await idbPut(value).catch(() => undefined)
}

interface Request {
  id: string
  method: string
  params: string[]
}

function answer(request: Request): string {
  if (request.method === 'ping') return 'pong'
  if (!secretKey) throw new Error('no key')
  const [first = '', second = ''] = request.params
  switch (request.method) {
    case 'get_public_key':
      return publicKeyOf(secretKey)
    case 'sign_event':
      return JSON.stringify(signEvent(JSON.parse(first) as EventTemplate, secretKey))
    case 'nip44_encrypt':
      return nip44Encrypt(secretKey, first, second)
    case 'nip44_decrypt':
      return nip44Decrypt(secretKey, first, second)
    default:
      throw new Error(`unknown method ${request.method}`)
  }
}

function serveSigner(): void {
  window.addEventListener('message', async (event: MessageEvent) => {
    if (event.source !== window.parent || !isOurs(event.origin)) return
    const request = event.data as Request
    if (typeof request?.id !== 'string' || typeof request.method !== 'string') return
    let reply: { id: string; result?: string; error?: string }
    try {
      if (request.method === 'store_key') {
        // The test's own method: hand the frame its throwaway key.
        secretKey = hexToBytes(request.params[0] ?? '')
        await store()
        reply = { id: request.id, result: 'ack' }
      } else {
        reply = { id: request.id, result: answer(request) }
      }
    } catch (error) {
      reply = { id: request.id, error: error instanceof Error ? error.message : 'failed' }
    }
    window.parent.postMessage(reply, event.origin)
  })
}

/**
 * A cookie note beside the test key (PEEKS-6, 14 Dec). Safari wipes this
 * frame's storage when it quits; Estiva ID's cookies are expected to outlive
 * it, and the signer's own note did not on Miky's iPhone. Each check says
 * whether the note was there, writes it if not, and says whether the write
 * stuck, so one visit, a quit and a second visit tell refused from wiped.
 * One per app, as Safari keeps each app's frame apart; it holds a time only.
 */
function cookieName(): string | undefined {
  const parent = parentOrigin()
  return parent ? `estiva_kt_${new URL(parent).hostname.replace(/[^a-z0-9]/g, '_')}` : undefined
}

/** When the note was written, or undefined when it is not here. */
function cookieWrittenAt(): number | undefined {
  const name = cookieName()
  if (!name) return undefined
  const pair = document.cookie.split('; ').find((p) => p.startsWith(`${name}=`))
  const at = pair ? Number(pair.slice(name.length + 1)) : Number.NaN
  return Number.isFinite(at) ? at : undefined
}

function writeCookie(): void {
  const name = cookieName()
  if (!name) return
  const secure = location.protocol === 'https:' ? '; Secure' : ''
  document.cookie = `${name}=${Date.now()}; Path=/key-test; Max-Age=${7 * 86_400}; SameSite=Lax${secure}`
}

function parentOrigin(): string | undefined {
  const fromAncestors = window.location.ancestorOrigins?.[0]
  const candidate =
    fromAncestors ?? (document.referrer ? new URL(document.referrer).origin : undefined)
  return candidate && isOurs(candidate) ? candidate : undefined
}

async function post(body: Record<string, unknown>): Promise<boolean> {
  try {
    const response = await fetch('/key-test/result', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    })
    return response.ok
  } catch {
    return false
  }
}

function line(text: string): HTMLElement {
  const p = document.createElement('p')
  p.textContent = text
  document.body.append(p)
  return p
}

async function check(app: string, offerTap: boolean): Promise<void> {
  const fromLs = lsGet()
  const fromIdb = await idbGet().catch(() => undefined)
  const savedAt = fromIdb?.savedAt ?? fromLs?.savedAt
  const daysAgo = savedAt ? Math.floor((Date.now() - savedAt) / 86_400_000) : undefined
  const own = (fromIdb ?? fromLs)?.own === true
  // Said only where the frame knows which app framed it: no app, no note.
  const cookieAt = cookieWrittenAt()
  if (cookieName() && cookieAt === undefined) writeCookie()
  const cookieNote = !cookieName()
    ? {}
    : cookieAt !== undefined
      ? // Its age tells a reload (minutes) from a return after quitting Safari.
        {
          cookie: true,
          cookieMinutesAgo: Math.max(0, Math.floor((Date.now() - cookieAt) / 60_000)),
        }
      : // Written just now: whether Safari let this frame keep it at all.
        { cookie: false, cookieWrites: cookieWrittenAt() !== undefined }
  const kept = {
    localStorage: fromLs !== undefined,
    indexedDb: fromIdb !== undefined,
    daysAgo,
    ...(own ? { own } : {}),
    ...cookieNote,
  }
  const here = kept.indexedDb || kept.localStorage
  // Peek always asks for the tap. Ship and Leaf ask only where nothing was
  // kept (Safari keeps this frame's storage apart for each app), so the tap
  // can leave this app its own copy for the re-check a week later.
  const offersTap = offerTap && (app === 'peek' || !here)
  const signedIn = await post({ step: 'app-check', app, kept })
  const parent = parentOrigin()
  parent &&
    window.parent.postMessage({ keyTest: 'checked', app, kept, signedIn, offersTap }, parent)

  line(here ? 'The test key is still here.' : 'The test key is not here.')
  if (!offersTap) return

  const button = document.createElement('button')
  button.type = 'button'
  button.textContent = 'Tap your passkey here'
  document.body.append(button)
  button.addEventListener('click', async () => {
    button.disabled = true
    let tap: {
      outcome: 'works' | 'no-lock' | 'blocked' | 'failed'
      error?: string
      fingerprint?: string
      stored?: boolean
    }
    try {
      const passkey = await askPasskey()
      tap = passkey.secret
        ? { outcome: 'works', fingerprint: fingerprint(passkey.secret) }
        : { outcome: 'no-lock' }
      // Only where nothing was kept: storing again would reset how many days
      // an earlier copy has lasted.
      if (passkey.secret && !here) {
        await store(true)
        tap.stored = lsGet() !== undefined || (await idbGet().catch(() => undefined)) !== undefined
      }
    } catch (error) {
      const name = error instanceof Error ? error.name : 'Error'
      // Windows Hello fails the whole prompt when asked to lock: an answer
      // without the lock means the tap works here, the lock does not.
      const answersWithout =
        name === 'NotAllowedError' &&
        (await askPasskey(undefined, { lock: false }).then(
          () => true,
          () => false,
        ))
      tap = answersWithout
        ? { outcome: 'no-lock', error: name }
        : {
            outcome: name === 'NotAllowedError' || name === 'SecurityError' ? 'blocked' : 'failed',
            error: name,
          }
    }
    await post({ step: 'app-tap', app, tap })
    parent && window.parent.postMessage({ keyTest: 'tapped', app, tap }, parent)
    button.remove()
    line(
      tap.outcome !== 'works'
        ? 'Your passkey did not work here.'
        : tap.stored
          ? 'Your passkey works here. This app now keeps its own copy.'
          : 'Your passkey works here.',
    )
  })
}

const params = new URLSearchParams(window.location.search)
const app = params.get('check')
if (app) {
  void check(app, params.get('tap') === '1')
} else {
  serveSigner()
}
