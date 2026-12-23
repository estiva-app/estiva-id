/**
 * Remembered by this phone (PEEKS-6): Safari wipes the signer frame's storage
 * when it quits, and the key comes back from the phone's half (a cookie) and
 * Estiva ID's copy locked to it, with no tap. Each test loads the signer's
 * module afresh, as a page does.
 */
import { schnorr } from '@noble/curves/secp256k1'
import { bytesToHex } from '@noble/hashes/utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { type LimitsAnswer, SignerFrame } from './signer/frame'

const SAFARI =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1'
const CHROME =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'

/** The frame's IndexedDB: a store that keeps what it is given, until the quit replaces it. */
function memoryStore() {
  const data = new Map<string, unknown>()
  const request = (result: () => unknown) => {
    const r: { result?: unknown; onsuccess?: () => void } = {}
    queueMicrotask(() => {
      r.result = result()
      r.onsuccess?.()
    })
    return r
  }
  return {
    data,
    open: () => {
      const opening: { result?: unknown; onsuccess?: () => void } = {}
      queueMicrotask(() => {
        opening.result = {
          transaction: () => {
            const tx: { objectStore: () => unknown; oncomplete?: () => void } = {
              objectStore: () => ({
                get: (key: string) => request(() => data.get(key)),
                put: (value: unknown, key: string) => request(() => data.set(key, value)),
                delete: (key: string) => request(() => data.delete(key)),
              }),
            }
            queueMicrotask(() => queueMicrotask(() => queueMicrotask(() => tx.oncomplete?.())))
            return tx
          },
          close: () => {},
        }
        opening.onsuccess?.()
      })
      return opening
    },
  }
}

/** Estiva ID's side: the copies it keeps, and every request the signer sent. */
function estivaId() {
  const copies = new Map<string, string>()
  const sent: { method: string; url: string; body?: string }[] = []
  let signedOut = false
  const fetch = async (url: string, init: RequestInit = {}) => {
    const method = init.method ?? 'GET'
    sent.push({ method, url, ...(init.body ? { body: String(init.body) } : {}) })
    const id = url.split('/').pop() ?? ''
    if (method === 'PUT') copies.set(id, String(init.body))
    if (method === 'DELETE') copies.delete(id)
    if (method === 'GET') {
      const copy = signedOut ? undefined : copies.get(id)
      return copy ? new Response(copy, { status: 200 }) : new Response('', { status: 404 })
    }
    return new Response(null, { status: 204 })
  }
  const signOut = () => {
    signedOut = true
  }
  return { copies, sent, fetch, signOut }
}

/** The signer framed by Peek, on `agent`, with Estiva ID's cookies as the browser keeps them. */
function framed(
  agent: string,
  cookies: Record<string, string>,
  store: ReturnType<typeof memoryStore>,
  server: ReturnType<typeof estivaId>,
) {
  vi.stubGlobal('window', { parent: {} })
  vi.stubGlobal('navigator', { userAgent: agent })
  vi.stubGlobal('location', { protocol: 'https:' })
  vi.stubGlobal('BroadcastChannel', undefined)
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: () => {}, removeItem: () => {} })
  vi.stubGlobal('document', {
    get cookie() {
      return Object.entries(cookies)
        .map(([k, v]) => `${k}=${v}`)
        .join('; ')
    },
    set cookie(line: string) {
      const [pair, ...attrs] = line.split('; ')
      const at = (pair ?? '').indexOf('=')
      const name = (pair ?? '').slice(0, at)
      if (attrs.includes('Max-Age=0')) delete cookies[name]
      else cookies[name] = (pair ?? '').slice(at + 1)
    },
  })
  vi.stubGlobal('indexedDB', { open: store.open })
  vi.stubGlobal('fetch', server.fetch)
}

type Opened = Awaited<ReturnType<typeof import('./deviceKey')['openSecret']>>
/** The key a read gave; a store that did not answer is a failure here. */
function key(opened: Opened) {
  if (opened === 'no-answer') throw new Error('the store did not answer')
  return opened
}

/** The signer's module as a fresh page loads it. */
async function signerPage() {
  vi.resetModules()
  return import('./deviceKey')
}

const secretKey = schnorr.utils.randomPrivateKey()
const pubkey = bytesToHex(schnorr.getPublicKey(secretKey))

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('the key, after Safari quits', () => {
  it('comes back from the phone’s half and Estiva ID’s copy, with no tap, and is kept in the frame again', async () => {
    const cookies: Record<string, string> = {}
    const server = estivaId()
    framed(SAFARI, cookies, memoryStore(), server)
    const first = await signerPage()
    await first.keep(secretKey)
    expect(key(await first.openSecret())?.pubkey).toBe(pubkey)
    await vi.waitFor(() => expect(cookies.estiva_half).toBeDefined())

    // Safari quits: the frame's storage is new and empty, the cookie stays.
    const afterQuit = memoryStore()
    framed(SAFARI, cookies, afterQuit, server)
    const opened = key(await (await signerPage()).openSecret())
    expect(opened?.pubkey).toBe(pubkey)
    expect(bytesToHex(opened?.secretKey ?? new Uint8Array())).toBe(bytesToHex(secretKey))
    expect(afterQuit.data.has('current')).toBe(true)
  })

  it('never sends the phone’s half to Estiva ID: the copy it keeps does not hold it', async () => {
    const cookies: Record<string, string> = {}
    const server = estivaId()
    framed(SAFARI, cookies, memoryStore(), server)
    const page = await signerPage()
    await page.keep(secretKey)
    await page.openSecret()
    await vi.waitFor(() => expect(cookies.estiva_half).toBeDefined())
    const half = (cookies.estiva_half ?? '').split('.')[1] ?? ''
    expect(half.length).toBeGreaterThan(40)
    expect(server.sent.map((r) => r.body ?? '').join(' ')).not.toContain(half)
    expect(server.sent.map((r) => r.body ?? '').join(' ')).not.toContain(bytesToHex(secretKey))
  })

  it('asks for a tap once the person signed out: both halves are gone', async () => {
    const cookies: Record<string, string> = {}
    const server = estivaId()
    framed(SAFARI, cookies, memoryStore(), server)
    const page = await signerPage()
    await page.keep(secretKey)
    await page.openSecret()
    await vi.waitFor(() => expect(cookies.estiva_half).toBeDefined())
    const id = (cookies.estiva_half ?? '').split('.')[0] ?? ''
    await page.wipe()
    expect(cookies.estiva_half).toBeUndefined()
    expect(server.sent).toContainEqual({ method: 'DELETE', url: `/signer-copies/${id}` })

    framed(SAFARI, cookies, memoryStore(), server)
    expect(await (await signerPage()).openSecret()).toBeUndefined()
  })

  it('asks for a tap when Estiva ID no longer holds the copy (signed out elsewhere), and drops the half', async () => {
    const cookies: Record<string, string> = {}
    const server = estivaId()
    framed(SAFARI, cookies, memoryStore(), server)
    const page = await signerPage()
    await page.keep(secretKey)
    await page.openSecret()
    await vi.waitFor(() => expect(cookies.estiva_half).toBeDefined())
    server.signOut()

    framed(SAFARI, cookies, memoryStore(), server)
    expect(await (await signerPage()).openSecret()).toBeUndefined()
    expect(cookies.estiva_half).toBeUndefined()
  })
})

describe('one tap on Estiva ID’s own page (PEEKS-24)', () => {
  /** An iPhone right after that tap: the key is in the page's own storage, which its hidden frame shares. */
  async function signedInByTap(
    cookies: Record<string, string>,
    server: ReturnType<typeof estivaId>,
  ) {
    framed(SAFARI, cookies, memoryStore(), server)
    const page = await signerPage()
    await page.keep(secretKey)
    await page.rememberThisPhone()
  }

  it('opens the key in an app’s frame that never held it, with no tap there', async () => {
    const cookies: Record<string, string> = {}
    const server = estivaId()
    await signedInByTap(cookies, server)

    framed(SAFARI, cookies, memoryStore(), server)
    expect(key(await (await signerPage()).openSecret())?.pubkey).toBe(pubkey)
  })

  it('replaces a half left by an earlier sign-in, whose copy is gone', async () => {
    const cookies: Record<string, string> = {}
    await signedInByTap(cookies, estivaId())
    // The earlier sign-in ended: Estiva ID holds none of its copies.
    const server = estivaId()
    await signedInByTap(cookies, server)

    framed(SAFARI, cookies, memoryStore(), server)
    expect(key(await (await signerPage()).openSecret())?.pubkey).toBe(pubkey)
  })

  it('survives another open app that was still asking with the old half', async () => {
    const cookies: Record<string, string> = {}
    await signedInByTap(cookies, estivaId())
    const oldHalf = cookies.estiva_half

    // Ship's tab asks with the old half; the new sign-in lands before the answer.
    const server = estivaId()
    let answer = () => {}
    const held = new Promise<void>((resolve) => {
      answer = resolve
    })
    framed(SAFARI, cookies, memoryStore(), {
      ...server,
      fetch: async (url, init) => {
        await held
        return server.fetch(url, init)
      },
    })
    const ship = await signerPage()
    const asking = ship.openSecret()
    // Its request is out once the empty store has answered.
    await vi.waitFor(() => expect(cookies.estiva_half).toBe(oldHalf))
    for (let turn = 0; turn < 20; turn++) await Promise.resolve()
    cookies.estiva_half = `${'a'.repeat(32)}.${'A'.repeat(43)}`
    answer()
    expect(await asking).toBeUndefined()
    expect(cookies.estiva_half).toBe(`${'a'.repeat(32)}.${'A'.repeat(43)}`)
  })
})

describe('on a browser that keeps the frame’s storage', () => {
  it('keeps no copy at Estiva ID and no half in a cookie (Chrome)', async () => {
    const cookies: Record<string, string> = {}
    const server = estivaId()
    framed(CHROME, cookies, memoryStore(), server)
    const page = await signerPage()
    await page.keep(secretKey)
    expect(key(await page.openSecret())?.pubkey).toBe(pubkey)
    expect(server.sent).toEqual([])
    expect(cookies).toEqual({})
  })
})

describe('an app that was open before the new sign-in (PEEKS-24)', () => {
  const NEW_HALF = `${'a'.repeat(32)}.${'A'.repeat(43)}`

  /** The signer in that app's page, checking who is signed in. */
  async function checks(fetchLimits: () => Promise<LimitsAnswer>) {
    const page = await signerPage()
    const signer = new SignerFrame({
      fetchLimits,
      openKey: page.openSecret,
      wipe: page.wipe,
      unlockUrl: () => '',
      post: () => {},
    })
    await signer.check()
    return page
  }

  it('drops the first person’s key and opens the second person’s, with no second tap', async () => {
    const cookies: Record<string, string> = {}
    const server = estivaId()
    const ship = memoryStore()
    framed(SAFARI, {}, ship, server)
    await (await signerPage()).keep(secretKey)

    // Another person signs in on this phone, which keeps their half.
    const other = schnorr.utils.randomPrivateKey()
    const second = bytesToHex(schnorr.getPublicKey(other))
    framed(SAFARI, cookies, memoryStore(), server)
    const peek = await signerPage()
    await peek.keep(other)
    await peek.openSecret()
    await vi.waitFor(() => expect(cookies.estiva_half).toBeDefined())
    const half = cookies.estiva_half

    framed(SAFARI, cookies, ship, server)
    const page = await checks(async () => ({
      kind: 'signed-in',
      limits: {
        pubkey: second,
        deviceKeys: true,
        delegated: false,
        deployment: { nip98UrlPrefixes: [], relayAuthUrls: [] },
        apps: [],
      },
    }))
    expect(cookies.estiva_half).toBe(half)
    expect(key(await page.openSecret())?.pubkey).toBe(second)
  })

  it('keeps the key a tap just opened when it hears late that the earlier sign-in ended (PEEKS-32)', async () => {
    framed(CHROME, {}, memoryStore(), estivaId())
    const page = await signerPage()
    await page.keep(secretKey)
    const kept = Date.now()
    // Asked before the tap and answered after it: the key belongs to the new sign-in.
    await checks(async () => ({ kind: 'signed-out', half: null, askedAt: kept - 5_000 }))
    expect(key(await page.openSecret())?.pubkey).toBe(pubkey)
    // Asked after it: that sign-in has ended.
    await checks(async () => ({ kind: 'signed-out', half: null, askedAt: kept + 1 }))
    expect(key(await page.openSecret())).toBeUndefined()
  })

  it('leaves the new half alone when it hears late that the earlier sign-in ended', async () => {
    const cookies: Record<string, string> = {}
    framed(SAFARI, cookies, memoryStore(), estivaId())
    const before = await signerPage()
    await before.keep(secretKey)
    await before.openSecret()
    await vi.waitFor(() => expect(cookies.estiva_half).toBeDefined())
    const asked = cookies.estiva_half ?? null

    await checks(async () => {
      cookies.estiva_half = NEW_HALF // signed in again while the answer was on its way
      return { kind: 'signed-out', half: asked }
    })
    expect(cookies.estiva_half).toBe(NEW_HALF)
  })

  it.each([
    ['brings its key back', 'GET'],
    ['saves its own copy', 'PUT'],
  ])('leaves the new half alone when it %s slowly', async (_, slow) => {
    const cookies: Record<string, string> = {}
    const server = estivaId()
    const store = memoryStore()
    framed(SAFARI, cookies, store, server)
    const before = await signerPage()
    await before.keep(secretKey)
    if (slow === 'GET') {
      await before.openSecret()
      await vi.waitFor(() => expect(cookies.estiva_half).toBeDefined())
    }

    let answer = () => {}
    const held = new Promise<void>((resolve) => {
      answer = resolve
    })
    const out = new Promise<void>((sent) => {
      framed(SAFARI, cookies, slow === 'GET' ? memoryStore() : store, {
        ...server,
        fetch: async (url, init) => {
          const response = await server.fetch(url, init)
          if ((init?.method ?? 'GET') === slow) {
            sent()
            await held
          }
          return response
        },
      })
    })
    const page = await signerPage()
    const done = page.openSecret()
    await out
    cookies.estiva_half = NEW_HALF
    answer()
    await done
    await new Promise((resolve) => setImmediate(resolve))
    expect(cookies.estiva_half).toBe(NEW_HALF)
  })
})
