import { schnorr } from '@noble/curves/secp256k1'
import { bytesToHex } from '@noble/hashes/utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { lock, onKeyTrouble, open, openSecret, withoutLock } from './deviceKey'

const secretKey = schnorr.utils.randomPrivateKey()
const passkeyLock = crypto.getRandomValues(new Uint8Array(32))
const credential = '7c249c6b-0000-4000-8000-000000000001'

describe('the key locked by a passkey', () => {
  it('opens again with the same passkey’s lock, as the same key', async () => {
    const copy = await lock(passkeyLock, secretKey, credential)
    expect(copy.pubkey).toBe(bytesToHex(schnorr.getPublicKey(secretKey)))
    expect(bytesToHex(await open(passkeyLock, copy, credential))).toBe(bytesToHex(secretKey))
  })

  it('does not open with another passkey’s lock', async () => {
    const copy = await lock(passkeyLock, secretKey, credential)
    const other = crypto.getRandomValues(new Uint8Array(32))
    await expect(open(other, copy, credential)).rejects.toThrow()
  })

  it('does not open once moved to another passkey or claimed for another key', async () => {
    const copy = await lock(passkeyLock, secretKey, credential)
    await expect(open(passkeyLock, copy, `${credential.slice(0, -1)}2`)).rejects.toThrow()
    await expect(
      open(passkeyLock, { ...copy, pubkey: 'f'.repeat(64) }, credential),
    ).rejects.toThrow()
  })

  it('holds no readable key: the copy’s bytes are not the key', async () => {
    const copy = await lock(passkeyLock, secretKey, credential)
    const hex = Buffer.from(copy.ciphertext, 'base64url').toString('hex')
    expect(hex).not.toContain(bytesToHex(secretKey))
  })
})

describe('the tap sent to Estiva ID', () => {
  it('carries no lock: the passkey’s lock never leaves the browser', () => {
    const tap = {
      id: 'x',
      clientExtensionResults: { prf: { results: { first: new Uint8Array(32) } }, credProps: {} },
    }
    const sent = JSON.parse(JSON.stringify(withoutLock(tap)))
    expect(sent.clientExtensionResults).toEqual({ credProps: {} })
  })
})

describe('the key kept on this browser, when its store will not open', () => {
  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
    onKeyTrouble(() => {})
  })

  it('answers with a reason when the store never answers at all, instead of hanging', async () => {
    vi.useFakeTimers()
    // WebKit's open that fires neither success nor error.
    vi.stubGlobal('indexedDB', { open: () => ({}) })
    const troubles: string[] = []
    onKeyTrouble((what) => troubles.push(what))
    const reading = openSecret()
    await vi.advanceTimersByTimeAsync(10_000)
    expect(await reading).toBeUndefined()
    expect(troubles).toEqual(['open-failed-timeout'])
  })

  it('tells the app the store would not open (after one retry), never that no key was kept', async () => {
    vi.useFakeTimers()
    // iOS Safari after a restart: "Connection to Indexed Database server lost".
    vi.stubGlobal('indexedDB', {
      open: () => {
        throw new DOMException('Connection to Indexed Database server lost', 'UnknownError')
      },
    })
    const troubles: string[] = []
    onKeyTrouble((what) => troubles.push(what))
    const reading = openSecret()
    await vi.advanceTimersByTimeAsync(1_000)
    expect(await reading).toBeUndefined()
    expect(troubles).toEqual(['open-failed-unknown'])
  })
})

describe('the key kept on this browser, after Safari quits', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    onKeyTrouble(() => {})
  })

  /** A store that opens and holds nothing: Safari's frame storage after a quit. */
  function emptyStore() {
    const request: { result?: unknown; onsuccess?: () => void } = {}
    const read = () => {
      const r: { result?: unknown; onsuccess?: () => void } = {}
      queueMicrotask(() => r.onsuccess?.())
      return r
    }
    const conn = {
      transaction: () => {
        const tx: { objectStore: () => unknown; oncomplete?: () => void } = {
          objectStore: () => ({ get: read }),
        }
        setTimeout(() => tx.oncomplete?.(), 0)
        return tx
      },
      close: () => {},
    }
    queueMicrotask(() => {
      request.result = conn
      request.onsuccess?.()
    })
    return request
  }

  it('tells the app that only Estiva ID’s cookie outlived the quit, so the key was wiped with the frame’s storage', async () => {
    vi.stubGlobal('indexedDB', { open: emptyStore })
    // The cookie Estiva ID wrote when the key was kept, read back after the quit.
    vi.stubGlobal('document', { cookie: 'other=x; estiva_key_kept=1' })
    const troubles: string[] = []
    onKeyTrouble((what) => troubles.push(what))
    expect(await openSecret()).toBeUndefined()
    expect(troubles).toEqual(['gone-cookie-kept'])
  })

  it('says nothing on a browser that never kept a key', async () => {
    vi.stubGlobal('indexedDB', { open: emptyStore })
    vi.stubGlobal('document', { cookie: 'other=x' })
    const troubles: string[] = []
    onKeyTrouble((what) => troubles.push(what))
    expect(await openSecret()).toBeUndefined()
    expect(troubles).toEqual([])
  })
})
