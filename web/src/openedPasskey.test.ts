/**
 * ESTI-1: right after "Use it now" opens the key, the list says so, however long
 * Estiva ID takes to record it. The passkey prompt is the only thing stood in
 * for besides Estiva ID, which answers from what it has recorded so far.
 */
import { schnorr } from '@noble/curves/secp256k1'
import { bytesToHex } from '@noble/hashes/utils'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { listCredentials, tapAndOpenKey } from './api'
import { keep, lock } from './deviceKey'
import { memoryStore } from './test/memoryStore'

// The page's address, which the error reports read as they load.
vi.hoisted(() => vi.stubGlobal('window', { location: { origin: 'https://id.example.test' } }))

const passkeyLock = crypto.getRandomValues(new Uint8Array(32))

vi.mock('@simplewebauthn/browser', async (original) => ({
  ...(await original<typeof import('@simplewebauthn/browser')>()),
  startAuthentication: async () => ({
    id: 'passkey',
    clientExtensionResults: { prf: { results: { first: passkeyLock.slice().buffer } } },
  }),
}))

beforeEach(() => {
  vi.stubGlobal('BroadcastChannel', undefined)
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: () => {}, removeItem: () => {} })
  vi.stubGlobal('indexedDB', { open: memoryStore().open })
})
afterEach(() => vi.unstubAllGlobals())

it('a passkey just used to open the key is listed as having opened it, without a reload', async () => {
  const secretKey = schnorr.utils.randomPrivateKey()
  const person = bytesToHex(schnorr.getPublicKey(secretKey))
  await keep(Uint8Array.from(secretKey))
  const credential = '7c249c6b-0000-4000-8000-000000000001'
  const locked = await lock(passkeyLock, secretKey, credential)

  let recorded = false
  let record = () => {}
  const arrived = new Promise<void>((resolve) => {
    record = () => {
      recorded = true
      resolve()
    }
  })
  vi.stubGlobal('fetch', async (url: string) => {
    if (url.endsWith('/me/key-opened')) {
      await arrived
      return Response.json({ ok: true })
    }
    return Response.json({ credentials: [{ id: 'one', opens: recorded ? 'opened' : 'ready' }] })
  })

  const { opened } = await tapAndOpenKey(
    { challenge: 'c' } as Parameters<typeof tapAndOpenKey>[0],
    true,
    async () => ({ deviceKey: { credential, proof: 'c'.repeat(43), locked } }),
    () => person,
    person,
  )
  expect(opened).toBe(true)
  const listed = listCredentials()
  record()
  expect((await listed).map(({ opens }) => opens)).toEqual(['opened'])
})
