/**
 * ESTI-1: a browser that holds the person's key makes another passkey ready to
 * open it, and proves to Estiva ID that it holds the key. Asserted on what
 * reaches Estiva ID: the copy, opened with that passkey's lock, and the proof,
 * checked against the person's public key.
 */
import { schnorr } from '@noble/curves/secp256k1'
import { bytesToHex } from '@noble/hashes/utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { type KeyProofClaim, keyProofDigest } from '../../src/domain/key-proof'
import { type KeyProof, type LockedCopy, keep, lock, open, receive } from './deviceKey'
import { memoryStore } from './test/memoryStore'

const secretKey = schnorr.utils.randomPrivateKey()
const person = bytesToHex(schnorr.getPublicKey(secretKey))
const passkeyLock = crypto.getRandomValues(new Uint8Array(32))
const credential = '7c249c6b-0000-4000-8000-000000000001'
const proof = 'c'.repeat(43)

/** What Estiva ID is told after a tap. */
function estivaId(outcome: 'saved' | 'kept' = 'saved') {
  const saved: { copy: LockedCopy; proof: KeyProof }[] = []
  const opened: KeyProof[] = []
  const didNotOpen: string[] = []
  return {
    saved,
    opened,
    didNotOpen,
    tell: {
      save: async (_credential: string, copy: LockedCopy, by: KeyProof) => {
        saved.push({ copy, proof: by })
        return { outcome }
      },
      opened: (_credential: string, by: KeyProof) => opened.push(by),
      didNotOpen: async (_credential: string, challenge: string) => didNotOpen.push(challenge),
    },
  }
}

const proves = (by: KeyProof | undefined, claim: KeyProofClaim) =>
  by !== undefined &&
  by.challenge === proof &&
  schnorr.verify(by.signature, keyProofDigest(proof, credential, claim), person)

beforeEach(() => {
  vi.stubGlobal('BroadcastChannel', undefined)
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: () => {}, removeItem: () => {} })
  vi.stubGlobal('indexedDB', { open: memoryStore().open })
})
afterEach(() => vi.unstubAllGlobals())

describe('a tap of a passkey with no copy yet, where the key is open', () => {
  it('locks the key held here to it, with nothing handed over', async () => {
    await keep(Uint8Array.from(secretKey))
    const server = estivaId()
    expect(await receive({ credential, proof }, passkeyLock, person, server.tell)).toBe(true)
    const [sent] = server.saved
    if (!sent) throw new Error('no copy was sent')
    expect(bytesToHex(await open(passkeyLock, sent.copy, credential))).toBe(bytesToHex(secretKey))
    expect(proves(sent.proof, { made: sent.copy })).toBe(true)
  })

  it('locks nothing when the key open here is someone else’s, or there is none', async () => {
    const server = estivaId()
    expect(await receive({ credential, proof }, passkeyLock, person, server.tell)).toBe(false)
    await keep(schnorr.utils.randomPrivateKey())
    expect(await receive({ credential, proof }, passkeyLock, person, server.tell)).toBe(false)
    expect(server.saved).toEqual([])
  })
})

describe('a tap of a passkey with a copy', () => {
  it('opens it and says so, with proof', async () => {
    const server = estivaId()
    const locked = await lock(passkeyLock, secretKey, credential)
    expect(await receive({ credential, proof, locked }, passkeyLock, person, server.tell)).toBe(
      true,
    )
    expect(proves(server.opened[0], { opened: locked.ciphertext })).toBe(true)
    expect(server.saved).toEqual([])
  })

  it('that does not open is said, never counted as opened', async () => {
    const server = estivaId()
    const locked = await lock(new Uint8Array(32), secretKey, credential)
    await expect(
      receive({ credential, proof, locked }, passkeyLock, person, server.tell),
    ).rejects.toThrow()
    expect(server.didNotOpen).toEqual([proof])
    expect(server.opened).toEqual([])
  })

  it('that opened before and now does not is never reported as opening', async () => {
    await keep(Uint8Array.from(secretKey))
    const server = estivaId('kept')
    const locked = await lock(new Uint8Array(32), secretKey, credential)
    await expect(
      receive({ credential, proof, locked }, passkeyLock, person, server.tell),
    ).rejects.toThrow()
    expect(server.didNotOpen).toEqual([proof])
    expect(server.opened).toEqual([])
  })

  it('that does not open is replaced where the key is open', async () => {
    await keep(Uint8Array.from(secretKey))
    const server = estivaId()
    const locked = await lock(new Uint8Array(32), secretKey, credential)
    expect(await receive({ credential, proof, locked }, passkeyLock, person, server.tell)).toBe(
      true,
    )
    const [sent] = server.saved
    if (!sent) throw new Error('no copy was sent')
    expect(bytesToHex(await open(passkeyLock, sent.copy, credential))).toBe(bytesToHex(secretKey))
    expect(server.didNotOpen).toEqual([])
  })
})
