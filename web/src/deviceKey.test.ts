import { schnorr } from '@noble/curves/secp256k1'
import { bytesToHex } from '@noble/hashes/utils'
import { describe, expect, it } from 'vitest'
import { lock, open, withoutLock } from './deviceKey'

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
