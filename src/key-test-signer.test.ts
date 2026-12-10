/**
 * The key test's in-browser signer (PEEKS-1) must sign and decrypt the way
 * every Nostr signer does, or its timings measure something no signer does:
 * its events verify, and its NIP-44 opens what this server seals and back.
 */
import { describe, expect, it } from 'vitest'
import {
  newSecretKey,
  nip44Decrypt,
  nip44Encrypt,
  publicKeyOf,
  signEvent,
} from '../web/src/keyTest/signer.js'
import { generateKeypair, verifyEvent } from './nostr/keys.js'
import * as server from './nostr/nip44.js'

describe('key test signer', () => {
  it('signs an event any Nostr reader verifies', () => {
    const key = newSecretKey()
    const event = signEvent(
      {
        kind: 1111,
        created_at: 1765300000,
        tags: [['h', 'folder']],
        content: 'Key test message ✓',
      },
      key,
    )
    expect(event.pubkey).toBe(publicKeyOf(key))
    expect(verifyEvent(event)).toBe(true)
    expect(verifyEvent({ ...event, content: 'changed' })).toBe(false)
  })

  it('opens what the server seals, and the server opens what it seals', () => {
    const mine = newSecretKey()
    const theirs = generateKeypair()
    const text = JSON.stringify({ read: 7, text: 'b'.repeat(1700) })

    const fromServer = server.encrypt(
      text,
      server.conversationKey(theirs.secretKey, publicKeyOf(mine)),
    )
    expect(nip44Decrypt(mine, theirs.publicKeyHex, fromServer)).toBe(text)

    const fromSigner = nip44Encrypt(mine, theirs.publicKeyHex, text)
    expect(
      server.decrypt(fromSigner, server.conversationKey(theirs.secretKey, publicKeyOf(mine))),
    ).toBe(text)
  })

  it('refuses a sealed message that was tampered with', () => {
    const mine = newSecretKey()
    const pubkey = publicKeyOf(mine)
    const sealed = nip44Encrypt(mine, pubkey, 'hello')
    const flipped = `${sealed.slice(0, 60)}${sealed[60] === 'A' ? 'B' : 'A'}${sealed.slice(61)}`
    expect(() => nip44Decrypt(mine, pubkey, flipped)).toThrow()
  })
})
