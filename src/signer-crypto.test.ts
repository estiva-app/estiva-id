/**
 * The signer on the person's device must sign and decrypt the way every Nostr
 * signer does: its events verify, and its NIP-44 opens what this server seals
 * and back.
 */
import { describe, expect, it } from 'vitest'
import { nip44Decrypt, nip44Encrypt, signEvent } from '../web/src/signer/crypto.js'
import { generateKeypair, verifyEvent } from './nostr/keys.js'
import * as server from './nostr/nip44.js'

describe('what the signer on the device signs and seals', () => {
  it('signs an event any Nostr reader verifies', () => {
    const me = generateKeypair()
    const event = signEvent(
      {
        kind: 1111,
        created_at: 1765300000,
        tags: [['h', 'folder']],
        content: 'A message ✓',
      },
      me.secretKey,
    )
    expect(event.pubkey).toBe(me.publicKeyHex)
    expect(verifyEvent(event)).toBe(true)
    expect(verifyEvent({ ...event, content: 'changed' })).toBe(false)
  })

  it('opens what the server seals, and the server opens what it seals', () => {
    const mine = generateKeypair()
    const theirs = generateKeypair()
    const text = JSON.stringify({ read: 7, text: 'b'.repeat(1700) })
    const conversation = server.conversationKey(theirs.secretKey, mine.publicKeyHex)

    const fromServer = server.encrypt(text, conversation)
    expect(nip44Decrypt(mine.secretKey, theirs.publicKeyHex, fromServer)).toBe(text)

    const fromSigner = nip44Encrypt(mine.secretKey, theirs.publicKeyHex, text)
    expect(server.decrypt(fromSigner, conversation)).toBe(text)
  })

  it('keeps every accent and emoji: what it seals opens whole, here and on the server', () => {
    const me = generateKeypair()
    // 25 characters, 38 bytes: a length counted in characters would not open.
    const text = 'Příliš žluťoučký kůň ✓ 🔑'
    const sealed = nip44Encrypt(me.secretKey, me.publicKeyHex, text)
    expect(nip44Decrypt(me.secretKey, me.publicKeyHex, sealed)).toBe(text)
    expect(server.decrypt(sealed, server.conversationKey(me.secretKey, me.publicKeyHex))).toBe(text)
  })

  it('refuses a sealed message that was tampered with', () => {
    const me = generateKeypair()
    const sealed = nip44Encrypt(me.secretKey, me.publicKeyHex, 'hello')
    const flipped = `${sealed.slice(0, 60)}${sealed[60] === 'A' ? 'B' : 'A'}${sealed.slice(61)}`
    expect(() => nip44Decrypt(me.secretKey, me.publicKeyHex, flipped)).toThrow()
  })
})
