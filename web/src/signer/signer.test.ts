/**
 * What the signer on the person's device answers an app (deabcb2d): the same
 * refusals as `/sign` and `/nip44/*`, NIP-46's challenge when the key is not
 * open, and a signature or ciphertext only as the signed-in person.
 */
import { schnorr } from '@noble/curves/secp256k1'
import { bytesToHex } from '@noble/hashes/utils'
import { describe, expect, it } from 'vitest'
import type { SignerApp } from '../../../src/domain/signer-apps'
import { type Limits, type OpenKey, answer } from './signer'

const secretKey = schnorr.utils.randomPrivateKey()
const pubkey = bytesToHex(schnorr.getPublicKey(secretKey))
const key: OpenKey = { pubkey, secretKey }

const peek: SignerApp = {
  origin: 'https://peek.estiva.app',
  clientId: 'estiva-peek',
  name: 'Estiva Peek',
  allowedKinds: [1, 7, 22242, 27235],
  nip98UrlPrefixes: ['https://relay.estiva.app/'],
  relayAuthUrls: ['wss://relay.estiva.app'],
  status: 'active',
}

const limits = (over: Partial<Limits> = {}): Limits => ({
  pubkey,
  deviceKeys: true,
  delegated: false,
  deployment: {
    nip98UrlPrefixes: ['https://relay.estiva.app/'],
    relayAuthUrls: ['wss://relay.estiva.app'],
  },
  apps: [peek],
  ...over,
})

/** `null`: no key is open on this browser. */
const deps = (open: OpenKey | null = key) => ({
  openKey: async () => open ?? undefined,
  unlockUrl: (app: SignerApp) => `https://id.estiva.app/unlock?app=${app.name}`,
})

const sign = (event: object, app = peek, l = limits(), d = deps()) =>
  answer({ id: 'r1', method: 'sign_event', params: [JSON.stringify(event)] }, app, l, d)

describe('signing for an app', () => {
  it('signs a kind the app may sign, as the signed-in person, with a valid signature', async () => {
    const { reply } = await sign({
      kind: 1,
      created_at: 1765400000,
      tags: [['t', 'x']],
      content: 'hi',
    })
    expect(reply).toHaveProperty('result')
    const event = JSON.parse((reply as { result: string }).result)
    expect(event.pubkey).toBe(pubkey)
    expect(event).toMatchObject({
      kind: 1,
      created_at: 1765400000,
      tags: [['t', 'x']],
      content: 'hi',
    })
    expect(schnorr.verify(event.sig, event.id, pubkey)).toBe(true)
  })

  it('ignores a pubkey the app put on the event: it is always the signed-in person', async () => {
    const { reply } = await sign({ kind: 1, pubkey: 'f'.repeat(64), content: '' })
    expect(JSON.parse((reply as { result: string }).result).pubkey).toBe(pubkey)
  })

  it('refuses a kind outside the app’s list with the server’s reason', async () => {
    const { reply } = await sign({ kind: 30023, content: '' })
    expect(reply).toMatchObject({ id: 'r1', error: 'kind_not_allowed' })
  })

  it('refuses a profile for every app, even one that lists kind 0', async () => {
    const { reply } = await sign({ kind: 0, content: '{}' }, { ...peek, allowedKinds: [0, 1] })
    expect(reply).toMatchObject({ error: 'kind_profile_forbidden' })
  })

  it('refuses an HTTP credential for an address outside the app’s and the deployment’s lists', async () => {
    const outside = await sign({ kind: 27235, tags: [['u', 'https://evil.example/']], content: '' })
    expect(outside.reply).toMatchObject({ error: 'nip98_url_not_allowed' })
    const appOnly = await sign(
      { kind: 27235, tags: [['u', 'https://relay.estiva.app/x']], content: '' },
      peek,
      limits({ deployment: { nip98UrlPrefixes: [], relayAuthUrls: ['wss://relay.estiva.app'] } }),
    )
    expect(appOnly.reply).toMatchObject({ error: 'nip98_url_not_allowed' })
  })

  it('answers a relay’s challenge only for the relays the app and the deployment both name', async () => {
    const ours = await sign({
      kind: 22242,
      tags: [['relay', 'wss://relay.estiva.app/']],
      content: '',
    })
    expect(ours.reply).toHaveProperty('result')
    const other = await sign({ kind: 22242, tags: [['relay', 'wss://other.example']], content: '' })
    expect(other.reply).toMatchObject({ error: 'relay_auth_relay_not_allowed' })
  })

  it('refuses a disabled app', async () => {
    const { reply } = await sign({ kind: 1, content: '' }, { ...peek, status: 'disabled' })
    expect(reply).toMatchObject({ error: 'app_disabled' })
  })

  it('with no open key, answers NIP-46’s challenge with the Continue card and holds the request', async () => {
    const { reply, waiting } = await sign({ kind: 1, content: '' }, peek, limits(), deps(null))
    expect(waiting).toBe(true)
    expect(reply).toEqual({
      id: 'r1',
      result: 'auth_url',
      error: 'https://id.estiva.app/unlock?app=Estiva Peek',
    })
  })

  it('treats another person’s open key as no key', async () => {
    const other = schnorr.utils.randomPrivateKey()
    const theirs = { pubkey: bytesToHex(schnorr.getPublicKey(other)), secretKey: other }
    const { reply, waiting } = await sign({ kind: 1, content: '' }, peek, limits(), deps(theirs))
    expect(waiting).toBe(true)
    expect(reply).toMatchObject({ result: 'auth_url' })
  })

  it('tells the app to keep asking Estiva ID when this person’s key does not open on devices yet', async () => {
    const { reply, waiting } = await sign(
      { kind: 1, content: '' },
      peek,
      limits({ deviceKeys: false }),
      deps(null),
    )
    expect(waiting).toBe(false)
    expect(reply).toMatchObject({ error: 'not_on_device' })
  })

  it('signs and decrypts nothing for a bot signed in as the person, even with their key open here (PEEKS-26)', async () => {
    const bot = limits({ delegated: true })
    const ask = (method: string, params: unknown[], l: Limits) =>
      answer({ id: 'b1', method, params }, peek, l, deps())
    const sealed = await ask('nip44_encrypt', [pubkey, 'read up to 42'], limits())
    const { result } = sealed.reply as { result: string }
    for (const [method, params] of [
      ['sign_event', [JSON.stringify({ kind: 1, content: '' })]],
      ['nip44_encrypt', [pubkey, 'read up to 42']],
      ['nip44_decrypt', [pubkey, result]],
    ] as const) {
      const { reply, waiting } = await ask(method, [...params], bot)
      expect(reply).toMatchObject({ id: 'b1', error: 'not_on_device' })
      expect(waiting).toBe(false)
    }
  })
})

describe('encrypting for an app', () => {
  const call = (method: string, params: unknown[], d = deps()) =>
    answer({ id: 'e1', method, params }, peek, limits(), d)

  it('encrypts to the person themselves and decrypts it back', async () => {
    const sealed = await call('nip44_encrypt', [pubkey, 'read up to 42'])
    const ciphertext = (sealed.reply as { result: string }).result
    const opened = await call('nip44_decrypt', [pubkey, ciphertext])
    expect(opened.reply).toEqual({ id: 'e1', result: 'read up to 42' })
  })

  it('refuses any other peer, so no app can read the person’s direct messages through it', async () => {
    const someone = bytesToHex(schnorr.getPublicKey(schnorr.utils.randomPrivateKey()))
    expect((await call('nip44_decrypt', [someone, 'AgAA'])).reply).toMatchObject({
      error: 'peer_not_allowed',
    })
    expect((await call('nip44_encrypt', [someone, 'hi'])).reply).toMatchObject({
      error: 'peer_not_allowed',
    })
  })

  it('refuses a plaintext over NIP-44’s 65535 bytes, and a ciphertext that does not open', async () => {
    expect((await call('nip44_encrypt', [pubkey, 'x'.repeat(65536)])).reply).toMatchObject({
      error: 'invalid_plaintext',
    })
    expect((await call('nip44_decrypt', [pubkey, 'not-a-ciphertext'])).reply).toMatchObject({
      error: 'undecryptable',
    })
  })
})

describe('who is asking', () => {
  it('gives the signed-in person’s pubkey even with the key locked, for the app to compare with its sign-in', async () => {
    const { reply } = await answer(
      { id: 'p1', method: 'get_public_key' },
      peek,
      limits(),
      deps(null),
    )
    expect(reply).toEqual({ id: 'p1', result: pubkey })
  })
})
