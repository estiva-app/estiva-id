/**
 * The key test's stand-in signer (PEEKS-1): signs and decrypts with a
 * throwaway key, the way a signer on the person's device will, so the page can
 * time it. Browser-only code, never imported by the server; its NIP-44 and
 * event ids are checked against the server's own in `src/key-test-signer.test.ts`.
 *
 * Throwaway on purpose: the key is made in the page and is nobody's.
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-key-lives-only-on-their-devices-and-a-lost-key-is-replaced-not-restored.md
 */
import { chacha20 } from '@noble/ciphers/chacha.js'
import { schnorr, secp256k1 } from '@noble/curves/secp256k1'
import { expand as hkdfExpand, extract as hkdfExtract } from '@noble/hashes/hkdf'
import { hmac } from '@noble/hashes/hmac'
import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from '@noble/hashes/utils'

export interface EventTemplate {
  kind: number
  created_at: number
  tags: string[][]
  content: string
}

export interface SignedEvent extends EventTemplate {
  id: string
  pubkey: string
  sig: string
}

export function newSecretKey(): Uint8Array {
  return schnorr.utils.randomPrivateKey()
}

export function publicKeyOf(secretKey: Uint8Array): string {
  return bytesToHex(schnorr.getPublicKey(secretKey))
}

export function signEvent(template: EventTemplate, secretKey: Uint8Array): SignedEvent {
  const pubkey = publicKeyOf(secretKey)
  const id = bytesToHex(
    sha256(
      utf8ToBytes(
        JSON.stringify([
          0,
          pubkey,
          template.created_at,
          template.kind,
          template.tags,
          template.content,
        ]),
      ),
    ),
  )
  return { ...template, pubkey, id, sig: bytesToHex(schnorr.sign(id, secretKey)) }
}

function conversationKey(secretKey: Uint8Array, publicKeyHex: string): Uint8Array {
  const shared = secp256k1.getSharedSecret(secretKey, `02${publicKeyHex}`)
  return hkdfExtract(sha256, shared.subarray(1, 33), utf8ToBytes('nip44-v2'))
}

function paddedLength(length: number): number {
  if (length <= 32) return 32
  const nextPower = 1 << (31 - Math.clz32(length - 1) + 1)
  const chunk = nextPower <= 256 ? 32 : nextPower / 8
  return chunk * (Math.floor((length - 1) / chunk) + 1)
}

function messageKeys(conversation: Uint8Array, nonce: Uint8Array) {
  const keys = hkdfExpand(sha256, conversation, nonce, 76)
  return { key: keys.subarray(0, 32), nonce: keys.subarray(32, 44), mac: keys.subarray(44, 76) }
}

function toBase64(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

function fromBase64(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (c) => c.charCodeAt(0))
}

/** NIP-44 v2, encrypting from `secretKey` to `publicKeyHex`. */
export function nip44Encrypt(
  secretKey: Uint8Array,
  publicKeyHex: string,
  plaintext: string,
): string {
  const nonce = randomBytes(32)
  const keys = messageKeys(conversationKey(secretKey, publicKeyHex), nonce)
  const unpadded = utf8ToBytes(plaintext)
  if (unpadded.length < 1 || unpadded.length > 65535) throw new Error('invalid plaintext length')
  const padded = new Uint8Array(2 + paddedLength(unpadded.length))
  new DataView(padded.buffer).setUint16(0, unpadded.length, false)
  padded.set(unpadded, 2)
  const ciphertext = chacha20(keys.key, keys.nonce, padded)
  const mac = hmac(sha256, keys.mac, concatBytes(nonce, ciphertext))
  return toBase64(concatBytes(new Uint8Array([2]), nonce, ciphertext, mac))
}

/** NIP-44 v2, decrypting what `publicKeyHex` sent to `secretKey`. */
export function nip44Decrypt(secretKey: Uint8Array, publicKeyHex: string, payload: string): string {
  const data = fromBase64(payload)
  if (data[0] !== 2 || data.length < 99) throw new Error('unknown encryption version')
  const nonce = data.subarray(1, 33)
  const ciphertext = data.subarray(33, data.length - 32)
  const mac = data.subarray(data.length - 32)
  const keys = messageKeys(conversationKey(secretKey, publicKeyHex), nonce)
  const expected = hmac(sha256, keys.mac, concatBytes(nonce, ciphertext))
  let diff = 0
  for (let i = 0; i < 32; i++) diff |= (expected[i] as number) ^ (mac[i] as number)
  if (diff !== 0) throw new Error('invalid MAC')
  const padded = chacha20(keys.key, keys.nonce, ciphertext)
  const length = new DataView(padded.buffer, padded.byteOffset).getUint16(0, false)
  if (length < 1 || padded.length !== 2 + paddedLength(length)) throw new Error('invalid padding')
  return new TextDecoder().decode(padded.subarray(2, 2 + length))
}

export { bytesToHex, hexToBytes }
