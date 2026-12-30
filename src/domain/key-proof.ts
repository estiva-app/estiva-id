/**
 * What a browser signs, with the person's own key, to prove that it holds it
 * (ESTI-1). Shared by Estiva ID's page, which signs, and the server, which
 * checks. Not a Nostr event, so neither `/sign` nor an app's signer can be made
 * to produce one.
 */
import { sha256 } from '@noble/hashes/sha256'
import { utf8ToBytes } from '@noble/hashes/utils'

export type KeyProofClaim =
  /** "I made this locked copy." */
  | { made: { pubkey: string; version: number; iv: string; ciphertext: string } }
  /** "This stored copy, by its ciphertext, opened here with its passkey." */
  | { opened: string }

export function keyProofDigest(
  challenge: string,
  credential: string,
  claim: KeyProofClaim,
): Uint8Array {
  const said =
    'opened' in claim
      ? ['opened', claim.opened]
      : ['made', claim.made.pubkey, claim.made.version, claim.made.iv, claim.made.ciphertext]
  return sha256(utf8ToBytes(['estiva key proof v1', challenge, credential, ...said].join(':')))
}
