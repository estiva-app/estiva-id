import { describe, expect, it } from 'vitest'
import { aaguidOf } from './lock'

/** Authenticator data as a new passkey returns it: rpIdHash (32), flags (1), signCount (4), then the maker id (16). */
function madeBy(aaguid: number[], length = 37 + 16 + 2 + 77): AuthenticatorAttestationResponse {
  const data = new Uint8Array(length)
  data.fill(0xaa, 0, 37)
  data.set(aaguid, 37)
  return { getAuthenticatorData: () => data.buffer } as unknown as AuthenticatorAttestationResponse
}

const WINDOWS_HELLO = [
  0x60, 0x28, 0xb0, 0x17, 0xb1, 0xd4, 0x4c, 0x02, 0xb4, 0xb3, 0xaf, 0xcd, 0xaf, 0xc9, 0x6b, 0xb2,
]

describe('the maker id of a new passkey, read from its authenticator data', () => {
  it('reads it as the dashed id the store names are listed by', () => {
    expect(aaguidOf(madeBy(WINDOWS_HELLO))).toBe('6028b017-b1d4-4c02-b4b3-afcdafc96bb2')
  })

  it('says nothing when the maker hides it (all zeros)', () => {
    expect(aaguidOf(madeBy(new Array(16).fill(0)))).toBeUndefined()
  })

  it('says nothing when the data is too short to hold it', () => {
    expect(aaguidOf(madeBy(WINDOWS_HELLO.slice(0, 10), 47))).toBeUndefined()
  })
})
