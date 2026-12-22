/** PEEKS-16: who sees "Use another passkey" on `/unlock`, and what it offers them. */
import { describe, expect, it } from 'vitest'
import type { Credential } from './api'
import { unlockCard } from './unlockCard'

const passkey = (id: string, is: Partial<Credential> = {}): Credential => ({
  id,
  nickname: null,
  deviceType: 'multiDevice',
  backedUp: true,
  transports: ['internal'],
  createdAt: '2026-12-22T08:00:00.000Z',
  lastUsedAt: null,
  cannotLock: false,
  signedInWith: false,
  ...is,
})
const hello = passkey('hello', { cannotLock: true })
const phone = passkey('phone')

describe('the card a person meets when their key is not open here', () => {
  it('signed in with Windows Hello, with a phone too: use another passkey, the phone among them', () => {
    expect(unlockCard([{ ...hello, signedInWith: true }, phone], 0)).toEqual({
      stage: 'cant-lock',
      others: true,
      store: 'Windows Hello',
    })
  })

  it('Windows Hello is their only passkey: nothing to choose, only to save one', () => {
    expect(unlockCard([{ ...hello, signedInWith: true }], 0)).toEqual({
      stage: 'cant-lock',
      others: false,
      store: 'Windows Hello',
    })
  })

  it('signed in with a passkey that locks, Windows Hello on the account or not: the Continue card', () => {
    expect(unlockCard([{ ...phone, signedInWith: true }], 0).stage).toBe('continue')
    expect(unlockCard([hello, { ...phone, signedInWith: true }], 0).stage).toBe('continue')
  })

  it('a sign-in with no passkey at all (a test account): the Continue card', () => {
    expect(unlockCard([], 0).stage).toBe('continue')
  })

  it('a passkey of an unknown store answered here with no lock: the card, naming no store', () => {
    expect(unlockCard([{ ...phone, signedInWith: true }, passkey('key')], 1)).toEqual({
      stage: 'cant-lock',
      others: true,
    })
    expect(unlockCard([{ ...phone, signedInWith: true }], 1)).toEqual({
      stage: 'cant-lock',
      others: false,
    })
  })
})
