/** ESTI-1: what each passkey's row says, and which can be revoked, as the page draws them. */
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'
import { PasskeysCard } from './PasskeysCard'
import type { Credential } from './api'

// The page's own address, which its modules read as they load.
vi.hoisted(() => {
  Object.assign(globalThis, { window: { location: { origin: 'https://id.estiva.app' } } })
})

const passkey = (store: string, opens: Credential['opens'], used = true): Credential => ({
  id: store,
  nickname: null,
  store,
  ...(opens ? { opens } : {}),
  deviceType: 'multiDevice',
  backedUp: true,
  transports: ['internal'],
  createdAt: '2026-12-22T08:00:00.000Z',
  lastUsedAt: used ? '2026-12-23T08:00:00.000Z' : null,
})

/** Each row as a person reads it, and whether its Revoke can be pressed. */
function rows(...credentials: Credential[]) {
  const html = renderToStaticMarkup(
    createElement(PasskeysCard, { credentials, person: null, onChange: () => {} }),
  )
  return [...html.matchAll(/<li>(.*?)<\/li>/g)].map(([, row = '']) => ({
    text: row.replace(/<[^>]+>/g, ' '),
    canRevoke: !/<button[^>]*disabled[^>]*>Revoke/.test(row),
  }))
}

describe('Your passkeys', () => {
  it('one not ready yet offers Use it now, and one that can’t open the apps only says so', () => {
    const [phone, spare, hello] = rows(
      passkey('iCloud Keychain', 'opened'),
      passkey('1Password', 'once'),
      passkey('Windows Hello', 'never'),
    )
    expect(phone?.text).not.toMatch(/Use it|can&#x27;t open/)
    expect(spare?.text).toMatch(/Use it once, so it can open your apps.*Use it now/)
    expect(hello?.text).toMatch(/Signs you in, but can&#x27;t open your apps/)
    expect(hello?.text).not.toContain('Use it now')
  })

  it('the only one that opens the apps can’t be revoked, the others can', () => {
    const drawn = rows(
      passkey('iCloud Keychain', 'opened'),
      passkey('1Password', 'once'),
      passkey('Windows Hello', 'never'),
    )
    expect(drawn.map(({ canRevoke }) => canRevoke)).toEqual([false, true, true])
  })

  it('a new one that opens the apps has to be used before the old one can go', () => {
    const old = passkey('iCloud Keychain', 'opened')
    const before = rows(old, passkey('1Password', 'ready', false))
    expect(before.map(({ canRevoke }) => canRevoke)).toEqual([false, true])
    expect(before[1]?.text).toMatch(/Use it once before you revoke another.*Use it now/)

    const after = rows(old, passkey('1Password', 'opened'))
    expect(after.map(({ canRevoke }) => canRevoke)).toEqual([true, true])
    expect(after[1]?.text).not.toContain('Use it')
  })
})
