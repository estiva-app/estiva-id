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

/** The card as a person reads it: each row, whether its Revoke can be pressed, and the line under the list. */
function card(...credentials: Credential[]) {
  const html = renderToStaticMarkup(
    createElement(PasskeysCard, { credentials, person: null, onChange: () => {} }),
  )
  const rows = [...html.matchAll(/<li>(.*?)<\/li>/g)].map(([, row = '']) => ({
    text: row.replace(/<[^>]+>/g, ' '),
    canRevoke: !/<button[^>]*disabled[^>]*>Revoke/.test(row),
  }))
  return { rows, under: /<p class="hint">(.*?)<\/p>/.exec(html)?.[1] }
}

describe('Your passkeys', () => {
  it('one not ready yet offers Use it now, and one that can’t open the apps only says so', () => {
    const [phone, spare, hello] = card(
      passkey('iCloud Keychain', 'opened'),
      passkey('1Password', 'once'),
      passkey('Windows Hello', 'never'),
    ).rows
    expect(phone?.text).not.toMatch(/Use it|can&#x27;t open/)
    expect(spare?.text).toMatch(/Use it once, so it can open your apps.*Use it now/)
    expect(hello?.text).toMatch(/Signs you in, but can&#x27;t open your apps/)
    expect(hello?.text).not.toContain('Use it now')
  })

  it('the only one that opens the apps can’t be revoked, the others can', () => {
    const { rows, under } = card(
      passkey('iCloud Keychain', 'opened'),
      passkey('1Password', 'once'),
      passkey('Windows Hello', 'never'),
    )
    expect(rows.map(({ canRevoke }) => canRevoke)).toEqual([false, true, true])
    expect(under).toContain('iCloud Keychain is the only one that opens your apps')
  })

  it('a new one that opens the apps has to be used before the old one can go', () => {
    const old = passkey('iCloud Keychain', 'opened')
    const before = card(old, passkey('1Password', 'ready', false))
    expect(before.rows.map(({ canRevoke }) => canRevoke)).toEqual([false, true])
    expect(before.rows[1]?.text).toContain('Use it now')
    expect(before.under).toContain('use another that opens your apps')

    const after = card(old, passkey('1Password', 'opened'))
    expect(after.rows.map(({ canRevoke }) => canRevoke)).toEqual([true, true])
    expect(after.rows[1]?.text).not.toContain('Use it')
    expect(after.under).toBeUndefined()
  })
})
