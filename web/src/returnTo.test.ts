import { describe, expect, it } from 'vitest'
import { returnTo } from './returnTo'

const asked = (to: string) => `?app=Peek&return=${encodeURIComponent(to)}`

describe('where the Continue card sends the person after the tap', () => {
  it('back to an app on our own domain', () => {
    expect(returnTo(asked('https://peek.estiva.app/#desk'), 'id.estiva.app')).toBe(
      'https://peek.estiva.app/#desk',
    )
  })

  it('nowhere else: another domain, a look-alike, a plain-http address, an address with a login, a script', () => {
    for (const to of [
      'https://evil.example/',
      'https://peek.estiva.app.evil.example/',
      'https://evilestiva.app/',
      'http://peek.estiva.app/',
      'https://a:b@peek.estiva.app/',
      'javascript:alert(1)',
    ]) {
      expect(returnTo(asked(to), 'id.estiva.app')).toBeUndefined()
    }
  })

  it('nowhere when none is asked for, and nowhere on a machine with no domain of its own', () => {
    expect(returnTo('?app=Peek', 'id.estiva.app')).toBeUndefined()
    expect(returnTo(asked('https://peek.estiva.app/'), 'localhost')).toBeUndefined()
  })
})
