import { describe, expect, it } from 'vitest'
import { afterSignIn, returnTo } from './returnTo'

const asked = (to: string) => `?app=Peek&return=${encodeURIComponent(to)}`

describe('the address left once someone has signed in', () => {
  it('still names the way back to the app, when the sign-in was on the way to the Continue card', () => {
    const back = 'https://peek.estiva.app/topic/smoke-1?thread=2&x=%26#desk'
    expect(returnTo(afterSignIn(asked(back)), 'id.estiva.app')).toBe(back)
    expect(new URLSearchParams(afterSignIn(asked(back))).get('app')).toBe('Peek')
  })

  it('keeps no invite, recovery link or refused next', () => {
    expect(afterSignIn('?invite=tok')).toBe('')
    expect(afterSignIn('?recover=tok&next=//evil.example')).toBe('')
    expect(afterSignIn('?app=Peek&recover=tok&invite=tok')).toBe('?app=Peek')
  })
})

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
