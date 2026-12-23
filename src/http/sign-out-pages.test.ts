/**
 * The way a tab goes at a sign-out (LEAFO-12): every app that answers, none that does not, and always out in time.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { FakeTab, appPage } from '../test/tab.js'
import { TOTAL_MS, signOutNextPage, signOutPage } from './sign-out-pages.js'

const LEAF = 'https://leaf.test/signed-out.html'
const PEEK = 'https://peek.test/signed-out.html'
const SHIP = 'https://ship.test/signed-out.html'
const END = 'https://ship.test/callback?state=s'

beforeEach(() => void vi.useFakeTimers())
afterEach(() => void vi.useRealTimers())

async function signOut(web: ConstructorParameters<typeof FakeTab>[0], pages = Object.keys(web)) {
  const tab = new FakeTab(web)
  const startedAt = Date.now()
  tab.open(signOutPage({ pages, end: END, tellSigners: false }))
  await vi.advanceTimersByTimeAsync(20_000)
  return { shown: tab.shown, took: (tab.endedAt ?? Number.POSITIVE_INFINITY) - startedAt }
}

describe('the pass through the apps', () => {
  it('shows every app’s page once, then ends where the sign-out asked', async () => {
    const { shown } = await signOut({ [LEAF]: appPage(), [PEEK]: appPage(), [SHIP]: appPage() })
    expect(shown).toEqual([LEAF, PEEK, SHIP, END])
  })

  it('ends at once when no app has a page', async () => {
    expect((await signOut({})).shown).toEqual([END])
  })

  it.each([
    ['is down', appPage({ status: 502, body: '<h1>502</h1>' })],
    ['answers with the app itself', appPage({ body: '<div id="root"></div>' })],
    ['never answers', appPage({ askMs: null })],
  ])('passes over an app that %s', async (_, broken) => {
    const { shown, took } = await signOut({
      [LEAF]: appPage(),
      [PEEK]: broken,
      [SHIP]: appPage(),
    })
    expect(shown).toEqual([LEAF, SHIP, END])
    expect(took).toBeLessThanOrEqual(TOTAL_MS)
  })

  it('leaves an app that answered and then stops, and still clears the next', async () => {
    const { shown, took } = await signOut({ [LEAF]: appPage({ openMs: null }), [PEEK]: appPage() })
    expect(shown).toEqual([PEEK, END])
    expect(took).toBeLessThanOrEqual(TOTAL_MS)
  })

  it('gets the person out in time when every app is slow', async () => {
    const slow = appPage({ askMs: 700, openMs: 900 })
    const { shown, took } = await signOut({ [LEAF]: slow, [PEEK]: slow, [SHIP]: slow })
    expect(shown.at(-1)).toBe(END)
    expect(took).toBeLessThanOrEqual(TOTAL_MS)
  })
})

describe('the page every app sends the tab back to', () => {
  it('goes to Estiva ID’s own page when no sign-out is under way', async () => {
    const tab = new FakeTab({})
    tab.open(signOutNextPage())
    await vi.advanceTimersByTimeAsync(0)
    expect(tab.shown).toEqual(['/'])
  })
})
