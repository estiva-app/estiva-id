/**
 * The hidden signer Estiva ID's own page loads after a sign-in tap (PEEKS-24).
 * What it keeps is covered in `deviceKey.remember.test.ts`; here, what the
 * sign-in does around it.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { REMEMBERED, rememberPhone } from './rememberPhone'

const SAFARI =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1'
const CHROME =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'

const ID = 'https://id.estiva.app'

/** Estiva ID's own page on `agent`: the frames on it, and a way for a page at an address to speak to it. */
function ownPage(agent: string) {
  const frames: { src?: string; remove: () => void }[] = []
  const listeners = new Set<(event: unknown) => void>()
  const page = {
    location: { origin: ID },
    addEventListener: (_: string, listener: (event: unknown) => void) => listeners.add(listener),
    removeEventListener: (_: string, listener: (event: unknown) => void) =>
      listeners.delete(listener),
  }
  vi.stubGlobal('window', Object.assign(page, { parent: page }))
  vi.stubGlobal('navigator', { userAgent: agent })
  vi.stubGlobal('document', {
    createElement: () => {
      const frame = {
        remove: () => {
          frames.splice(frames.indexOf(frame), 1)
        },
      }
      return frame
    },
    body: { append: (frame: (typeof frames)[number]) => frames.push(frame) },
  })
  const say = (origin: string, data: unknown) => {
    // No `source`: WebKit does not name the frame between two pages of one origin.
    for (const listener of [...listeners]) listener({ origin, source: page, data })
  }
  return { frames, say }
}

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('after a sign-in tap', () => {
  it('on an iPhone, waits for the hidden signer to say it is through, then takes it away', async () => {
    vi.useFakeTimers()
    const { frames, say } = ownPage(SAFARI)
    let through = false
    void rememberPhone().then(() => {
      through = true
    })
    expect(frames.map((frame) => frame.src)).toEqual(['/signer?remember=1'])

    say('https://peek.estiva.app', REMEMBERED) // another page's word is not the signer's
    await vi.advanceTimersByTimeAsync(0)
    expect(through).toBe(false)

    say(ID, REMEMBERED)
    await vi.advanceTimersByTimeAsync(0)
    expect(through).toBe(true)
    expect(frames).toEqual([])
  })

  it('goes on signing in when the hidden signer never answers', async () => {
    vi.useFakeTimers()
    const { frames } = ownPage(SAFARI)
    let through = false
    void rememberPhone().then(() => {
      through = true
    })
    await vi.advanceTimersByTimeAsync(3_000)
    expect(through).toBe(true)
    expect(frames).toEqual([])
  })

  it('loads nothing where the apps already share the key (Chrome)', async () => {
    const { frames } = ownPage(CHROME)
    await rememberPhone()
    expect(frames).toEqual([])
  })
})
