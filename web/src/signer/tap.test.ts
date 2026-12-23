/**
 * The button the app shows in Safari (PEEKS-6): what a tap does and what the
 * person is left with. The page is a fake with the few parts the button uses.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({
  getMe: vi.fn(async () => ({ pubkey: 'a'.repeat(64) })),
  reauthOptions: vi.fn(async () => ({})),
  reauthVerify: vi.fn(),
  tapAndOpenKey: vi.fn(),
}))
vi.mock('../api', () => api)
const held = vi.hoisted(() => ({
  openPubkey: vi.fn(async (): Promise<string | undefined> => undefined),
}))
vi.mock('../deviceKey', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../deviceKey')>()),
  ...held,
}))

import { mountTap } from './tap'

function page() {
  const button = {
    type: '',
    textContent: '',
    disabled: false,
    setAttribute() {},
    click: async () => {},
    addEventListener(_: string, run: () => Promise<void>) {
      this.click = run
    },
  }
  const document = {
    head: { appendChild() {} },
    createElement: (tag: string) =>
      tag === 'button' ? button : { textContent: '', style: {}, setAttribute() {} },
  }
  mountTap({ append() {} } as never, document as never)
  return button
}

/** The app whose page shows the button, as Safari tells it. */
const inside = (origin: string) =>
  vi.stubGlobal('location', { ancestorOrigins: [origin], origin: 'https://id.estiva.app' })

/** What a hidden signer in the same app hears. */
function signerHears() {
  const heard: unknown[] = []
  const channel = new BroadcastChannel('estiva-device-key')
  channel.onmessage = (event) => heard.push(event.data)
  return { heard, close: () => channel.close() }
}

afterEach(() => vi.unstubAllGlobals())

describe('the passkey button inside an app on Safari', () => {
  it('asks for the passkey with the lock when tapped, and leaves nothing to tap once the key is open', async () => {
    const button = page()
    api.tapAndOpenKey.mockResolvedValue({ result: {}, opened: true })
    await button.click()
    expect(api.tapAndOpenKey).toHaveBeenCalledWith(
      expect.anything(),
      true,
      api.reauthVerify,
      expect.any(Function),
    )
    expect(button.disabled).toBe(true)
  })

  it('brings the button back, saying nothing, when the passkey sheet is cancelled', async () => {
    const button = page()
    api.tapAndOpenKey.mockRejectedValue(new DOMException('cancelled', 'NotAllowedError'))
    await button.click()
    expect(button.disabled).toBe(false)
    expect(button.textContent).toBe('Continue with passkey')
  })

  // The button fills the app's frame, so its own label is the only place the words are seen (PEEKS-19).
  it.each([
    ['https://peek.estiva.app', "Couldn't open Peek. Try again."],
    ['https://ship.estiva.app', "Couldn't open Ship. Try again."],
    ['https://leaf.estiva.app', "Couldn't open Leaf. Try again."],
    ['https://other.estiva.app', "Couldn't open your apps. Try again."],
  ])(
    'says on the button what did not open in %s, and asks again when pressed',
    async (app, said) => {
      inside(app)
      const button = page()
      api.tapAndOpenKey.mockClear()
      api.tapAndOpenKey.mockResolvedValue({ result: {}, opened: false, canLock: true })
      await button.click()
      expect(button.textContent).toBe(said)
      expect(button.disabled).toBe(false)
      await button.click()
      expect(api.tapAndOpenKey).toHaveBeenCalledTimes(2)
    },
  )

  it('says the same when Estiva ID could not be asked', async () => {
    inside('https://peek.estiva.app')
    const button = page()
    api.getMe.mockRejectedValueOnce(Object.assign(new Error('down'), { status: 503 }))
    await button.click()
    expect(button.textContent).toBe("Couldn't open Peek. Try again.")
  })

  it("does not call a refused passkey, such as another account's, an ended sign-in", async () => {
    inside('https://peek.estiva.app')
    const button = page()
    api.tapAndOpenKey.mockRejectedValue(
      Object.assign(new Error('That passkey is not one of yours'), { status: 401 }),
    )
    await button.click()
    expect(button.textContent).toBe("Couldn't open Peek. Try again.")
    expect(button.disabled).toBe(false)
  })

  it("asks for another passkey when the one used can't lock the key", async () => {
    const button = page()
    api.tapAndOpenKey.mockResolvedValue({ result: {}, opened: false, canLock: false })
    await button.click()
    expect(button.textContent).toBe('Choose another passkey')
    expect(button.disabled).toBe(false)
  })

  it('tells a signed-out person to sign in, and has the signer check so the app shows its sign-in screen', async () => {
    const button = page()
    api.getMe.mockRejectedValueOnce(Object.assign(new Error('no session'), { status: 401 }))
    const signer = signerHears()
    await button.click()
    expect(button.textContent).toBe('Sign in again to continue.')
    expect(button.disabled).toBe(false)
    await vi.waitFor(() => expect(signer.heard).toEqual(['changed']))
    signer.close()
  })

  it('asks for no second tap when the key is already open for this person', async () => {
    const button = page()
    api.tapAndOpenKey.mockClear()
    held.openPubkey.mockResolvedValueOnce('a'.repeat(64))
    // What the hidden signer in this app's frame listens on.
    const signer = signerHears()
    await button.click()
    expect(api.tapAndOpenKey).not.toHaveBeenCalled()
    expect(button.disabled).toBe(true)
    // The hidden signer may have missed the other tab's word: it is told again.
    await vi.waitFor(() => expect(signer.heard).toEqual(['changed']))
    signer.close()
  })
})
