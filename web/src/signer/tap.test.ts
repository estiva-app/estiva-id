/**
 * The button the app shows in Safari (PEEKS-6): what a tap does and what the
 * person is left with. The page is a fake with the few parts the button uses.
 */
import { describe, expect, it, vi } from 'vitest'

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
  const note = { textContent: '', style: {} as Record<string, string>, setAttribute() {} }
  const button = {
    type: '',
    textContent: '',
    disabled: false,
    note,
    click: async () => {},
    addEventListener(_: string, run: () => Promise<void>) {
      this.click = run
    },
  }
  const document = {
    head: { appendChild() {} },
    createElement: (tag: string) =>
      tag === 'button' ? button : tag === 'div' ? note : { textContent: '' },
  }
  mountTap({ append() {} } as never, document as never)
  return button
}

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
    expect(button.note.textContent).toBe('')
  })

  it('says so, and lets the person try again, when the key did not open', async () => {
    const button = page()
    api.tapAndOpenKey.mockResolvedValue({ result: {}, opened: false })
    await button.click()
    expect(button.disabled).toBe(false)
    expect(button.note.textContent).toBe('That sign-in did not complete. Try again.')
  })

  it('tells a signed-out person to sign in instead of letting them click for nothing', async () => {
    const button = page()
    api.getMe.mockRejectedValueOnce(Object.assign(new Error('no session'), { status: 401 }))
    await button.click()
    expect(button.note.textContent).toBe('Sign in again to continue.')
    expect(button.disabled).toBe(false)
  })

  it('asks for no second tap when the key is already open for this person', async () => {
    const button = page()
    api.tapAndOpenKey.mockClear()
    held.openPubkey.mockResolvedValueOnce('a'.repeat(64))
    // What the hidden signer in this app's frame listens on.
    const heard: unknown[] = []
    const signer = new BroadcastChannel('estiva-device-key')
    signer.onmessage = (event) => heard.push(event.data)
    await button.click()
    expect(api.tapAndOpenKey).not.toHaveBeenCalled()
    expect(button.disabled).toBe(true)
    // The hidden signer may have missed the other tab's word: it is told again.
    await vi.waitFor(() => expect(heard).toEqual(['changed']))
    signer.close()
  })
})
