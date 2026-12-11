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

import { mountTap } from './tap'

function page() {
  const button = {
    type: '',
    textContent: '',
    disabled: false,
    click: async () => {},
    addEventListener(_: string, run: () => Promise<void>) {
      this.click = run
    },
  }
  const document = {
    head: { appendChild() {} },
    createElement: (tag: string) => (tag === 'button' ? button : { textContent: '' }),
  }
  const root = { appendChild() {} }
  mountTap(root as never, document as never)
  return button
}

describe('the passkey button inside an app on Safari', () => {
  it('says what the app’s own sign-in screen says, and asks for the passkey with the lock when tapped', async () => {
    const button = page()
    expect(button.textContent).toBe('Continue with passkey')
    api.tapAndOpenKey.mockResolvedValue({ result: {}, opened: true })
    await button.click()
    expect(api.tapAndOpenKey).toHaveBeenCalledWith(
      expect.anything(),
      true,
      api.reauthVerify,
      expect.any(Function),
    )
    // The key is open: nothing left to tap.
    expect(button.disabled).toBe(true)
  })

  it('brings the button back, saying nothing, when the passkey sheet is cancelled', async () => {
    const button = page()
    api.tapAndOpenKey.mockRejectedValue(new DOMException('cancelled', 'NotAllowedError'))
    await button.click()
    expect(button.disabled).toBe(false)
  })

  it('brings the button back when the key did not open, so the person can try again', async () => {
    const button = page()
    api.tapAndOpenKey.mockResolvedValue({ result: {}, opened: false })
    await button.click()
    expect(button.disabled).toBe(false)
  })
})
