/**
 * The passkey tap inside an app's frame (PEEKS-6).
 *
 * In Safari each app's frame keeps its own copy of the key, so the Continue
 * card on Estiva ID's own page cannot open it for the app: the tap has to run
 * here, in the frame the app shows. `/signer?tap=1` draws one button that does
 * what the Continue card does (`Unlock.tsx`), and the signer frame beside it
 * hears the key open (`onKeyChange`) and answers what waited on it.
 *
 * Shown only inside a registered app, like the signer itself
 * (`frame-ancestors`); it asks for the person's own passkey and opens only
 * their own key.
 */
import { announce, openPubkey } from '../deviceKey'

/** The label on Peek's sign-in button today (`CONTINUE_LABEL` in `@estiva-app/identity`). */
const CONTINUE_LABEL = 'Continue with passkey'

type Outcome = 'opened' | 'cancelled' | 'failed' | 'signed-out'

const cancelled = (error: unknown) =>
  error instanceof DOMException && (error.name === 'NotAllowedError' || error.name === 'AbortError')

async function tapAndOpen(): Promise<Outcome> {
  try {
    const { getMe, reauthOptions, reauthVerify, tapAndOpenKey } = await import('../api')
    const me = await getMe()
    // Already open for this person (another tab opened it): nothing to ask.
    // The signer in this app's frame may have missed that tab's word (Safari
    // pauses hidden pages): say it again, so held requests are answered now.
    if (me.pubkey && (await openPubkey()) === me.pubkey) {
      announce()
      return 'opened'
    }
    const { opened } = await tapAndOpenKey(
      await reauthOptions(),
      true,
      reauthVerify,
      () => me.pubkey ?? '',
    )
    return opened ? 'opened' : 'failed'
  } catch (error) {
    if ((error as { status?: number })?.status === 401) return 'signed-out'
    return cancelled(error) ? 'cancelled' : 'failed'
  }
}

/** Draws the button. The app is told nothing: the signer frame beside this one answers what waited on the key. */
export function mountTap(root: HTMLElement, document: Document = globalThis.document): void {
  const style = document.createElement('style')
  style.textContent =
    'html,body{margin:0;height:100%;background:transparent}' +
    'button{font:600 14px system-ui,-apple-system,sans-serif;width:100%;height:100%;border:0;border-radius:8px;' +
    'background:#111;color:#fff;cursor:pointer}button:disabled{opacity:.6;cursor:default}' +
    '@media(prefers-color-scheme:dark){button{background:#fff;color:#111}}'
  document.head.appendChild(style)
  const button = document.createElement('button')
  button.type = 'button'
  button.textContent = CONTINUE_LABEL
  button.addEventListener('click', async () => {
    button.disabled = true
    const outcome = await tapAndOpen()
    // A cancelled sheet brings the button back with nothing said; a failure says so.
    button.disabled = outcome === 'opened'
    note.textContent =
      outcome === 'failed'
        ? 'That sign-in did not complete. Try again.'
        : outcome === 'signed-out'
          ? 'Sign in again to continue.'
          : ''
  })
  const note = document.createElement('div')
  note.setAttribute('role', 'status')
  note.style.cssText = 'font:12px system-ui;text-align:center;margin-top:4px'
  root.append(button, note)
}
