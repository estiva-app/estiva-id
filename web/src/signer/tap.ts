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
/** The label on Peek's sign-in button today (`CONTINUE_LABEL` in `@estiva-app/identity`). */
const CONTINUE_LABEL = 'Continue with passkey'

type Outcome = 'opened' | 'cancelled' | 'failed'

const cancelled = (error: unknown) =>
  error instanceof DOMException && (error.name === 'NotAllowedError' || error.name === 'AbortError')

async function tapAndOpen(): Promise<Outcome> {
  try {
    const { getMe, reauthOptions, reauthVerify, tapAndOpenKey } = await import('../api')
    const me = await getMe()
    const { opened } = await tapAndOpenKey(
      await reauthOptions(),
      true,
      reauthVerify,
      () => me.pubkey ?? '',
    )
    return opened ? 'opened' : 'failed'
  } catch (error) {
    return cancelled(error) ? 'cancelled' : 'failed'
  }
}

/** Draws the button. The app is told nothing: the signer frame beside this one answers what waited on the key. */
export function mountTap(root: HTMLElement, document: Document = globalThis.document): void {
  const style = document.createElement('style')
  style.textContent =
    'html,body{margin:0;height:100%;background:transparent}' +
    'button{font:inherit;font-weight:600;width:100%;height:100%;min-height:44px;border:0;border-radius:8px;' +
    'background:#111;color:#fff;cursor:pointer}button:disabled{opacity:.6;cursor:default}'
  document.head.appendChild(style)
  const button = document.createElement('button')
  button.type = 'button'
  button.textContent = CONTINUE_LABEL
  button.addEventListener('click', async () => {
    button.disabled = true
    const outcome = await tapAndOpen()
    // A cancelled sheet brings the button back with nothing said.
    button.disabled = outcome === 'opened'
  })
  root.appendChild(button)
}
