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
import { promptClosed } from '../passkeyPrompt'

/** The label on Peek's sign-in button today (`CONTINUE_LABEL` in `@estiva-app/identity`). */
const CONTINUE_LABEL = 'Continue with passkey'

type Outcome = 'opened' | 'cancelled' | 'failed' | 'cant-lock' | 'signed-out'

/** The app around this frame, by the name on its own page. Safari, the only browser shown this button, tells its address. */
function appName(): string {
  const around = globalThis.location?.ancestorOrigins?.[0]
  const name = around && new URL(around).hostname.split('.')[0]
  return { peek: 'Peek', ship: 'Ship', leaf: 'Leaf' }[name ?? ''] ?? 'your apps'
}

/**
 * What the button says after a tap, in the words of the approved cards
 * (`KeyOnDevice.stories.tsx`). They are the button's own label because the
 * apps' frame is only as big as the button: a line under it is never seen
 * (PEEKS-19).
 */
const LABEL: Record<Outcome, () => string> = {
  opened: () => CONTINUE_LABEL,
  // A cancelled sheet brings the button back with nothing said.
  cancelled: () => CONTINUE_LABEL,
  failed: () => `Couldn't open ${appName()}. Try again.`,
  'cant-lock': () => 'Choose another passkey',
  'signed-out': () => 'Sign in again to continue.',
}

async function tapAndOpen(): Promise<Outcome> {
  let sheetShown = false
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
    const options = await reauthOptions()
    sheetShown = true
    const { opened, canLock } = await tapAndOpenKey(
      options,
      true,
      reauthVerify,
      () => me.pubkey ?? '',
    )
    if (opened) return 'opened'
    return canLock ? 'failed' : 'cant-lock'
  } catch (error) {
    // After the sheet, a 401 is also Estiva ID refusing the passkey (another account's): the sign-in may be fine.
    if (!sheetShown && (error as { status?: number })?.status === 401) {
      // The signer beside this frame checks the sign-in now, and tells the app to show its own sign-in screen.
      announce()
      return 'signed-out'
    }
    return promptClosed(error) ? 'cancelled' : 'failed'
  }
}

/** Draws the button. The app is told nothing: the signer frame beside this one answers what waited on the key. */
export function mountTap(root: HTMLElement, document: Document = globalThis.document): void {
  const style = document.createElement('style')
  style.textContent =
    'html,body{margin:0;height:100%;background:transparent}' +
    'button{font:600 14px system-ui,-apple-system,sans-serif;width:100%;height:100%;border:0;border-radius:8px;padding:0 8px;' +
    'background:#111;color:#fff;cursor:pointer}button:disabled{opacity:.6;cursor:default}' +
    '@media(prefers-color-scheme:dark){button{background:#fff;color:#111}}'
  document.head.appendChild(style)
  const button = document.createElement('button')
  button.type = 'button'
  button.textContent = CONTINUE_LABEL
  // A changed label is read out, as the line it replaced was.
  button.setAttribute('aria-live', 'polite')
  button.addEventListener('click', async () => {
    button.disabled = true
    const outcome = await tapAndOpen()
    button.disabled = outcome === 'opened'
    button.textContent = LABEL[outcome]()
  })
  root.append(button)
}
