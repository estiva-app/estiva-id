/**
 * One tap signs a person in and opens every app, on Safari and on an iPhone
 * (PEEKS-24; Miky, 22 Dec 2026).
 *
 * There, an app's frame cannot see the key this page just opened: each app's
 * frame has storage of its own. What they share is the phone's half, a cookie
 * only a page at `/signer` can write (`deviceKey.ts`, "Remembered by this
 * phone"). So after the tap this page loads the signer once, hidden, on its own
 * origin: it finds the key, writes the half and saves the copy, and each app's
 * frame brings the key back from the two.
 *
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-key-lives-only-on-their-devices-and-a-lost-key-is-replaced-not-restored.md
 */
import { isWebKit } from './deviceKey'

/** What the hidden signer says once it is through, whether or not it could remember. */
export const REMEMBERED = 'estiva:remembered'

/** The sign-in never waits longer than this: without the half, the first app asks for a tap, as before. */
const WITHIN_MS = 3_000

/** Settles when the phone is remembered, or could not be; never fails the sign-in. */
export async function rememberPhone(): Promise<void> {
  // An app's frame keeps its own half once it opens the key (`rememberOnce`).
  if (typeof window === 'undefined' || window.parent !== window || !isWebKit()) return
  const frame = document.createElement('iframe')
  frame.src = '/signer?remember=1'
  frame.hidden = true
  await new Promise<void>((resolve) => {
    const done = () => {
      clearTimeout(timer)
      window.removeEventListener('message', heard)
      frame.remove()
      resolve()
    }
    const heard = (event: MessageEvent) => {
      // By address, not by `event.source`: between two pages of one origin, WebKit does not name the frame.
      if (event.origin === window.location.origin && event.data === REMEMBERED) done()
    }
    const timer = setTimeout(done, WITHIN_MS)
    window.addEventListener('message', heard)
    document.body.append(frame)
  })
}
