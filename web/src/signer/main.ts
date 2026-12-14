/**
 * `/signer`, in an app's frame (deabcb2d): wires the signer to the browser.
 * The rules are in `signer.ts`, the sign-in checks in `frame.ts`.
 *
 * Only the page that framed this one is answered, and only if the server let
 * it frame this page (`frame-ancestors`, the registered apps on this domain)
 * and its address is a registered app's (`appAt`).
 */
import { type KeyTrouble, onKeyChange, onKeyTrouble, openSecret, wipe } from '../deviceKey'
import { CHECK_EVERY_MS, type LimitsAnswer, SignerFrame } from './frame'
import type { Limits, Request } from './signer'

async function fetchLimits(): Promise<LimitsAnswer> {
  const response = await fetch('/signer/limits', { credentials: 'same-origin' })
  if (response.status === 401) return { kind: 'signed-out' }
  if (!response.ok) return { kind: 'unknown' }
  return { kind: 'signed-in', limits: (await response.json()) as Limits }
}

/** Safari keeps each app's frame storage apart: the app shows this page with a button, and the tap runs here (tap.ts). */
const tapFrame = window.parent !== window && new URLSearchParams(location.search).get('tap') === '1'

// A key this browser kept and then lost, or cannot read back (PEEKS-6: Safari
// on iPhone asked again after a restart). The signer reports nothing itself:
// the app hears why on the Continue card's address (`lost=`) and reports it.
let lost: KeyTrouble | undefined
onKeyTrouble((what) => {
  lost = what
})

if (tapFrame) {
  void import('./tap')
    .then(({ mountTap }) => mountTap(document.body))
    .catch(() => {
      document.body.textContent = 'Couldn’t load. Reload the page.'
    })
} else if (window.parent !== window) {
  const signer = new SignerFrame({
    fetchLimits,
    // A key that opens again ends the trouble: a later card carries no stale reason.
    openKey: async () => {
      const key = await openSecret()
      if (key) lost = undefined
      return key
    },
    wipe,
    unlockUrl: (app) =>
      `${location.origin}/unlock?app=${encodeURIComponent(app)}${lost ? `&lost=${lost}` : ''}`,
    post: (reply, origin) => window.parent.postMessage(reply, origin),
  })

  window.addEventListener('message', (event: MessageEvent) => {
    if (event.source !== window.parent) return
    const request = event.data as Request
    if (typeof request?.id !== 'string' || typeof request.method !== 'string') return
    if (request.params !== undefined && !Array.isArray(request.params)) return
    void signer.handle(request, event.origin)
  })

  // The Continue card (or a sign-out) in another tab of this browser.
  onKeyChange(() => void signer.check())

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') void signer.check()
  })
  window.addEventListener('online', () => void signer.check())
  // A tab left in the background too: browsers slow its timers, never stop them.
  setInterval(() => void signer.check(), CHECK_EVERY_MS)

  void signer.check()
}
