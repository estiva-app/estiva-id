/**
 * `/unlock`: the **Continue to {app}** card (7c249c6b). A browser signed in to
 * Estiva ID that holds no key yet opens it here with one passkey tap.
 *
 * The signer sends an app here when it first needs the key (Journal, 11 Dec
 * 2026: sign-in stays plain OAuth; the signer answers "locked" with this
 * address). Nothing sends anyone here before that issue.
 */
import { useEffect, useState } from 'react'
import { type KeyBusy, KeyOnDevice } from './KeyOnDevice'
import { type Me, reauthOptions, reauthVerify, tapAndOpenKey } from './api'
import { openPubkey } from './deviceKey'

/** Only our own apps are named on the card; anything else reads as "your apps". */
const APPS = new Set(['Peek', 'Ship', 'Leaf'])

const cancelled = (error: unknown) =>
  error instanceof DOMException && (error.name === 'NotAllowedError' || error.name === 'AbortError')

export function Unlock({ me, onDone }: { me: Me; onDone: () => void }) {
  const named = new URLSearchParams(window.location.search).get('app')
  const app = named && APPS.has(named) ? named : 'your apps'
  const [busy, setBusy] = useState<KeyBusy>(null)
  const [error, setError] = useState<string | null>(null)

  // Already open here for this person: nothing to ask.
  useEffect(() => {
    void openPubkey().then((held) => {
      if (held && held === me.pubkey) onDone()
    })
  }, [me.pubkey, onDone])

  async function unlock() {
    setBusy('passkey')
    setError(null)
    try {
      const { opened } = await tapAndOpenKey(
        await reauthOptions(),
        true,
        reauthVerify,
        () => me.pubkey ?? '',
      )
      if (opened) onDone()
      else setError(`Couldn't open ${app}. Try again.`)
    } catch (caught) {
      // A cancelled passkey sheet brings the button back with nothing said.
      if (!cancelled(caught)) setError(`Couldn't open ${app}. Try again.`)
    } finally {
      setBusy(null)
    }
  }

  return <KeyOnDevice stage="continue" app={app} busy={busy} error={error} onPasskey={unlock} />
}
