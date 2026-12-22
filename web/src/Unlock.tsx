/**
 * `/unlock`: opens the key on a browser signed in to Estiva ID that holds none
 * yet. The signer sends an app here when it first needs the key (Journal, 11
 * Dec 2026: sign-in stays plain OAuth; the signer answers "locked" with this
 * address).
 *
 * - **Continue to {app}** (7c249c6b): one passkey tap.
 * - **Use another passkey** (PEEKS-16): the passkey the person signed in with
 *   can't lock a key (Windows Hello), or none of theirs can. They use another
 *   one, or save one here; there is no skip (Miky, 11 Dec 2026).
 */
import { startRegistration } from '@simplewebauthn/browser'
import { useEffect, useState } from 'react'
import { ConfirmNotice } from './ConfirmNotice'
import { type KeyBusy, KeyOnDevice } from './KeyOnDevice'
import {
  ApiError,
  type Credential,
  type Me,
  type TapOptions,
  enrolCredentialOptions,
  listCredentials,
  onConfirmStep,
  reauthOptions,
  reauthVerify,
  tapAndOpenKey,
  verifyCredential,
} from './api'
import { openPubkey } from './deviceKey'
import { promptClosed } from './passkeyPrompt'
import { unlockCard } from './unlockCard'

/** Only our own apps are named on the card; anything else reads as "your apps". */
const APPS = new Set(['Peek', 'Ship', 'Leaf'])

const CANT_EITHER = "That one can't either. Choose another."
const ALREADY_THERE = 'You already have a passkey there. Choose another.'

/** Closed without an answer, the confirming prompt included: nothing is said. */
const cancelled = (error: unknown) =>
  promptClosed(error) || (error instanceof ApiError && error.detail?.reason === 'reauth_cancelled')

interface Props {
  me: Me
  credentials: Credential[]
  onDone: () => void
}

export function Unlock({ me, credentials: loaded, onDone }: Props) {
  const named = new URLSearchParams(window.location.search).get('app')
  const app = named && APPS.has(named) ? named : 'your apps'
  const couldNotOpen = `Couldn't open ${app}. Try again.`
  const [credentials, setCredentials] = useState(loaded)
  /** Passkeys that answered here without a lock when asked for one. */
  const [gaveNoLock, setGaveNoLock] = useState<ReadonlySet<string>>(new Set())
  const [busy, setBusy] = useState<KeyBusy>(null)
  const [error, setError] = useState<string | null>(null)
  const [note, setNote] = useState<string | null>(null)
  const card = unlockCard(credentials, gaveNoLock.size)

  // Already open here for this person: nothing to ask.
  useEffect(() => {
    void openPubkey().then((held) => {
      if (held && held === me.pubkey) onDone()
    })
  }, [me.pubkey, onDone])

  async function openWith(options: TapOptions) {
    const { opened, canLock, passkey } = await tapAndOpenKey(
      options,
      true,
      reauthVerify,
      () => me.pubkey ?? '',
    )
    if (opened) {
      onDone()
      return
    }
    setNote(null)
    // It gave its lock and the key still did not open: a fault, or a passkey
    // made through recovery, which is never given the key.
    if (canLock) {
      setError(couldNotOpen)
      return
    }
    setGaveNoLock((before) => new Set(before).add(passkey))
    // From the Continue card, the card that takes its place says it.
    if (card.stage === 'cant-lock') setError(CANT_EITHER)
  }

  async function run(as: KeyBusy, step: () => Promise<void>) {
    setBusy(as)
    setError(null)
    try {
      await step()
    } catch (caught) {
      // A cancelled passkey sheet brings the buttons back with nothing said.
      if (!cancelled(caught)) setError(couldNotOpen)
    } finally {
      setBusy(null)
    }
  }

  const unlock = (as: KeyBusy) => run(as, async () => openWith(await reauthOptions(true)))

  const saveHere = () =>
    run('browser', async () => {
      setNote(null)
      // Past 15 minutes from the last tap, a first sheet confirms it is them:
      // say what the second one is for (AUT-2).
      let confirmed = false
      const stopListening = onConfirmStep((asking) => {
        if (asking) confirmed = true
      })
      const options = await enrolCredentialOptions().finally(stopListening)
      if (confirmed) setNote('Confirmed. Now create the new passkey.')

      let made: Awaited<ReturnType<typeof startRegistration>>
      try {
        // `prf: {}` asks for a passkey made to lock: some can only if told now.
        const extensions = { ...options.extensions, prf: {} }
        made = await startRegistration({ optionsJSON: { ...options, extensions } })
      } catch (caught) {
        setNote(null)
        // Refused because that place already holds one of theirs. Windows Hello
        // for certain only when they have nothing else.
        if (!(caught instanceof Error) || caught.name !== 'InvalidStateError') throw caught
        setError(card.others ? ALREADY_THERE : CANT_EITHER)
        return
      }
      await verifyCredential(made)

      // Shown only once this is over, so the card does not change under a prompt.
      const now = await listCredentials()
      try {
        if (now.find((credential) => credential.signedInWith)?.cannotLock) {
          setNote(null)
          setError(CANT_EITHER)
          return
        }
        setNote(`Saved. Now use it to open ${app}.`)
        const tap = await reauthOptions(true)
        await openWith({
          ...tap,
          allowCredentials: tap.allowCredentials?.filter(({ id }) => id === made.id) ?? [],
        })
      } finally {
        setCredentials(now)
      }
    })

  return (
    <>
      <ConfirmNotice />
      <KeyOnDevice
        stage={card.stage}
        app={app}
        store={card.store}
        others={card.others}
        busy={busy}
        error={error}
        note={note}
        onPasskey={() => unlock('passkey')}
        onOther={() => unlock('other')}
        onSaveInBrowser={saveHere}
      />
    </>
  )
}
