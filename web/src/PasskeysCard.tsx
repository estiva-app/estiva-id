/**
 * Your passkeys, and the two operations that keep a lost laptop from becoming
 * a support ticket: add another, revoke one you no longer have.
 *
 * The pair matters. Revoking a credential stops it authenticating again, but
 * any session it already minted stays valid until it expires — so signing out
 * other devices is offered right next to it rather than buried elsewhere.
 */
import { useRef, useState } from 'react'
import {
  ApiError,
  type Credential,
  enrolCredentialOptions,
  listCredentials,
  onConfirmStep,
  openKeyHere,
  reauthOptions,
  reauthVerify,
  revokeCredential,
  revokeOtherSessions,
  saveNewPasskey,
  tapAndOpenKey,
} from './api'
import { holdsKeyOf } from './deviceKey'
import { ErrorNotice } from './errorReports'
import { createKeyPasskey, promptClosed, signInAsker } from './passkeyPrompt'

interface Props {
  credentials: Credential[]
  /** Whose key it is, to lock the one open on this browser to a new passkey. */
  person: string | null
  onChange: (credentials: Credential[]) => void
  /** For the stories: the card as it reads right after an action. */
  initialNotice?: Notice
}

export type Notice = { tone: 'ok' | 'warn' | 'error'; text: string } | null

/**
 * A device that holds the person's key stops signing when its signer next
 * reaches Estiva ID, within minutes once online (deabcb2d; Miky, 11 Dec 2026),
 * so the notices say so (approved in PEEKS-2).
 */
export const REVOKED_NOTICE = 'Passkey revoked. Sign out other devices too.'
export const signedOutNotice = (revoked: number) =>
  revoked === 0
    ? 'No other devices were signed in.'
    : `Signed out ${revoked} other device${revoked === 1 ? '' : 's'}. ${revoked === 1 ? 'It locks' : 'They lock'} within minutes once online.`

const formatDate = (iso: string) =>
  new Date(iso).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })

/** What the card says after a passkey is added or used (approved 30 Dec 2026). */
export const SAVED = {
  ready: 'Passkey saved. It opens your apps.',
  hello: "Saved in Windows Hello. It signs you in, but can't open your apps.",
  never: "Passkey saved. It signs you in, but can't open your apps.",
  once: 'Passkey saved.',
  useIt: 'Saved. Now use it to open your apps.',
}
const NOT_SAVED = "Couldn't save the passkey. Try again."
const NOT_OPENED = "Couldn't open your apps. Try again."
const ALREADY_THERE = 'You already have a passkey there. Choose another.'

const knownName = ({ nickname, store }: Credential) => nickname ?? store
export const passkeyName = (credential: Credential) => knownName(credential) ?? 'Passkey'

const opensApps = ({ opens }: Credential) => opens === 'ready' || opens === 'opened'

/**
 * What a row says and offers. A passkey counts once it has really opened the
 * key: until another one has, the ones that open the apps can't be revoked
 * (Miky, 30 Dec 2026, ESTI-1). The server refuses it too.
 */
export function passkeyRow(credential: Credential, all: Credential[]) {
  const { opens } = credential
  const opened = all.filter((c) => c.opens === 'opened')
  const several = all.filter(opensApps).length > 1
  const keep = opensApps(credential) && !opened.some((c) => c !== credential)
  const said =
    opens === 'once'
      ? 'Use it once, so it can open your apps'
      : opens === 'never'
        ? "Signs you in, but can't open your apps"
        : null
  const whyKept =
    all.length <= 1
      ? 'This is your only passkey. Add another first.'
      : keep
        ? several
          ? 'Use another one that opens your apps first.'
          : 'The only one that opens your apps. Add another first.'
        : undefined
  const use = opens === 'once' || (opens === 'ready' && several && opened.length < 2)
  return { said, whyKept, use }
}

/** Said under the list when Revoke is off for a reason that can be acted on: once, not on each row. */
export function whyNotRevoke(all: Credential[]): string | null {
  const openers = all.filter(opensApps)
  const [only] = openers
  if (openers.length > 1) {
    return openers.filter(({ opens }) => opens === 'opened').length < 2
      ? 'Before you can revoke one, use another that opens your apps.'
      : null
  }
  if (only) {
    const name = knownName(only)
    return name
      ? `${name} is the only one that opens your apps, so it can't be revoked.`
      : "Only one passkey opens your apps, so it can't be revoked."
  }
  return all.length === 1 ? "This is your only passkey, so it can't be revoked." : null
}

export function PasskeysCard({ credentials, person, onChange, initialNotice = null }: Props) {
  const [busy, setBusy] = useState<string | null>(null)
  const [notice, setNotice] = useState<Notice>(initialNotice)
  const ask = useRef(signInAsker())
  /** They closed the prompt that opens the key first: perhaps no passkey that can is at hand. */
  const goOnWithoutKey = useRef(false)

  /**
   * One tap of one passkey, which opens its copy or, with none yet, locks the
   * key to it. Says `done` when it now opens the apps.
   */
  async function tapToOpen(credential: Credential, done: string) {
    const { opened, canLock } = await tapAndOpenKey(
      await reauthOptions(false, credential.id),
      true,
      reauthVerify,
      () => person ?? '',
      person ?? undefined,
    )
    const now = await listCredentials()
    onChange(now)
    if (opened) setNotice({ tone: 'ok', text: done })
    else if (canLock) setNotice({ tone: 'error', text: NOT_OPENED })
    else {
      const never = now.find(({ id }) => id === credential.id)?.opens === 'never'
      setNotice({
        tone: 'warn',
        text: `${knownName(credential) ?? 'It'} ${never ? "signs you in, but can't open your apps." : "can't open your apps in this browser."}`,
      })
    }
  }

  /**
   * Whether the key is open on this browser; asks for a passkey that opens it
   * when there is one. Closing that prompt ends the press, and the next press
   * goes on without the key: a lost phone must not stop them adding another.
   */
  const keyOpenHere = async () => {
    if (person === null) return false
    if (await holdsKeyOf(person)) return true
    const goOn = goOnWithoutKey.current || !credentials.some(opensApps)
    goOnWithoutKey.current = false
    if (goOn) return false
    try {
      return await openKeyHere(person)
    } catch (error) {
      goOnWithoutKey.current = promptClosed(error)
      throw error
    }
  }

  /** What went wrong; a cancelled prompt says nothing: by far the most common outcome here. */
  const failure =
    (text: string) =>
    (error: unknown): Notice =>
      promptClosed(error)
        ? null
        : { tone: 'error', text: error instanceof ApiError ? error.message : text }

  async function run(as: string, failed: (error: unknown) => Notice, step: () => Promise<void>) {
    setBusy(as)
    setNotice(null)
    try {
      await step()
    } catch (error) {
      setNotice(failed(error))
    } finally {
      setBusy(null)
    }
  }

  const add = () => {
    // Once it is saved, nothing that ends the rest early may take that back:
    // its row says what is left to do.
    let isSaved = false
    const failed = (error: unknown): Notice => {
      if (isSaved) return { tone: 'ok', text: SAVED.once }
      const alreadyThere = error instanceof Error && error.name === 'InvalidStateError'
      return alreadyThere ? { tone: 'error', text: ALREADY_THERE } : failure(NOT_SAVED)(error)
    }
    return run('add', failed, async () => {
      // Past 15 minutes from the tap, or with the key not open here, a first
      // sheet comes before the one that saves: say what the second one is for,
      // or it reads as the same question twice (AUT-2).
      let confirmed = false
      const stopListening = onConfirmStep((asking) => {
        if (asking) confirmed = true
      })
      const { held, options } = await (async () => ({
        held: await keyOpenHere(),
        options: await enrolCredentialOptions(),
      }))().finally(stopListening)
      if (confirmed) setNotice({ tone: 'warn', text: 'Confirmed. Now create the new passkey.' })

      const made = await ask.current((withLock) => createKeyPasskey(options, withLock), held)
      const { credential: id } = await saveNewPasskey(made, held ? person : null)
      isSaved = true
      const now = await listCredentials()
      onChange(now)
      const saved = now.find((credential) => credential.id === id)
      if (saved?.opens === 'never') {
        const text = saved.store === 'Windows Hello' ? SAVED.hello : SAVED.never
        setNotice({ tone: 'warn', text })
        return
      }
      if (saved?.opens !== 'once') {
        setNotice({ tone: 'ok', text: saved?.opens ? SAVED.ready : SAVED.once })
        return
      }
      // Saving gave no lock: one tap of it makes it ready. Not for a phone that
      // answered by code, which would show a second code: its row says it.
      const byCode =
        made.authenticatorAttachment === 'cross-platform' &&
        made.response.transports?.includes('hybrid')
      if (byCode) {
        setNotice({ tone: 'ok', text: SAVED.once })
        return
      }
      setNotice({ tone: 'ok', text: SAVED.useIt })
      await tapToOpen(saved, SAVED.ready)
    })
  }

  const use = (credential: Credential) =>
    run(credential.id, failure(NOT_OPENED), async () => {
      if (credential.opens === 'once') await keyOpenHere()
      await tapToOpen(
        credential,
        credential.opens === 'ready'
          ? 'Done. You can revoke another one now.'
          : `${knownName(credential) ?? 'It'} now opens your apps.`,
      )
    })

  async function revoke(credential: Credential) {
    setBusy(`revoke ${credential.id}`)
    setNotice(null)
    try {
      await revokeCredential(credential.id)
      onChange(await listCredentials())
      setNotice({ tone: 'ok', text: REVOKED_NOTICE })
    } catch (error) {
      setNotice({
        tone: 'error',
        text: error instanceof ApiError ? error.message : 'Could not revoke that passkey',
      })
    } finally {
      setBusy(null)
    }
  }

  async function signOutOthers() {
    setBusy('sessions')
    setNotice(null)
    try {
      const { revoked } = await revokeOtherSessions()
      setNotice({ tone: 'ok', text: signedOutNotice(revoked) })
    } catch (error) {
      setNotice({
        tone: 'error',
        text: error instanceof Error ? error.message : 'Could not sign out other devices',
      })
    } finally {
      setBusy(null)
    }
  }

  const cannotRevoke = whyNotRevoke(credentials)

  return (
    <section className="card">
      <div className="card-head">
        <h2>Your passkeys</h2>
      </div>
      <p className="card-note">Keep at least two that open your apps.</p>

      {notice?.tone === 'error' ? (
        <ErrorNotice failure="not-saved">{notice.text}</ErrorNotice>
      ) : (
        notice && <div className={`notice ${notice.tone}`}>{notice.text}</div>
      )}

      <ul className="credentials">
        {credentials.map((credential) => {
          const row = passkeyRow(credential, credentials)
          return (
            <li key={credential.id}>
              <div>
                <div>{passkeyName(credential)}</div>
                <div className="cred-meta">
                  Added {formatDate(credential.createdAt)}
                  {credential.lastUsedAt
                    ? ` · last used ${formatDate(credential.lastUsedAt)}`
                    : ' · never used'}
                  {credential.backedUp ? ' · synced' : ' · this device only'}
                </div>
                {row.said && <div className="cred-meta">{row.said}</div>}
              </div>
              <div className="row">
                {row.use && (
                  <button type="button" disabled={busy !== null} onClick={() => use(credential)}>
                    {busy === credential.id ? 'Waiting for your passkey…' : 'Use it now'}
                  </button>
                )}
                <button
                  type="button"
                  className="danger"
                  disabled={row.whyKept !== undefined || busy !== null}
                  onClick={() => revoke(credential)}
                  title={row.whyKept}
                >
                  {busy === `revoke ${credential.id}` ? 'Revoking…' : 'Revoke'}
                </button>
              </div>
            </li>
          )
        })}
      </ul>

      {cannotRevoke && <p className="hint">{cannotRevoke}</p>}

      <div className="row" style={{ marginTop: '1rem' }}>
        <button type="button" className="primary" onClick={add} disabled={busy !== null}>
          {busy === 'add' ? 'Waiting for your passkey…' : 'Add a passkey'}
        </button>
        <button type="button" onClick={signOutOthers} disabled={busy !== null}>
          {busy === 'sessions' ? 'Signing out…' : 'Sign out other devices'}
        </button>
      </div>
    </section>
  )
}
