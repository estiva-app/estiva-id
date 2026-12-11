/**
 * The two screens Estiva ID adds when a person's key moves to their device
 * (project "Peek, Ship and Leaf sign on your device"; approved in PEEKS-2).
 * `continue` is served at `/unlock` (7c249c6b); `cant-lock` is drawn only, for
 * the can't-lock issue.
 *
 * - `continue`: the person is still signed in to Estiva ID, so today they would
 *   pass straight through, but this browser holds no key yet (the first open
 *   after the change, or the browser's storage was cleared). One tap opens it.
 * - `cant-lock`: they signed in with a passkey that can't lock a key (Windows
 *   Hello, PEEKS-1). Decided 11 Dec: they choose another passkey (a phone, a
 *   security key, a password manager) or save one in the browser's password
 *   manager, with no skip.
 *
 * Built from SignIn's own card, button and notice; nothing new here.
 */
import { ErrorNotice } from './errorReports'

export type KeyStage = 'continue' | 'cant-lock'
export type KeyBusy = 'passkey' | 'other' | 'browser' | null

interface Props {
  stage: KeyStage
  /** The app the person is on their way to, from the sign-in request. */
  app: string
  /** Where the passkey they used is stored, when the browser says (PEEKS-1 reads it). */
  store?: string
  busy?: KeyBusy
  error?: string | null
  onPasskey?: () => void
  /** Opens the browser's own passkey sheet: a phone, a security key, a password manager. */
  onOther?: () => void
  onSaveInBrowser?: () => void
}

export function KeyOnDevice({
  stage,
  app,
  store,
  busy = null,
  error = null,
  onPasskey,
  onOther,
  onSaveInBrowser,
}: Props) {
  return (
    <div className="page narrow">
      <header className="page-head">
        <h1>Estiva ID</h1>
      </header>

      {stage === 'continue' && (
        <section className="card">
          <div className="card-head">
            <h2>Continue to {app}</h2>
          </div>

          {error && <ErrorNotice failure="sign-in-failed">{error}</ErrorNotice>}

          <button type="button" className="primary" onClick={onPasskey} disabled={busy !== null}>
            {busy === 'passkey' ? 'Waiting for your passkey…' : 'Continue with passkey'}
          </button>
        </section>
      )}

      {stage === 'cant-lock' && (
        <section className="card">
          <div className="card-head">
            <h2>Use another passkey</h2>
          </div>
          <p className="card-note">{store ?? 'This passkey'} can't open your apps here.</p>

          {error && <ErrorNotice failure="sign-in-failed">{error}</ErrorNotice>}

          <div className="row" style={{ marginTop: '1rem', gap: '1rem' }}>
            <button type="button" className="primary" onClick={onOther} disabled={busy !== null}>
              {busy === 'other' ? 'Waiting for your passkey…' : 'Choose another passkey'}
            </button>
            <button
              type="button"
              className="link"
              onClick={onSaveInBrowser}
              disabled={busy !== null}
            >
              {busy === 'browser' ? 'Waiting for your browser…' : 'Save a passkey here'}
            </button>
          </div>

          <p className="hint">Pick the password manager when asked.</p>
        </section>
      )}
    </div>
  )
}
