/**
 * The two screens Estiva ID adds when a person's key moves to their device
 * (project "Peek, Ship and Leaf sign on your device"; approved in PEEKS-2).
 * Both are served at `/unlock`: `continue` since 7c249c6b, `cant-lock` since
 * PEEKS-16.
 *
 * - `continue`: the person is still signed in to Estiva ID, so today they would
 *   pass straight through, but this browser holds no key yet (the first open
 *   after the change, or the browser's storage was cleared). One tap opens it.
 * - `cant-lock`: they signed in with a passkey that can't lock a key (Windows
 *   Hello, PEEKS-1). Decided 11 Dec: they choose another passkey (a phone, a
 *   security key, a password manager) or save one in the browser's password
 *   manager, with no skip. Without another passkey to choose (`others`),
 *   saving one is the only button (Miky, 22 Dec).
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
  store?: string | undefined
  /** Whether they have another passkey to choose. */
  others?: boolean
  busy?: KeyBusy
  error?: string | null
  /** What the next passkey sheet is for, when one follows another. */
  note?: string | null
  onPasskey?: () => void
  /** Opens the browser's own passkey sheet: a phone, a security key, a password manager. */
  onOther?: () => void
  onSaveInBrowser?: () => void
}

export function KeyOnDevice({
  stage,
  app,
  store,
  others = true,
  busy = null,
  error = null,
  note = null,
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

          {note && <div className="notice ok">{note}</div>}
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

          {note && <div className="notice ok">{note}</div>}
          {error && <ErrorNotice failure="sign-in-failed">{error}</ErrorNotice>}

          <div className="row" style={{ marginTop: '1rem', gap: '1rem' }}>
            {others && (
              <button type="button" className="primary" onClick={onOther} disabled={busy !== null}>
                {busy === 'other' ? 'Waiting for your passkey…' : 'Choose another passkey'}
              </button>
            )}
            <button
              type="button"
              className={others ? 'link' : 'primary'}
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
