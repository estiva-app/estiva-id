/** Joining from an invite, up to a second passkey. Redraws `SignIn`'s invite card. */
import { ErrorNotice } from '../errorReports'
import { Actions, Card, Entry, Failed, Go, type Step } from './kit'

const INVITE = { email: 'ravi@estiva.app', name: 'Ravi Chandra', handle: 'ravi' }

export function Join({ waiting, error, onCreate }: Step & { onCreate?: () => void }) {
  return (
    <Entry>
      <Card title="Finish setting up your account">
        <dl className="facts">
          <dt>Email</dt>
          <dd>{INVITE.email}</dd>
          <dt>Name</dt>
          <dd>{INVITE.name}</dd>
          <dt>Handle</dt>
          <dd className="mono">{INVITE.handle}</dd>
        </dl>
        <Failed>{error}</Failed>
        <Actions>
          <Go waiting={waiting} onClick={onCreate}>
            Create my passkey
          </Go>
        </Actions>
        <p className="hint">This link works once.</p>
      </Card>
    </Entry>
  )
}

/** The invite can't be used: ran out, used, or not a real one. Today's words. */
export function InviteOver({ children }: { children: string }) {
  return (
    <Entry>
      <section className="card">
        <ErrorNotice failure="link-not-valid">{children}</ErrorNotice>
        <Go>Sign in with a passkey</Go>
      </section>
    </Entry>
  )
}

/**
 * Their only passkey is in Windows Hello, which signs in but can't keep a key.
 * No skip: joining ends with a passkey that can. Coming back later lands here.
 */
export function KeepsNoKey({
  waiting,
  error,
  again,
  onSave,
}: Step & { again?: boolean; onSave?: () => void }) {
  return (
    <Entry>
      <Card title="Save one more passkey">
        <p className="card-note">
          Windows Hello signs you in, but can't open your apps. Use your phone, a security key or a
          password manager.
        </p>
        {again && (
          <div className="notice warn">That one went to Windows Hello too. Pick another place.</div>
        )}
        <Failed>{error}</Failed>
        <Go waiting={waiting} onClick={onSave}>
          Save another passkey
        </Go>
      </Card>
    </Entry>
  )
}

/** Right after the first one. Can be skipped; the reminder then stays. */
export function SecondPasskey({
  waiting,
  error,
  onSave,
  onSkip,
}: Step & { onSave?: () => void; onSkip?: () => void }) {
  return (
    <Entry>
      <Card title="Add a second passkey">
        <p className="card-note">If you lose your only one, you start again with a new key.</p>
        <Failed>{error}</Failed>
        <Actions>
          <Go waiting={waiting} onClick={onSave}>
            Add a passkey
          </Go>
          <button type="button" className="link" disabled={waiting} onClick={onSkip}>
            Not now
          </button>
        </Actions>
      </Card>
    </Entry>
  )
}

/** Where a click-through ends: the app they were on their way to. */
export function OpensApp({ note, app = 'Peek' }: { note?: string; app?: string }) {
  return (
    <div className="centered">
      <div>
        <p>{app} opens.</p>
        {note && <p className="cred-meta">{note}</p>}
      </div>
    </div>
  )
}
