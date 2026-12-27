/**
 * A recovery link: it signs the person in, and only a passkey of their own
 * opens their key. Redraws `SignIn`'s recovery card and adds what follows it.
 */
import { ErrorNotice } from '../errorReports'
import { Actions, Card, Entry, Failed, Go, type Step } from './kit'

const EMAIL = 'ravi@estiva.app'

/** Also what a new invite shows somebody who was here before. */
export function UseLink({
  waiting,
  error,
  invitedAgain,
  onCreate,
}: Step & { invitedAgain?: boolean; onCreate?: () => void }) {
  return (
    <Entry>
      <Card title={invitedAgain ? 'Welcome back' : 'Get back into your account'}>
        <p className="card-note">
          {invitedAgain ? 'You already have an account here: ' : 'This link is for '}
          <strong>{EMAIL}</strong>. Create a passkey to sign in to it.
        </p>
        <Failed>{error}</Failed>
        <Go waiting={waiting} onClick={onCreate}>
          Create a new passkey
        </Go>
        <p className="hint">
          This link works once. Didn't ask for it? Close this page and tell an admin.
        </p>
      </Card>
    </Entry>
  )
}

export function LinkOver({ children }: { children: string }) {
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
 * Signed in, key still closed. Signing in with the link's passkey another day
 * comes back here. Nothing on this screen changes the key.
 */
export function OpenKey({
  waiting,
  error,
  tried,
  onTry,
  onOtherDevice,
  onStartAgain,
}: Step & {
  /** The last passkey answered, but it isn't one that opens this key. */
  tried?: boolean
  onTry?: () => void
  onOtherDevice?: () => void
  onStartAgain?: () => void
}) {
  return (
    <Entry>
      <Card title="Open your key">
        <p className="card-note">
          Your new passkey signs you in, but can't open your key. One you had before can.
        </p>
        {tried && <div className="notice warn">That passkey can't open your key. Try another.</div>}
        <Failed>{error}</Failed>
        <ul className="credentials">
          <li>
            <div>
              <div>A passkey you had before</div>
              <div className="cred-meta">On a phone, a security key or in a password manager</div>
            </div>
            <Go waiting={waiting} onClick={onTry}>
              Try a passkey
            </Go>
          </li>
          <li>
            <div>
              <div>A device where Estiva still opens</div>
              <div className="cred-meta">Save a passkey there, then use it here</div>
            </div>
            <button type="button" disabled={waiting} onClick={onOtherDevice}>
              Show me how
            </button>
          </li>
          <li>
            <div>
              <div>Neither</div>
              <div className="cred-meta">You get a new key</div>
            </div>
            <button type="button" disabled={waiting} onClick={onStartAgain}>
              Start again
            </button>
          </li>
        </ul>
      </Card>
    </Entry>
  )
}

export function FromOtherDevice({
  waiting,
  error,
  onTry,
  onBack,
}: Step & { onTry?: () => void; onBack?: () => void }) {
  return (
    <Entry>
      <Card title="Use a device where Estiva still opens">
        <ol>
          <li>On that device, open id.estiva.app.</li>
          <li>
            Choose <strong>Add a passkey</strong>.
          </li>
          <li>Save the passkey on your phone or in your password manager.</li>
          <li>Come back here and use it.</li>
        </ol>
        <Failed>{error}</Failed>
        <Actions>
          <Go waiting={waiting} onClick={onTry}>
            Use the new passkey
          </Go>
          <button type="button" className="link" disabled={waiting} onClick={onBack}>
            Back
          </button>
        </Actions>
      </Card>
    </Entry>
  )
}

/** The one step that changes who they are to the apps, so it says what goes. */
export function StartAgain({
  waiting,
  error,
  admin,
  onConfirm,
  onBack,
}: Step & { admin?: boolean; onConfirm?: () => void; onBack?: () => void }) {
  return (
    <Entry>
      <Card title="Start again with a new key?">
        <p className="label-text">You keep</p>
        <ul>
          <li>Your sign-in, email and handle</li>
        </ul>
        <p className="label-text">You lose</p>
        <ul>
          <li>Your teams, until someone adds you again</li>
          <li>Your name on what you wrote before</li>
          <li>Your old direct messages</li>
          <li>What you've read and muted</li>
          {admin && <li>Being an admin, until another admin makes you one</li>}
        </ul>
        <p className="card-note">Your earlier passkeys stop working. An admin can undo this.</p>
        <Failed>{error}</Failed>
        <Actions>
          <Go danger waiting={waiting} onClick={onConfirm}>
            Start again
          </Go>
          <button type="button" className="link" disabled={waiting} onClick={onBack}>
            Back
          </button>
        </Actions>
      </Card>
    </Entry>
  )
}

/** After starting again. The agent's line shows only to somebody who has one. */
export function NewKey({
  agent = true,
  vouched,
  waiting,
  error,
  onVouch,
  onNext,
}: Step & { agent?: boolean; vouched?: boolean; onVouch?: () => void; onNext?: () => void }) {
  return (
    <Entry>
      <Card title="You have a new key">
        <p className="card-note">Ask someone in your teams to add you again.</p>
        <Failed>{error}</Failed>
        {agent && (
          <ul className="credentials">
            <li>
              <div>
                <div>Claude</div>
                <div className="cred-meta">
                  {vouched ? 'Works for you again' : 'Stopped with your old key'}
                </div>
              </div>
              {!vouched && (
                <button type="button" disabled={waiting} onClick={onVouch}>
                  {waiting ? 'Waiting for your passkey…' : 'Keep as my agent'}
                </button>
              )}
            </li>
          </ul>
        )}
        <Actions>
          <Go onClick={onNext}>Continue</Go>
        </Actions>
      </Card>
    </Entry>
  )
}

/** A device whose copy of the key no longer counts, in either direction. */
export function KeyChanged({
  to,
  waiting,
  error,
  onSignIn,
}: Step & { to: 'new' | 'old'; onSignIn?: () => void }) {
  return (
    <Entry>
      <Card title={to === 'new' ? 'You have a new key' : 'Your earlier key is back'}>
        <p className="card-note">
          {to === 'new'
            ? 'You started again on another device. Sign in with a passkey you made since.'
            : 'An admin switched you back. Sign in with a passkey you had before.'}
        </p>
        <Failed>{error}</Failed>
        <Go waiting={waiting} onClick={onSignIn}>
          Sign in with a passkey
        </Go>
      </Card>
    </Entry>
  )
}

/** Today's sign-in card, for somebody who was removed. */
export function RemovedSignIn() {
  return (
    <Entry>
      <Card title="Sign in">
        <Failed>You no longer have access. If that's a mistake, ask an admin.</Failed>
        <Go>Sign in with a passkey</Go>
      </Card>
    </Entry>
  )
}
