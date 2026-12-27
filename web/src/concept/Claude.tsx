/**
 * Claude's test browser: a developer's tool that asks the person's own device
 * for each signature, for a day. Redraws `DeviceApproval` and `DelegationsCard`.
 */
import { ErrorNotice } from '../errorReports'
import { Actions, Card, Go, type Step } from './kit'

export type Ask =
  | 'loading'
  | 'ready'
  | 'closed'
  | 'cant-open'
  | 'approved'
  | 'denied'
  | 'lapsed'
  | 'not-yours'

export function Approve({
  at,
  waiting,
  error,
  onApprove,
  onDeny,
}: Step & { at: Ask; onApprove?: () => void; onDeny?: () => void }) {
  return (
    <main className="page narrow">
      <Card title="Let Claude test as you">
        {at === 'loading' && <p className="card-note">Looking up the request…</p>}
        {at === 'lapsed' && (
          <p className="card-note">This request ran out. Ask Claude for a new one.</p>
        )}
        {at === 'not-yours' && (
          <ErrorNotice as="p" failure="not-approved">
            Only the person Claude works for can approve this.
          </ErrorNotice>
        )}
        {at === 'denied' && <p>Not allowed. Claude's request is stopped.</p>}
        {at === 'approved' && (
          <p>
            Claude can test as you until tomorrow, 14:05. Stop it any time in{' '}
            <a href="/">your account</a>.
          </p>
        )}
        {at === 'cant-open' && (
          <p className="card-note">
            Windows Hello can't open your key here. Approve on a device where Estiva opens.
          </p>
        )}
        {(at === 'ready' || at === 'closed') && (
          <>
            <p>
              A test browser on <strong>dev-laptop</strong>, for 24 hours:
            </p>
            <ul>
              <li>It can do everything you can.</li>
              <li>It works while Estiva is open on one of your devices.</li>
            </ul>
            {at === 'closed' && (
              <div className="notice">Your key isn't open here yet. Approving opens it.</div>
            )}
            {error && (
              <ErrorNotice as="p" failure="not-approved">
                {error}
              </ErrorNotice>
            )}
            <Actions>
              <Go waiting={waiting} onClick={onApprove}>
                Approve with passkey
              </Go>
              <button type="button" disabled={waiting} onClick={onDeny}>
                Don’t allow
              </button>
            </Actions>
          </>
        )}
      </Card>
    </main>
  )
}

/** On the account page while the day lasts; the card goes when it ends. */
export function TestingAsYou({
  error,
  revoking,
  onRevoke,
}: {
  error?: string | null
  revoking?: boolean
  onRevoke?: () => void
}) {
  return (
    <Card title="Testing as you">
      {error && <ErrorNotice failure="not-saved">{error}</ErrorNotice>}
      <ul className="credentials">
        <li>
          <div>
            <div>Claude</div>
            <div className="cred-meta">On dev-laptop · ends tomorrow, 14:05</div>
          </div>
          <button type="button" disabled={revoking} onClick={onRevoke}>
            {revoking ? 'Revoking…' : 'Revoke'}
          </button>
        </li>
      </ul>
    </Card>
  )
}

/** What the test browser itself shows in place of the app. */
export function TestBrowser({ at }: { at: 'asking' | 'no-device' | 'ended' | 'revoked' }) {
  const says = {
    asking: 'Asking your device…',
    'no-device': 'None of your devices answers. Open Estiva on one.',
    ended: 'The day is over. Ask to test again.',
    revoked: 'Stopped from your account. Ask to test again.',
  }[at]
  return (
    <main className="page narrow">
      <Card title="Testing as Ravi Chandra">
        <p className="card-note">{says}</p>
        {at === 'no-device' && <button type="button">Try again</button>}
        {(at === 'ended' || at === 'revoked') && <button type="button">Ask again</button>}
      </Card>
    </main>
  )
}
