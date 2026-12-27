/** An admin's page for one person: recovery link, new key, removing, putting back. */
import type { ReactNode } from 'react'
import { ErrorNotice } from '../errorReports'
import { Card } from './kit'

const NAME = 'Ravi Chandra'

export function PersonPage({ removed, children }: { removed?: boolean; children: ReactNode }) {
  return (
    <div className="page">
      <header className="page-head">
        <h1>{NAME}</h1>
        {removed && <span className="chip danger">Offboarded</span>}
      </header>
      {children}
    </div>
  )
}

const Problem = ({ children }: { children?: string | null | undefined }) =>
  children ? <ErrorNotice failure="not-saved">{children}</ErrorNotice> : null

interface Acting {
  busy?: boolean
  error?: string | null
}

export function RecoveryLink({
  busy,
  error,
  issued,
  own,
  onIssue,
}: Acting & { issued?: boolean; own?: boolean; onIssue?: () => void }) {
  return (
    <Card title="Recovery">
      {own ? (
        <p className="card-note">Only another admin can make a link for you.</p>
      ) : (
        <p className="card-note">
          For someone who lost their passkeys. It signs them in, but doesn't open their key.
        </p>
      )}
      {!own && issued && (
        <>
          <div className="notice">Send this to them directly. It works once.</div>
          <p className="mono">https://id.estiva.app/?recover=Yk3v…9QmA</p>
          <div className="row">
            <button type="button">Copy link</button>
            <span className="cred-meta">Expires 28 Dec 2026</span>
          </div>
        </>
      )}
      {!own && !issued && (
        <>
          <Problem>{error}</Problem>
          <div className="row">
            <button type="button" disabled={busy} onClick={onIssue}>
              {busy ? 'Issuing…' : 'Issue a recovery link'}
            </button>
          </div>
          <p className="hint">Check who you are talking to first.</p>
        </>
      )}
    </Card>
  )
}

/** Shows only for somebody who started again with a new key. */
export function NewKeyCard({
  busy,
  error,
  confirming,
  done,
  onAsk,
  onConfirm,
  onCancel,
}: Acting & {
  confirming?: boolean
  done?: boolean
  onAsk?: () => void
  onConfirm?: () => void
  onCancel?: () => void
}) {
  if (done) {
    return (
      <Card title="New key">
        <div className="notice ok">
          {NAME} has their earlier key back. They sign in with a passkey they had before.
        </div>
      </Card>
    )
  }
  return (
    <Card title="New key">
      <p className="card-note">
        {confirming
          ? 'What they wrote since stays under the new key. The earlier key opens only with a passkey they had before.'
          : `${NAME} started again with a new key on 20 Dec 2026.`}
      </p>
      <Problem>{error}</Problem>
      <div className="row">
        {confirming ? (
          <>
            <button type="button" disabled={busy} onClick={onConfirm}>
              {busy ? 'Switching…' : 'Yes, switch back'}
            </button>
            <button type="button" disabled={busy} onClick={onCancel}>
              Cancel
            </button>
          </>
        ) : (
          <button type="button" onClick={onAsk}>
            Switch back to the earlier key
          </button>
        )}
      </div>
    </Card>
  )
}

export function Remove({
  busy,
  error,
  confirming,
  done,
  onAsk,
  onConfirm,
  onCancel,
}: Acting & {
  confirming?: boolean
  done?: boolean
  onAsk?: () => void
  onConfirm?: () => void
  onCancel?: () => void
}) {
  return (
    <Card title="Offboarding">
      {done ? (
        <div className="notice ok">{NAME} is signed out everywhere and can't sign in.</div>
      ) : (
        <p className="card-note">
          Signs them out everywhere and stops their passkeys. What they wrote stays.
        </p>
      )}
      <Problem>{error}</Problem>
      {!done && (
        <div className="row">
          {confirming ? (
            <>
              <button type="button" className="danger" disabled={busy} onClick={onConfirm}>
                {busy ? 'Offboarding…' : `Yes, offboard ${NAME}`}
              </button>
              <button type="button" disabled={busy} onClick={onCancel}>
                Cancel
              </button>
            </>
          ) : (
            <button type="button" className="danger" onClick={onAsk}>
              Offboard this person
            </button>
          )}
        </div>
      )}
    </Card>
  )
}

export function PutBack({
  busy,
  error,
  confirming,
  done,
  onAsk,
  onConfirm,
  onCancel,
}: Acting & {
  confirming?: boolean
  done?: boolean
  onAsk?: () => void
  onConfirm?: () => void
  onCancel?: () => void
}) {
  return (
    <Card title="Reinstate">
      {done ? (
        <div className="notice ok">{NAME} is back and can sign in with the same passkeys.</div>
      ) : (
        <p className="card-note">They come back as the same person, with the same passkeys.</p>
      )}
      <Problem>{error}</Problem>
      {!done && (
        <div className="row">
          {confirming ? (
            <>
              <button type="button" disabled={busy} onClick={onConfirm}>
                {busy ? 'Reinstating…' : `Yes, reinstate ${NAME}`}
              </button>
              <button type="button" disabled={busy} onClick={onCancel}>
                Cancel
              </button>
            </>
          ) : (
            <button type="button" onClick={onAsk}>
              Reinstate this person
            </button>
          )}
        </div>
      )}
    </Card>
  )
}
