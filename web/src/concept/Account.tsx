/** The account page: the reminder, Your passkeys, Claude's test browser, activity. */
import type { ReactNode } from 'react'
import { ErrorNotice } from '../errorReports'
import { Card, Failed, Go, type Step } from './kit'

export interface Passkey {
  id: string
  name: string
  meta: string
  /** `ready` opens the apps, `once` does after being used once, `never` only signs in. */
  opens: 'ready' | 'once' | 'never'
}

export const PASSKEYS: Record<string, Passkey> = {
  mac: {
    id: 'mac',
    name: 'iCloud Keychain',
    meta: 'Added 2 Nov 2026 · last used today · synced',
    opens: 'ready',
  },
  phone: {
    id: 'phone',
    name: 'Android phone',
    meta: 'Added 27 Dec 2026 · last used today · synced',
    opens: 'ready',
  },
  old: {
    id: 'old',
    name: 'YubiKey',
    meta: 'Added 14 Aug 2026 · last used 1 Dec 2026 · this device only',
    opens: 'once',
  },
  hello: {
    id: 'hello',
    name: 'Windows Hello',
    meta: 'Added 3 Sep 2026 · last used yesterday · this device only',
    opens: 'never',
  },
}

export function Page({ children }: { children: ReactNode }) {
  return (
    <div className="page">
      <header className="page-head">
        <h1>Your account</h1>
        <button type="button" className="link">
          Sign out
        </button>
      </header>
      {children}
    </div>
  )
}

/**
 * Stays until two passkeys open the key; no close button. One line differs:
 * somebody here before this change still has a copy at Estiva ID until then.
 */
export function Reminder({
  copyKept,
  waiting,
  error,
  onAdd,
}: Step & { copyKept?: boolean; onAdd?: () => void }) {
  return (
    <Card title="Add a second passkey">
      <p className="card-note">
        {copyKept
          ? 'Estiva ID keeps a copy of your key until you have two.'
          : 'If you lose your only one, you start again with a new key.'}
      </p>
      <Failed>{error}</Failed>
      <Go waiting={waiting} onClick={onAdd}>
        Add a passkey
      </Go>
    </Card>
  )
}

export type Said = { tone: 'ok' | 'warn' | 'error'; text: ReactNode } | null

/** Said after adding one, by where it went. */
export const SAVED = {
  ready: 'Passkey saved. It opens your apps.',
  hello: "Saved in Windows Hello. It signs you in, but can't open your apps.",
  none: (
    <>
      No passkey on this phone yet. On a device that has one, open Estiva ID, choose{' '}
      <strong>Add a passkey</strong> and pick this phone.
    </>
  ),
  used: 'YubiKey now opens your apps.',
}

/** Only what differs is said on a row: one that opens the apps says nothing. */
export function Passkeys({
  passkeys,
  said = null,
  waiting,
  onAdd,
  onUse,
  onRevoke,
}: {
  passkeys: Passkey[]
  said?: Said
  /** The passkey being used, or `add`. */
  waiting?: string | null
  onAdd?: () => void
  onUse?: (id: string) => void
  onRevoke?: (id: string) => void
}) {
  const opening = passkeys.filter((p) => p.opens === 'ready')
  return (
    <Card title="Your passkeys">
      <p className="card-note">Keep at least two that open your apps.</p>
      {said?.tone === 'error' ? (
        <ErrorNotice failure="not-saved">{said.text}</ErrorNotice>
      ) : (
        said && <div className={`notice ${said.tone}`}>{said.text}</div>
      )}
      <ul className="credentials">
        {passkeys.map((passkey) => {
          const only = passkey.opens === 'ready' && opening.length === 1
          return (
            <li key={passkey.id}>
              <div>
                <div>{passkey.name}</div>
                <div className="cred-meta">{passkey.meta}</div>
                {passkey.opens === 'once' && (
                  <div className="cred-meta">Use it once, so it can open your apps</div>
                )}
                {passkey.opens === 'never' && (
                  <div className="cred-meta">Signs you in, but can't open your apps</div>
                )}
              </div>
              <div className="row">
                {passkey.opens === 'once' && (
                  <button type="button" disabled={!!waiting} onClick={() => onUse?.(passkey.id)}>
                    {waiting === passkey.id ? 'Waiting for your passkey…' : 'Use it now'}
                  </button>
                )}
                <button
                  type="button"
                  className="danger"
                  disabled={only || !!waiting}
                  title={only ? 'The only one that opens your apps. Add another first.' : undefined}
                  onClick={() => onRevoke?.(passkey.id)}
                >
                  Revoke
                </button>
              </div>
            </li>
          )
        })}
      </ul>
      {opening.length === 1 && (
        <p className="hint">
          {opening[0]?.name} is the only one that opens your apps, so it can't be revoked.
        </p>
      )}
      <div className="row" style={{ marginTop: '1rem' }}>
        <button type="button" className="primary" disabled={!!waiting} onClick={onAdd}>
          {waiting === 'add' ? 'Waiting for your passkey…' : 'Add a passkey'}
        </button>
        <button type="button">Sign out other devices</button>
      </div>
    </Card>
  )
}

/** Today's activity card, with the lines this project adds. */
export function Activity({ lines }: { lines: { what: string; by?: string; when: string }[] }) {
  return (
    <Card title="Recent account activity">
      <ul className="credentials">
        {lines.map((line) => (
          <li key={line.what}>
            <div className="row">
              <span>{line.what}</span>
              {line.by && <span className="badge role">by {line.by}</span>}
            </div>
            <div className="cred-meta">{line.when}</div>
          </li>
        ))}
      </ul>
    </Card>
  )
}
