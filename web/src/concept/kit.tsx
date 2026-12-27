/**
 * What the prototype's screens share. Everything a person would see is today's
 * card, notice, list and button; only {@link Sheet} is the prototype's own.
 */
import type { ReactNode } from 'react'
import { ErrorNotice } from '../errorReports'

/** What a step is doing: the button waits, or the last try failed. */
export interface Step {
  waiting?: boolean
  error?: string | null
}

export function Entry({ children }: { children: ReactNode }) {
  return (
    <div className="page narrow">
      <header className="page-head">
        <h1>Estiva ID</h1>
      </header>
      {children}
    </div>
  )
}

export function Card({
  title,
  badge,
  children,
}: {
  title: string
  badge?: ReactNode
  children: ReactNode
}) {
  return (
    <section className="card">
      <div className="card-head">
        <h2>{title}</h2>
        {badge}
      </div>
      {children}
    </section>
  )
}

export function Failed({ children }: { children?: ReactNode }) {
  return children ? <ErrorNotice failure="sign-in-failed">{children}</ErrorNotice> : null
}

export function Go({
  children,
  waiting,
  onClick,
  danger,
}: {
  children: ReactNode
  waiting?: boolean | undefined
  onClick?: (() => void) | undefined
  danger?: boolean
}) {
  return (
    <button
      type="button"
      className={danger ? 'danger' : 'primary'}
      disabled={waiting}
      onClick={onClick}
    >
      {waiting ? 'Waiting for your passkey…' : children}
    </button>
  )
}

export const Actions = ({ children }: { children: ReactNode }) => (
  <div className="row" style={{ marginTop: '1rem' }}>
    {children}
  </div>
)

/**
 * Stands in for the browser's own passkey window, which a story can't open.
 * Not a screen of ours: each button is one thing the person could do there.
 */
export function Sheet({ picks }: { picks: { label: string; onPick: () => void }[] }) {
  return (
    <aside
      style={{
        margin: '1rem auto 0',
        maxWidth: '30rem',
        padding: '12px 16px',
        border: '2px dashed var(--border-strong)',
        borderRadius: 12,
      }}
    >
      <p className="cred-meta" style={{ margin: '0 0 8px' }}>
        Prototype: the browser's own window. Pick what the person does.
      </p>
      <div className="row">
        {picks.map((pick) => (
          <button key={pick.label} type="button" onClick={pick.onPick}>
            {pick.label}
          </button>
        ))}
      </div>
    </aside>
  )
}
