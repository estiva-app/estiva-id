/**
 * Approving a bot to act as you (PER-22).
 *
 * The page a bot's `verification_uri_complete` opens. It needs no session: the
 * passkey prompt *is* the authentication, over a challenge bound to this one
 * request, and the server accepts only the bot's owner. So a person who is not
 * signed in approves in one step, and one who is signed in as somebody else
 * cannot approve by accident.
 *
 * It says plainly what approving grants, because this is the one screen in the
 * suite that hands another party your identity: a day of your apps, writes
 * included, every event tagged with the bot's name, revocable from your account.
 */
import { startAuthentication } from '@simplewebauthn/browser'
import { useEffect, useState } from 'react'
import {
  ApiError,
  type DeviceRequest,
  approveDeviceRequest,
  denyDeviceRequest,
  deviceApprovalOptions,
  getDeviceRequest,
} from './api'
import { ErrorNotice } from './errorReports'

type State =
  | { kind: 'loading' }
  | { kind: 'enter' }
  | { kind: 'missing'; message: string; reached: boolean; reason: string | undefined }
  | { kind: 'ready'; request: DeviceRequest }
  | { kind: 'approved'; botName: string }
  | { kind: 'denied' }

/** The request was approved: the bot is signed in, or about to be. */
const settled = (reason: string | undefined) => reason === 'used' || reason === 'approved'
/** The link ran out or was turned down: a new one is needed. */
const lapsed = (reason: string | undefined) => reason === 'expired' || reason === 'denied'

export function DeviceApproval({ initialCode }: { initialCode: string | null }) {
  const [code, setCode] = useState(initialCode ?? '')
  const [state, setState] = useState<State>(initialCode ? { kind: 'loading' } : { kind: 'enter' })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const lookUp = async (value: string) => {
    setError(null)
    setState({ kind: 'loading' })
    try {
      setState({ kind: 'ready', request: await getDeviceRequest(value) })
    } catch (failure) {
      setState({
        kind: 'missing',
        message: failure instanceof Error ? failure.message : 'That code is not valid.',
        // The server answered (a code it does not know); anything else is the server not reached.
        reached: failure instanceof ApiError && failure.status < 500,
        // Why the server refused it (EST-8): used, approved, denied, expired or unknown.
        reason:
          failure instanceof ApiError && typeof failure.detail?.reason === 'string'
            ? failure.detail.reason
            : undefined,
      })
    }
  }

  // biome-ignore lint/correctness/useExhaustiveDependencies: once, for the code in the link.
  useEffect(() => {
    if (initialCode) void lookUp(initialCode)
  }, [])

  /**
   * The link was used, approved, denied or ran out while the card was open
   * (another tab, ten minutes passing): show that answer in place of the card,
   * so its buttons go and nothing is reported as a failure.
   */
  const moved = (failure: unknown): boolean => {
    const reason = failure instanceof ApiError ? failure.detail?.reason : undefined
    if (typeof reason !== 'string' || !(settled(reason) || lapsed(reason))) return false
    setState({ kind: 'missing', message: (failure as ApiError).message, reached: true, reason })
    return true
  }

  const approve = async (request: DeviceRequest) => {
    setBusy(true)
    setError(null)
    try {
      const options = await deviceApprovalOptions(request.userCode)
      const assertion = await startAuthentication({ optionsJSON: options })
      const result = await approveDeviceRequest(request.userCode, assertion)
      setState({ kind: 'approved', botName: result.botName })
    } catch (failure) {
      if (!moved(failure)) setError(failure instanceof Error ? failure.message : 'Approval failed')
    } finally {
      setBusy(false)
    }
  }

  const deny = async (request: DeviceRequest) => {
    setBusy(true)
    try {
      await denyDeviceRequest(request.userCode)
      setState({ kind: 'denied' })
    } catch (failure) {
      if (!moved(failure)) {
        setError(failure instanceof Error ? failure.message : 'Could not deny the request')
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="page narrow">
      <section className="card">
        <div className="card-head">
          <h2>Let a bot act as you</h2>
        </div>

        {state.kind === 'loading' && <p className="card-note">Looking up the request…</p>}

        {/* Already approved: there is nothing left to do here (EST-8). */}
        {state.kind === 'missing' && settled(state.reason) && (
          <p className="card-note">{state.message}</p>
        )}

        {(state.kind === 'enter' || (state.kind === 'missing' && !settled(state.reason))) && (
          <form
            onSubmit={(event) => {
              event.preventDefault()
              void lookUp(code)
            }}
          >
            {state.kind === 'missing' &&
              (lapsed(state.reason) ? (
                // A link that ran out or was denied is an answer, not a failure: not reported.
                <p className="card-note">{state.message}</p>
              ) : (
                <ErrorNotice as="p" failure={state.reached ? 'link-not-valid' : 'not-reached'}>
                  {state.message}
                </ErrorNotice>
              ))}
            <label>
              Code shown by the bot
              <input
                value={code}
                onChange={(event) => setCode(event.target.value)}
                placeholder="BCDF-GHJK"
                autoComplete="off"
              />
            </label>
            <button type="submit" className="primary">
              Continue
            </button>
          </form>
        )}

        {state.kind === 'ready' && (
          <>
            <p>
              <strong>{state.request.botName}</strong> is asking to sign in to Estiva apps as you
              {state.request.label ? ` from “${state.request.label}”` : ''}.
            </p>
            <ul>
              <li>
                It can read and post as you in Peek and Ship for {state.request.sessionHours} hours.
              </li>
              <li>
                Everything it posts is tagged <code>{state.request.clientId}-as-…</code>, and each
                action is recorded in your account history.
              </li>
              <li>
                It cannot change your account, your passkeys or anything in the admin console.
              </li>
              <li>You can revoke it at any time from your account page.</li>
            </ul>
            <p className="card-note">
              Only {state.request.ownerDisplayName ?? 'the person this bot belongs to'} can approve
              this, with their passkey. Code {state.request.userCode}.
            </p>
            {error && (
              <ErrorNotice as="p" failure="not-approved">
                {error}
              </ErrorNotice>
            )}
            <div className="row">
              <button
                type="button"
                className="primary"
                disabled={busy}
                onClick={() => void approve(state.request)}
              >
                Approve with passkey
              </button>
              <button type="button" disabled={busy} onClick={() => void deny(state.request)}>
                Don’t allow
              </button>
            </div>
          </>
        )}

        {state.kind === 'approved' && (
          <p>
            Approved. {state.botName} can now sign in as you. You can close this page, and revoke
            access from <a href="/">your account</a> whenever you like.
          </p>
        )}

        {state.kind === 'denied' && <p>Denied. The bot’s request has been stopped.</p>}
      </section>
    </main>
  )
}
