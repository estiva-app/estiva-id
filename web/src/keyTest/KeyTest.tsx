/**
 * `/key-test` (PEEKS-1): Miky and Katerina open it once on each device. It
 * asks their passkey to lock and reopen a throwaway key, times a signer in a
 * frame, and walks through Peek's, Ship's and Leaf's addresses to see whether
 * the frame keeps what it stored. Every result is saved by the page itself.
 * Removed when the signer ships (milestone 3).
 */
import { useEffect, useRef, useState } from 'react'
import {
  type PasskeyAnswer,
  askPasskey,
  fingerprint,
  forgetTestPasskey,
  lock,
  makeTestPasskey,
  rpId,
  unlock,
} from './lock'
import { type EventTemplate, bytesToHex, newSecretKey, nip44Encrypt, publicKeyOf } from './signer'

const APPS = ['peek', 'ship', 'leaf'] as const

interface Timings {
  frameReadyMs: number
  sign100Ms: number
  decrypt55Ms: number
}

interface AppCheck {
  app: string
  kept?: { localStorage: boolean; indexedDb: boolean; daysAgo?: number; own?: boolean }
  tap?: { outcome: string }
}

type Step =
  | { kind: 'start' }
  | { kind: 'working'; text: string }
  | { kind: 'locked'; first: PasskeyAnswer; locked: Uint8Array; key: Uint8Array }
  | { kind: 'cannot-lock'; first: PasskeyAnswer }
  | { kind: 'no-answer' }
  | { kind: 'done'; lines: string[] }
  | { kind: 'failed'; text: string }
  | { kind: 'returned'; checks: AppCheck[] }

/** Whether the result was saved. */
async function save(body: Record<string, unknown>): Promise<boolean> {
  try {
    const response = await fetch('/key-test/result', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    })
    return response.ok
  } catch {
    return false
  }
}

/** What went wrong is saved; the screen says what to do next. */
function describe(error: unknown): string {
  if (error instanceof Error && error.name === 'NotAllowedError') {
    return 'The passkey prompt closed. Try again.'
  }
  return "Couldn't finish the test. Try again."
}

const TAP_WORDS: Record<string, string> = {
  works: 'works',
  'no-lock': "works, but can't lock a key",
  blocked: 'blocked by the browser',
  failed: "didn't work",
}

const REMOVED = 'Your browser was asked to remove the test passkey.'
const MAYBE_KEPT = 'If "Estiva key test" is still in your passwords, delete it.'

function template(i: number): EventTemplate {
  return {
    kind: 1111,
    created_at: Math.floor(Date.now() / 1000),
    tags: [
      ['h', '577b5924-80f8-46f7-860b-3aa24b02aa69'],
      ['e', bytesToHex(crypto.getRandomValues(new Uint8Array(32)))],
    ],
    content: `Key test message ${i}: ${'a'.repeat(120 + (i % 7) * 40)}`,
  }
}

/** Time a fresh signer frame: its first answer, then 100 signatures and 55 decryptions at once. */
async function timeSigner(key: Uint8Array): Promise<Timings> {
  const frame = document.createElement('iframe')
  frame.src = '/key-test/frame?mode=signer'
  frame.hidden = true
  const waiting = new Map<string, { resolve: (v: string) => void; reject: (e: Error) => void }>()
  const onMessage = (event: MessageEvent) => {
    if (event.source !== frame.contentWindow || event.origin !== window.location.origin) return
    const reply = event.data as { id: string; result?: string; error?: string }
    const pending = waiting.get(reply.id)
    if (!pending) return
    waiting.delete(reply.id)
    reply.error ? pending.reject(new Error(reply.error)) : pending.resolve(reply.result ?? '')
  }
  window.addEventListener('message', onMessage)
  let next = 0
  const call = (method: string, params: string[] = []) =>
    new Promise<string>((resolve, reject) => {
      const id = String(next++)
      waiting.set(id, { resolve, reject })
      frame.contentWindow?.postMessage({ id, method, params }, window.location.origin)
    })

  try {
    const added = performance.now()
    document.body.append(frame)
    // Messages sent before the frame's code runs are lost, so ask until it answers.
    const ready = await new Promise<number>((resolve, reject) => {
      const give = setTimeout(() => {
        clearInterval(ask)
        reject(new Error('The signer frame never answered'))
      }, 15_000)
      const ask = setInterval(() => {
        void call('ping').then(() => {
          clearInterval(ask)
          clearTimeout(give)
          resolve(performance.now() - added)
        })
      }, 10)
    })

    await call('store_key', [bytesToHex(key)])
    const pubkey = publicKeyOf(key)
    const templates = Array.from({ length: 100 }, (_, i) => JSON.stringify(template(i)))
    let started = performance.now()
    await Promise.all(templates.map((t) => call('sign_event', [t])))
    const sign100Ms = performance.now() - started

    const sealed = Array.from({ length: 55 }, (_, i) =>
      nip44Encrypt(
        key,
        pubkey,
        JSON.stringify({ read: i, text: 'b'.repeat(200 + (i % 11) * 150) }),
      ),
    )
    started = performance.now()
    await Promise.all(sealed.map((c) => call('nip44_decrypt', [pubkey, c])))
    const decrypt55Ms = performance.now() - started

    return {
      frameReadyMs: Math.round(ready),
      sign100Ms: Math.round(sign100Ms),
      decrypt55Ms: Math.round(decrypt55Ms),
    }
  } finally {
    window.removeEventListener('message', onMessage)
    frame.remove()
  }
}

function readReturn(): AppCheck[] | undefined {
  const match = window.location.hash.match(/^#checks=(.+)$/)
  if (!match?.[1]) return undefined
  try {
    const checks = JSON.parse(decodeURIComponent(match[1])) as AppCheck[]
    return Array.isArray(checks) ? checks.slice(0, APPS.length) : undefined
  } catch {
    return undefined
  }
}

function appName(app: string): string {
  return app.charAt(0).toUpperCase() + app.slice(1)
}

export function KeyTest() {
  const [step, setStep] = useState<Step>(() => {
    const checks = readReturn()
    return checks ? { kind: 'returned', checks } : { kind: 'start' }
  })
  const reported = useRef(false)

  // Once per open, whatever the person taps meanwhile.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reads the first step only
  useEffect(() => {
    if (reported.current) return
    reported.current = true
    if (step.kind === 'returned') {
      // Saved only when Leaf, the last app, sent the person here: a link
      // someone made up must not save results in their name. The frames save
      // their own checks too; those are the ones the table trusts.
      if (document.referrer.startsWith(`https://${APPS[APPS.length - 1]}.${rpId()}/`)) {
        void save({ step: 'hop', checks: step.checks })
      }
      window.history.replaceState({}, '', window.location.pathname)
      return
    }
    // Before this run stores a new key: is what an earlier run stored still
    // here? The frame saves its own answer, so tapping Start does not cut it off.
    const frame = document.createElement('iframe')
    frame.src = '/key-test/frame?check=id'
    frame.hidden = true
    document.body.append(frame)
    setTimeout(() => frame.remove(), 10_000)
  }, [])

  async function finish(device: Record<string, unknown>, verdict: string[], key = newSecretKey()) {
    setStep({ kind: 'working', text: 'Timing how fast this device signs…' })
    try {
      const timings = await timeSigner(key)
      if (!(await save({ step: 'device', ...device, timings }))) {
        setStep({ kind: 'failed', text: "Couldn't save the result. Try again." })
        return
      }
      setStep({
        kind: 'done',
        lines: [
          ...verdict,
          `Signer ready in ${timings.frameReadyMs} ms. 100 signatures in ${timings.sign100Ms} ms, 55 decryptions in ${timings.decrypt55Ms} ms.`,
        ],
      })
    } catch (error) {
      // A message is free text; keep the characters the allowed list takes.
      const said = (error as Error).message.replace(/[^A-Za-z0-9 .:'_-]/g, '').slice(0, 80)
      await save({ step: 'error', stage: 'timing', error: /^[A-Za-z]/.test(said) ? said : 'Error' })
      setStep({ kind: 'failed', text: describe(error) })
    }
  }

  async function firstTap() {
    setStep({ kind: 'working', text: 'Waiting for your passkey…' })
    try {
      const first = await askPasskey()
      if (!first.secret) {
        setStep({ kind: 'cannot-lock', first })
        return
      }
      const key = newSecretKey()
      setStep({ kind: 'locked', first, locked: await lock(first.secret, key), key })
    } catch (error) {
      await save({ step: 'error', stage: 'first-tap', error: (error as Error).name })
      if ((error as Error).name === 'NotAllowedError') {
        setStep({ kind: 'no-answer' })
        return
      }
      setStep({ kind: 'failed', text: describe(error) })
    }
  }

  // Asked again without the lock: an answer now means the lock request is what failed.
  async function tapWithoutLock() {
    setStep({ kind: 'working', text: 'Waiting for your passkey…' })
    try {
      const plain = await askPasskey(undefined, { lock: false })
      // The same passkey, asked again with the lock: failing again is a refusal,
      // answering means the first prompt was only cancelled.
      setStep({ kind: 'working', text: 'Once more, to check the lock…' })
      let again: PasskeyAnswer
      try {
        again = await askPasskey(plain.credentialId)
      } catch (error) {
        if ((error as Error).name !== 'NotAllowedError') throw error
        setStep({ kind: 'cannot-lock', first: { ...plain, lockRefused: true } })
        return
      }
      if (!again.secret) {
        setStep({ kind: 'cannot-lock', first: again })
        return
      }
      const key = newSecretKey()
      setStep({ kind: 'locked', first: again, locked: await lock(again.secret, key), key })
    } catch (error) {
      await save({ step: 'error', stage: 'without-lock', error: (error as Error).name })
      setStep({ kind: 'failed', text: describe(error) })
    }
  }

  async function secondTap(first: PasskeyAnswer, locked: Uint8Array, key: Uint8Array) {
    setStep({ kind: 'working', text: 'Waiting for your passkey…' })
    try {
      const again = await askPasskey(first.credentialId)
      const opened = again.secret ? await unlock(again.secret, locked) : undefined
      const reopened = opened !== undefined && bytesToHex(opened) === bytesToHex(key)
      await finish(
        {
          passkey: {
            credentialId: first.credentialId,
            how: first.how,
            canLock: true,
            reopened,
            fingerprint: fingerprint(first.secret as Uint8Array),
          },
        },
        [
          'Your passkey can lock a key on this device.',
          reopened ? 'It opened the key again.' : 'It could not open the key again.',
        ],
        key,
      )
    } catch (error) {
      await save({ step: 'error', stage: 'second-tap', error: (error as Error).name })
      setStep({ kind: 'failed', text: describe(error) })
    }
  }

  async function tryTestPasskey(first: PasskeyAnswer) {
    setStep({ kind: 'working', text: 'Making a test passkey…' })
    const passkey = {
      credentialId: first.credentialId,
      how: first.how,
      canLock: false,
      ...(first.lockRefused ? { lockRefused: true } : {}),
    }
    let made: Awaited<ReturnType<typeof makeTestPasskey>>
    try {
      made = await makeTestPasskey()
    } catch (error) {
      await save({ step: 'error', stage: 'test-passkey', error: (error as Error).name })
      setStep({ kind: 'failed', text: describe(error) })
      return
    }
    setStep({ kind: 'working', text: 'Tap the new test passkey…' })
    let answer: PasskeyAnswer
    let lockRefused = false
    try {
      try {
        answer = await askPasskey(made.credentialId)
      } catch (error) {
        // Windows Hello fails the whole prompt when asked to lock: ask once
        // more without the lock, so "can't lock" is told apart from "didn't answer".
        if ((error as Error).name !== 'NotAllowedError') throw error
        setStep({ kind: 'working', text: 'Once more, without the lock…' })
        answer = await askPasskey(made.credentialId, { lock: false })
        lockRefused = true
      }
    } catch (error) {
      // It exists now, so it goes whatever the tap did.
      const removed = await forgetTestPasskey(made.credentialId)
      await save({ step: 'error', stage: 'test-passkey-tap', error: (error as Error).name })
      setStep({
        kind: 'failed',
        text: `${describe(error)} ${removed ? `${REMOVED} ${MAYBE_KEPT}` : MAYBE_KEPT}`,
      })
      return
    }
    const removed = await forgetTestPasskey(made.credentialId)
    try {
      await finish(
        {
          passkey,
          testPasskey: {
            credentialId: made.credentialId,
            prfEnabled: made.prfEnabled,
            ...(made.aaguid ? { aaguid: made.aaguid } : {}),
            canLock: answer.secret !== undefined,
            fingerprint: answer.secret ? fingerprint(answer.secret) : undefined,
            removed,
            ...(lockRefused ? { lockRefused: true } : {}),
          },
        },
        [
          "Your passkey can't lock a key on this device.",
          answer.secret
            ? 'A new passkey made on this device can.'
            : "A new passkey made on this device can't either.",
          removed ? `${REMOVED} ${MAYBE_KEPT}` : MAYBE_KEPT,
        ],
      )
    } catch (error) {
      await save({ step: 'error', stage: 'test-passkey', error: (error as Error).name })
      setStep({ kind: 'failed', text: describe(error) })
    }
  }

  function goToApps() {
    window.location.assign(`https://${APPS[0]}.${rpId()}/key-test.html`)
  }

  return (
    <div className="page">
      <header className="page-head">
        <h1>Key test</h1>
      </header>
      <div className="card">
        {step.kind === 'start' && (
          <>
            <p className="card-note">
              Checks whether this device's passkey can lock a key, and how fast it signs. Your own
              key is not touched.
            </p>
            <div className="row">
              <button type="button" className="primary" onClick={firstTap}>
                Start
              </button>
            </div>
          </>
        )}
        {step.kind === 'working' && <p className="card-note">{step.text}</p>}
        {step.kind === 'locked' && (
          <>
            <p className="card-note">
              Your passkey locked the test key. Tap it once more to open it.
            </p>
            <div className="row">
              <button
                type="button"
                className="primary"
                onClick={() => secondTap(step.first, step.locked, step.key)}
              >
                Open it
              </button>
            </div>
          </>
        )}
        {step.kind === 'no-answer' && (
          <>
            <p className="card-note">
              Your passkey didn't answer. Saw “Something went wrong”? Try without the lock.
            </p>
            <div className="row">
              <button type="button" className="primary" onClick={tapWithoutLock}>
                Try without the lock
              </button>
              <button type="button" className="link" onClick={firstTap}>
                Try again
              </button>
            </div>
          </>
        )}
        {step.kind === 'cannot-lock' && (
          <>
            <p className="card-note">
              Your passkey can't lock a key on this device. Try a test passkey made only for this
              check?
            </p>
            <div className="row">
              <button type="button" className="primary" onClick={() => tryTestPasskey(step.first)}>
                Try a test passkey
              </button>
              <button
                type="button"
                className="link"
                onClick={() =>
                  finish(
                    {
                      passkey: {
                        credentialId: step.first.credentialId,
                        how: step.first.how,
                        canLock: false,
                        ...(step.first.lockRefused ? { lockRefused: true } : {}),
                      },
                    },
                    ["Your passkey can't lock a key on this device."],
                  )
                }
              >
                Skip
              </button>
            </div>
          </>
        )}
        {step.kind === 'done' && (
          <>
            {step.lines.map((text) => (
              <p key={text} className="card-note">
                {text}
              </p>
            ))}
            <p className="card-note">
              Saved. Last, check Peek, Ship and Leaf. You'll come back here.
            </p>
            <div className="row">
              <button type="button" className="primary" onClick={goToApps}>
                Check Peek, Ship and Leaf
              </button>
            </div>
          </>
        )}
        {step.kind === 'failed' && (
          <>
            <p className="card-note">{step.text}</p>
            <div className="row">
              <button type="button" className="primary" onClick={() => setStep({ kind: 'start' })}>
                Try again
              </button>
            </div>
          </>
        )}
        {step.kind === 'returned' && (
          <>
            {step.checks.map((check) => (
              <p key={check.app} className="card-note">
                {appName(check.app)}:{' '}
                {!check.kept
                  ? "the check didn't answer"
                  : !(check.kept.indexedDb || check.kept.localStorage)
                    ? "didn't keep the test key"
                    : check.kept.own
                      ? `kept its own copy${check.kept.daysAgo ? ` for ${check.kept.daysAgo} days` : ''}`
                      : 'kept the test key'}
                {check.tap
                  ? `; passkey inside ${appName(check.app)}: ${TAP_WORDS[check.tap.outcome] ?? "didn't work"}`
                  : ''}
              </p>
            ))}
            <p className="card-note">Thank you, this device is done.</p>
          </>
        )}
      </div>
    </div>
  )
}
