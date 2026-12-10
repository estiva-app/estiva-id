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
  kept?: { localStorage: boolean; indexedDb: boolean; daysAgo?: number }
  tap?: { outcome: string }
}

type Step =
  | { kind: 'start' }
  | { kind: 'working'; text: string }
  | { kind: 'locked'; first: PasskeyAnswer; locked: Uint8Array; key: Uint8Array }
  | { kind: 'cannot-lock'; first: PasskeyAnswer }
  | { kind: 'done'; lines: string[] }
  | { kind: 'failed'; text: string }
  | { kind: 'returned'; checks: AppCheck[] }

async function save(body: Record<string, unknown>): Promise<void> {
  await fetch('/key-test/result', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  }).catch(() => undefined)
}

function describe(error: unknown): string {
  if (error instanceof Error && error.name === 'NotAllowedError') {
    return 'The passkey prompt was closed or timed out.'
  }
  return error instanceof Error ? `Something went wrong: ${error.message}` : 'Something went wrong.'
}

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
      const give = setTimeout(() => reject(new Error('The signer frame never answered')), 15_000)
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

  useEffect(() => {
    if (reported.current) return
    reported.current = true
    if (step.kind === 'returned') {
      void save({ step: 'hop', checks: step.checks })
      window.history.replaceState({}, '', window.location.pathname)
      return
    }
    // Before this run stores a new key: is what an earlier run stored still here?
    const frame = document.createElement('iframe')
    frame.src = '/key-test/frame?check=id'
    frame.hidden = true
    document.body.append(frame)
    const gone = setTimeout(() => frame.remove(), 10_000)
    return () => {
      clearTimeout(gone)
      frame.remove()
    }
  }, [step])

  async function finish(device: Record<string, unknown>, verdict: string[], key = newSecretKey()) {
    setStep({ kind: 'working', text: 'Timing how fast this device signs…' })
    try {
      const timings = await timeSigner(key)
      await save({ step: 'device', ...device, timings })
      setStep({
        kind: 'done',
        lines: [
          ...verdict,
          `Signer ready in ${timings.frameReadyMs} ms. 100 signatures in ${timings.sign100Ms} ms, 55 decryptions in ${timings.decrypt55Ms} ms.`,
        ],
      })
    } catch (error) {
      await save({ step: 'error', stage: 'timing', error: (error as Error).message })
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
    const passkey = { credentialId: first.credentialId, how: first.how, canLock: false }
    try {
      const made = await makeTestPasskey()
      setStep({ kind: 'working', text: 'Tap the new test passkey…' })
      const answer = await askPasskey(made.credentialId)
      const removed = await forgetTestPasskey(made.credentialId)
      await finish(
        {
          passkey,
          testPasskey: {
            credentialId: made.credentialId,
            prfEnabled: made.prfEnabled,
            canLock: answer.secret !== undefined,
            fingerprint: answer.secret ? fingerprint(answer.secret) : undefined,
            removed,
          },
        },
        [
          "Your passkey can't lock a key on this device.",
          answer.secret
            ? 'A new passkey made on this device can.'
            : "A new passkey made on this device can't either.",
          removed
            ? 'The test passkey has been removed.'
            : 'Your browser kept the test passkey "Estiva key test". You can delete it in your passwords settings.',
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
              Checks whether your passkey on this device can lock a key, and how fast this device
              signs. It uses a made-up key; your own key is not touched. You tap your passkey twice.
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
        {step.kind === 'cannot-lock' && (
          <>
            <p className="card-note">
              Your passkey can't lock a key on this device. Try a new test passkey made only for
              this check? It is removed afterwards.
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
              Saved. Last, check that Peek, Ship and Leaf keep what this device stored: you pass
              through each and come back here.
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
                {check.kept?.indexedDb || check.kept?.localStorage
                  ? 'kept the test key'
                  : 'did not keep the test key'}
                {check.tap ? `; passkey inside ${appName(check.app)}: ${check.tap.outcome}` : ''}
              </p>
            ))}
            <p className="card-note">All saved. Thank you, this device is done.</p>
          </>
        )}
      </div>
    </div>
  )
}
