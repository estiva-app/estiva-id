/** PEEKS-16: Windows Hello fails a prompt that asks for its lock, so a Windows sign-in asks again without it. */
import { WebAuthnError } from '@simplewebauthn/browser'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createKeyPasskey, signInAsker } from './passkeyPrompt'

const WINDOWS = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/161.0.0.0 Safari/537.36'
const MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/161.0.0.0 Safari/537.36'

/** What the page gets when a prompt closes, as @simplewebauthn hands it on. */
const closed = () =>
  new WebAuthnError({
    message: 'The operation either timed out or was not allowed.',
    code: 'ERROR_PASSTHROUGH_SEE_CAUSE_PROPERTY',
    cause: new DOMException('not allowed', 'NotAllowedError'),
  })

/** A person's prompts, in order: what each one asked for, and how it ended. */
function prompts(...ends: Array<'closes' | 'answers' | Error>) {
  const askedForLock: boolean[] = []
  const tap = async (withLock: boolean) => {
    const end = ends[askedForLock.length]
    askedForLock.push(withLock)
    if (end === 'closes') throw closed()
    if (end instanceof Error) throw end
    return 'signed in'
  }
  return { tap, askedForLock }
}

const on = (userAgent: string) => vi.stubGlobal('navigator', { userAgent })

afterEach(() => vi.unstubAllGlobals())

describe('signing in when the passkey prompt closes', () => {
  it('on Windows asks once more by itself, without the lock, and that signs the person in', async () => {
    on(WINDOWS)
    const { tap, askedForLock } = prompts('closes', 'answers')
    await expect(signInAsker()(tap, true)).resolves.toBe('signed in')
    expect(askedForLock).toEqual([true, false])
  })

  it('on Windows asks only once more: a second cancel gives the button back', async () => {
    on(WINDOWS)
    const { tap, askedForLock } = prompts('closes', 'closes')
    await expect(signInAsker()(tap, true)).rejects.toMatchObject({ name: 'NotAllowedError' })
    expect(askedForLock).toEqual([true, false])
  })

  it('after both closed, the next press asks without the lock, and the one after that with it', async () => {
    on(WINDOWS)
    const press = signInAsker()
    const { tap, askedForLock } = prompts('closes', 'closes', 'answers', 'answers')
    await press(tap, true).catch(() => {})
    await press(tap, true)
    await press(tap, true)
    expect(askedForLock).toEqual([true, false, false, true])
  })

  it('elsewhere a cancel is a cancel: no second prompt', async () => {
    on(MAC)
    const { tap, askedForLock } = prompts('closes', 'answers')
    await expect(signInAsker()(tap, true)).rejects.toMatchObject({ name: 'NotAllowedError' })
    expect(askedForLock).toEqual([true])
  })

  it('asks nothing again when the passkey answered and Estiva ID refused it', async () => {
    on(WINDOWS)
    const { tap, askedForLock } = prompts(new Error('That passkey is not registered here.'))
    await expect(signInAsker()(tap, true)).rejects.toThrow('not registered')
    expect(askedForLock).toEqual([true])
  })

  it('asks nothing again when the lock was not asked for in the first place', async () => {
    on(WINDOWS)
    const { tap, askedForLock } = prompts('closes', 'answers')
    await expect(signInAsker()(tap, false)).rejects.toMatchObject({ name: 'NotAllowedError' })
    expect(askedForLock).toEqual([false])
  })
})

describe('making a passkey', () => {
  const options = {
    challenge: 'AAAA',
    rp: { id: 'estiva.app', name: 'Estiva ID' },
    user: { id: 'AAAA', name: 'qa', displayName: 'QA' },
    pubKeyCredParams: [{ type: 'public-key' as const, alg: -7 }],
    extensions: { credProps: true },
  }

  it('asks the browser for one that can lock the key, and never for the lock itself', async () => {
    const create = vi.fn(async (_request: CredentialCreationOptions) => {
      throw new DOMException('closed', 'NotAllowedError')
    })
    vi.stubGlobal('PublicKeyCredential', class {})
    vi.stubGlobal('navigator', { userAgent: WINDOWS, credentials: { create } })
    await expect(createKeyPasskey(options)).rejects.toMatchObject({ name: 'NotAllowedError' })
    // `prf: {}` exactly: with `eval`, Windows Hello could refuse to save at all.
    expect(create.mock.calls[0]?.[0].publicKey?.extensions).toEqual({ credProps: true, prf: {} })
  })

  it('with the key open here, asks for the lock as it saves, and on Windows saves without it when that is refused', async () => {
    const asked: unknown[] = []
    const create = vi.fn(async (request: CredentialCreationOptions) => {
      asked.push(request.publicKey?.extensions)
      throw new DOMException('closed', 'NotAllowedError')
    })
    vi.stubGlobal('PublicKeyCredential', class {})
    vi.stubGlobal('navigator', { userAgent: WINDOWS, credentials: { create } })
    await signInAsker()((withLock) => createKeyPasskey(options, withLock), true).catch(() => {})
    expect(asked).toEqual([
      { credProps: true, prf: { eval: { first: expect.any(Uint8Array) } } },
      { credProps: true, prf: {} },
    ])
  })
})
