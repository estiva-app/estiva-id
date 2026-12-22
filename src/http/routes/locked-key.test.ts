/**
 * 7c249c6b: a passkey tap at sign-in opens the person's key on the browser.
 *
 * What the browser gets back from a tap is what decides who can hold a key, so
 * every case is asserted on the answer to the tap itself: the key handed over
 * once per passkey, the locked copy after that, and nothing for a tap without
 * the lock, a recovery link, or a person whose key does not open on devices yet.
 */
import { schnorr } from '@noble/curves/secp256k1'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { config, resetConfigForTests } from '../../config.js'
import { closePool, query, queryOne } from '../../db/pool.js'
import { createInvite } from '../../domain/invites.js'
import { createRecovery } from '../../domain/recovery.js'
import { SoftwareAuthenticator } from '../../test/authenticator.js'
import { prepareDatabase, truncateAll } from '../../test/db.js'
import { createApp } from '../app.js'

let app = createApp()

const WINDOWS_HELLO = '08987058-cadc-4b81-b6e1-30de50dcbe96'

function authenticator(aaguid?: string) {
  const cfg = config()
  return new SoftwareAuthenticator({
    rpId: cfg.RP_ID,
    origin: cfg.RP_ORIGINS[0] as string,
    ...(aaguid ? { aaguid } : {}),
  })
}

function sessionCookie(response: Response): string {
  const header = response.headers.get('set-cookie')
  if (!header) throw new Error('expected a session cookie')
  return header.split(';')[0] as string
}

async function post(path: string, body: unknown, cookie?: string): Promise<Response> {
  return app.request(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(cookie ? { cookie } : {}) },
    body: JSON.stringify(body ?? {}),
  })
}

async function register(email: string, aaguid?: string) {
  const device = authenticator(aaguid)
  const invite = await createInvite({ email, displayName: 'Test', role: 'member', createdBy: null })
  const options = await (await post('/auth/register/options', { inviteToken: invite.token })).json()
  const verified = await post('/auth/register/verify', device.register(options.challenge))
  expect(verified.status).toBe(200)
  const { pubkey } = (await verified.json()) as { pubkey: string }
  const user = await queryOne<{ id: string }>('select id from users where email = $1', [email])
  return { device, pubkey, userId: user?.id as string }
}

/** A sign-in tap; `canLock` says the passkey answered with its lock. */
async function signIn(device: SoftwareAuthenticator, canLock: boolean) {
  const options = await (await post('/auth/login/options', {})).json()
  const response = await post('/auth/login/verify', {
    ...device.authenticate(options.challenge),
    ...(canLock ? { canLock: true } : {}),
  })
  expect(response.status).toBe(200)
  return { body: (await response.json()) as TapAnswer, cookie: sessionCookie(response) }
}

/** What the browser gets back from a sign-in tap. */
interface TapAnswer {
  verified: boolean
  deviceKey?: {
    credential: string
    handOver?: { secretKey: string; pubkey: string }
    locked?: { pubkey: string; version: number; iv: string; ciphertext: string }
  }
}

/** A copy the browser would make; the server only stores and returns it. */
const copyFor = (pubkey: string) => ({
  pubkey,
  version: 1,
  iv: 'AAAAAAAAAAAAAAAA',
  ciphertext: 'B'.repeat(64),
})

function useDeviceKeys(mode: 'off' | 'test' | 'all') {
  process.env.DEVICE_KEYS = mode
  resetConfigForTests()
  app = createApp()
}

beforeAll(async () => {
  await prepareDatabase()
})

beforeEach(async () => {
  await truncateAll()
  useDeviceKeys('all')
})

afterEach(() => {
  Reflect.deleteProperty(process.env, 'DEVICE_KEYS')
  resetConfigForTests()
})

afterAll(async () => {
  await closePool()
})

describe('the sign-in tap opens the key', () => {
  it('hands the key over once, for a passkey with no locked copy, and it is the signed-in person’s', async () => {
    const { device, pubkey } = await register('ada@example.test')
    const { body } = await signIn(device, true)
    expect(body.deviceKey?.handOver?.pubkey).toBe(pubkey)
    expect(body.deviceKey?.locked).toBeUndefined()
    const secret = Buffer.from(body.deviceKey?.handOver?.secretKey ?? '', 'hex')
    expect(Buffer.from(schnorr.getPublicKey(secret)).toString('hex')).toBe(pubkey)
  })

  it('answers the next tap with the locked copy, and hands nothing over', async () => {
    const { device, pubkey } = await register('ada@example.test')
    const first = await signIn(device, true)
    const saved = await post(
      '/me/locked-key',
      { credential: first.body.deviceKey?.credential, copy: copyFor(pubkey) },
      first.cookie,
    )
    expect(saved.status).toBe(200)

    const { body } = await signIn(device, true)
    expect(body.deviceKey?.handOver).toBeUndefined()
    expect(body.deviceKey?.locked).toEqual(copyFor(pubkey))
  })

  it('gives nothing to a tap that carried no lock', async () => {
    const { device } = await register('ada@example.test')
    const { body } = await signIn(device, false)
    expect(body.verified).toBe(true)
    expect(body.deviceKey).toBeUndefined()
  })

  it('gives nothing to a person whose key does not open on devices yet (test accounts only)', async () => {
    useDeviceKeys('test')
    const { device } = await register('ada@example.test')
    expect((await signIn(device, true)).body.deviceKey).toBeUndefined()

    await query("update users set test_account = true where email = 'ada@example.test'")
    expect((await signIn(device, true)).body.deviceKey?.handOver).toBeDefined()
  })

  it('gives nothing when it is off', async () => {
    useDeviceKeys('off')
    const { device } = await register('ada@example.test')
    expect((await signIn(device, true)).body.deviceKey).toBeUndefined()
  })
})

describe('the locked copy', () => {
  it('keeps the first copy for a passkey; a second cannot replace it', async () => {
    const { device, pubkey } = await register('ada@example.test')
    const { body, cookie } = await signIn(device, true)
    const credential = body.deviceKey?.credential
    await post('/me/locked-key', { credential, copy: copyFor(pubkey) }, cookie)
    const second = await post(
      '/me/locked-key',
      { credential, copy: { ...copyFor(pubkey), ciphertext: 'C'.repeat(64) } },
      cookie,
    )
    expect(await second.json()).toMatchObject({ outcome: 'kept' })
    expect((await signIn(device, true)).body.deviceKey?.locked?.ciphertext).toBe('B'.repeat(64))
  })

  it('refuses a copy of a key that is not the person’s', async () => {
    const { device } = await register('ada@example.test')
    const { body, cookie } = await signIn(device, true)
    const other = 'f'.repeat(64)
    const response = await post(
      '/me/locked-key',
      { credential: body.deviceKey?.credential, copy: copyFor(other) },
      cookie,
    )
    expect(response.status).toBe(403)
  })

  it('refuses a copy for another person’s passkey', async () => {
    const ada = await register('ada@example.test')
    const bob = await register('bob@example.test')
    const adaTap = await signIn(ada.device, true)
    const bobTap = await signIn(bob.device, true)
    const response = await post(
      '/me/locked-key',
      { credential: adaTap.body.deviceKey?.credential, copy: copyFor(bob.pubkey) },
      bobTap.cookie,
    )
    expect(response.status).toBe(403)
  })

  it('refuses a copy from a sign-in that was not handed the key', async () => {
    const { device, pubkey, userId } = await register('ada@example.test')
    const { cookie } = await signIn(device, false)
    const credential = await queryOne<{ id: string }>(
      'select id from webauthn_credentials where user_id = $1',
      [userId],
    )
    const response = await post(
      '/me/locked-key',
      { credential: credential?.id, copy: copyFor(pubkey) },
      cookie,
    )
    expect(response.status).toBe(403)
    expect((await signIn(device, true)).body.deviceKey?.handOver).toBeDefined()
  })

  it('replaces a copy of a key the person no longer holds', async () => {
    const { device, pubkey, userId } = await register('ada@example.test')
    const credential = await queryOne<{ id: string }>(
      'select id from webauthn_credentials where user_id = $1',
      [userId],
    )
    await query(
      `insert into locked_keys (credential_row_id, user_id, pubkey, version, iv, ciphertext)
       values ($1, $2, $3, 1, '\\x00', '\\x00')`,
      [credential?.id, userId, 'e'.repeat(64)],
    )
    const { body, cookie } = await signIn(device, true)
    expect(body.deviceKey?.handOver?.pubkey).toBe(pubkey)
    const saved = await post(
      '/me/locked-key',
      { credential: body.deviceKey?.credential, copy: copyFor(pubkey) },
      cookie,
    )
    expect(saved.status).toBe(200)
    expect((await signIn(device, true)).body.deviceKey?.locked).toEqual(copyFor(pubkey))
  })

  it('refuses a copy for a passkey removed after its tap', async () => {
    const { device, pubkey, userId } = await register('ada@example.test')
    const { body, cookie } = await signIn(device, true)
    expect(body.deviceKey?.handOver).toBeDefined()
    await query('update webauthn_credentials set revoked_at = now() where user_id = $1', [userId])
    const response = await post(
      '/me/locked-key',
      { credential: body.deviceKey?.credential, copy: copyFor(pubkey) },
      cookie,
    )
    expect(response.status).toBe(403)
    const kept = await queryOne<{ n: number }>('select count(*)::int as n from locked_keys')
    expect(kept?.n).toBe(0)
  })

  it('is deleted when its passkey is revoked', async () => {
    const { device, pubkey, userId } = await register('ada@example.test')
    const { body, cookie } = await signIn(device, true)
    await post(
      '/me/locked-key',
      { credential: body.deviceKey?.credential, copy: copyFor(pubkey) },
      cookie,
    )
    expect((await signIn(device, true)).body.deviceKey?.locked).toBeDefined()
    await query('update webauthn_credentials set revoked_at = now() where user_id = $1', [userId])
    const left = await queryOne<{ n: number }>('select count(*)::int as n from locked_keys')
    expect(left?.n).toBe(0)
  })
})

describe('an admin’s recovery link restores the sign-in, never the key', () => {
  async function recover(userId: string) {
    const recovery = await createRecovery({ userId, createdBy: null })
    const device = authenticator()
    const options = await (
      await post('/auth/recover/options', { recoveryToken: recovery.token })
    ).json()
    const response = await post('/auth/recover/verify', device.register(options.challenge))
    expect(response.status).toBe(200)
    return { device, cookie: sessionCookie(response) }
  }

  it('the passkey the link made never gets the key', async () => {
    const { userId } = await register('ada@example.test')
    const { device } = await recover(userId)
    const { body } = await signIn(device, true)
    expect(body.verified).toBe(true)
    expect(body.deviceKey).toBeUndefined()
  })

  it('nor does a passkey added from the recovered sign-in', async () => {
    const { userId } = await register('ada@example.test')
    const { cookie } = await recover(userId)
    const added = authenticator()
    const options = await (await post('/auth/credentials/options', {}, cookie)).json()
    expect(
      (await post('/auth/register/verify', added.register(options.challenge), cookie)).status,
    ).toBe(200)
    expect((await signIn(added, true)).body.deviceKey).toBeUndefined()
  })

  it('nor does one added after every passkey of the recovered sign-in is gone', async () => {
    const { userId } = await register('ada@example.test')
    const { cookie } = await recover(userId)
    await query('update webauthn_credentials set revoked_at = now() where user_id = $1', [userId])
    const added = authenticator()
    const options = await (await post('/auth/credentials/options', {}, cookie)).json()
    expect(
      (await post('/auth/register/verify', added.register(options.challenge), cookie)).status,
    ).toBe(200)
    expect((await signIn(added, true)).body.deviceKey).toBeUndefined()
  })

  it('nor does a new invite to an account whose passkeys are all gone', async () => {
    const { userId } = await register('ada@example.test')
    await query('update webauthn_credentials set revoked_at = now() where user_id = $1', [userId])
    const device = authenticator()
    const invite = await createInvite({
      email: 'ada@example.test',
      displayName: 'Test',
      role: 'member',
      createdBy: null,
    })
    const options = await (
      await post('/auth/register/options', { inviteToken: invite.token })
    ).json()
    expect((await post('/auth/register/verify', device.register(options.challenge))).status).toBe(
      200,
    )
    expect((await signIn(device, true)).body.deviceKey).toBeUndefined()
  })

  it('nor can a sign-in from before that invite add one that does: the invite ends it', async () => {
    const { device: lost, userId } = await register('ada@example.test')
    const { cookie: old } = await signIn(lost, true)
    await query('update webauthn_credentials set revoked_at = now() where user_id = $1', [userId])
    const invite = await createInvite({
      email: 'ada@example.test',
      displayName: 'Test',
      role: 'member',
      createdBy: null,
    })
    const options = await (
      await post('/auth/register/options', { inviteToken: invite.token }, old)
    ).json()
    const redeemed = await post(
      '/auth/register/verify',
      authenticator().register(options.challenge),
      old,
    )
    expect(redeemed.status).toBe(200)
    expect((await post('/auth/credentials/options', {}, old)).status).toBe(401)
    expect(sessionCookie(redeemed)).not.toBe(old)
  })

  it('two removals sent at once leave the person one passkey', async () => {
    const { userId } = await register('ada@example.test')
    const { cookie } = await recover(userId)
    const added = authenticator()
    const options = await (await post('/auth/credentials/options', {}, cookie)).json()
    await post('/auth/register/verify', added.register(options.challenge), cookie)
    const active = await query<{ id: string }>(
      'select id from webauthn_credentials where user_id = $1 and revoked_at is null',
      [userId],
    )
    expect(active.rows).toHaveLength(2)

    const answers = await Promise.all(
      active.rows.map((row) =>
        app.request(`/me/credentials/${row.id}`, { method: 'DELETE', headers: { cookie } }),
      ),
    )
    expect(answers.map((answer) => answer.status).sort()).toEqual([200, 409])
    const left = await queryOne<{ n: number }>(
      'select count(*)::int as n from webauthn_credentials where user_id = $1 and revoked_at is null',
      [userId],
    )
    expect(left?.n).toBe(1)
  })

  it('while a passkey the person adds themselves does', async () => {
    const { device } = await register('ada@example.test')
    const { cookie } = await signIn(device, false)
    const added = authenticator()
    const options = await (await post('/auth/credentials/options', {}, cookie)).json()
    expect(
      (await post('/auth/register/verify', added.register(options.challenge), cookie)).status,
    ).toBe(200)
    expect((await signIn(added, true)).body.deviceKey?.handOver).toBeDefined()
  })
})

describe('sign-out wipes the key on the browser', () => {
  it('tells the browser to clear Estiva ID’s storage', async () => {
    const { device } = await register('ada@example.test')
    const { cookie } = await signIn(device, true)
    const response = await post('/auth/logout', {}, cookie)
    expect(response.headers.get('clear-site-data')).toBe('"storage"')
  })

  it('leaves the storage alone for a person whose key does not open on devices yet', async () => {
    useDeviceKeys('test')
    const { device } = await register('ada@example.test')
    const { cookie } = await signIn(device, true)
    const response = await post('/auth/logout', {}, cookie)
    expect(response.status).toBe(200)
    expect(response.headers.get('clear-site-data')).toBeNull()
  })
})

describe('a passkey that cannot lock a key: Windows Hello (PEEKS-16)', () => {
  /** The passkeys offered for a tap, by credential id; with `openKey`, for one that opens the key. */
  async function offered(cookie: string, openKey: boolean): Promise<string[]> {
    const response = await post('/auth/reauth/options', openKey ? { openKey } : {}, cookie)
    expect(response.status).toBe(200)
    const { allowCredentials } = (await response.json()) as { allowCredentials: { id: string }[] }
    return allowCredentials.map(({ id }) => id)
  }

  async function addPasskey(cookie: string) {
    const added = authenticator()
    const options = await (await post('/auth/credentials/options', {}, cookie)).json()
    const verified = await post('/auth/register/verify', added.register(options.challenge), cookie)
    expect(verified.status).toBe(200)
    return added
  }

  async function ownPasskeys(cookie: string) {
    const response = await app.request('/me/credentials', { headers: { cookie } })
    const { credentials } = (await response.json()) as {
      credentials: { cannotLock: boolean; signedInWith: boolean }[]
    }
    return credentials.map(({ cannotLock, signedInWith }) => ({ cannotLock, signedInWith }))
  }

  it('is left out of the prompt that opens the key, and still confirms it is you', async () => {
    const { device: hello } = await register('ada@example.test', WINDOWS_HELLO)
    const { cookie } = await signIn(hello, false)
    const phone = await addPasskey(cookie)
    expect(await offered(cookie, true)).toEqual([phone.credentialIdB64])
    expect(await offered(cookie, false)).toEqual([hello.credentialIdB64, phone.credentialIdB64])
  })

  it('as the only passkey, opens no prompt at all rather than one offering anything', async () => {
    const { device: hello } = await register('ada@example.test', WINDOWS_HELLO)
    const { cookie } = await signIn(hello, false)
    const response = await post('/auth/reauth/options', { openKey: true }, cookie)
    expect(response.status).toBe(409)
    expect(((await response.json()) as { error: { detail: unknown } }).error.detail).toEqual({
      reason: 'cannot_lock',
    })
  })

  it('is named on your own list, with the passkey you signed in with', async () => {
    const { device: hello } = await register('ada@example.test', WINDOWS_HELLO)
    const first = await signIn(hello, false)
    const phone = await addPasskey(first.cookie)
    expect(await ownPasskeys(first.cookie)).toEqual([
      { cannotLock: true, signedInWith: true },
      { cannotLock: false, signedInWith: false },
    ])
    expect(await ownPasskeys((await signIn(phone, true)).cookie)).toEqual([
      { cannotLock: true, signedInWith: false },
      { cannotLock: false, signedInWith: true },
    ])
  })

  it('is offered like any other once it has locked the key', async () => {
    const { device: hello, pubkey } = await register('ada@example.test', WINDOWS_HELLO)
    const { body, cookie } = await signIn(hello, true)
    const copy = { credential: body.deviceKey?.credential, copy: copyFor(pubkey) }
    expect((await post('/me/locked-key', copy, cookie)).status).toBe(200)
    expect(await offered(cookie, true)).toEqual([hello.credentialIdB64])
    expect(await ownPasskeys(cookie)).toEqual([{ cannotLock: false, signedInWith: true }])
  })
})
