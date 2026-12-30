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
import { issueToken } from '../../domain/jwt.js'
import { type KeyProofClaim, keyProofDigest } from '../../domain/key-proof.js'
import { withUserSecretKey } from '../../domain/keys.js'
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
async function signIn(device: SoftwareAuthenticator, canLock: boolean, holdsKey = false) {
  const options = await (await post('/auth/login/options', {})).json()
  const response = await post('/auth/login/verify', {
    ...device.authenticate(options.challenge),
    ...(canLock ? { canLock: true } : {}),
    ...(holdsKey ? { holdsKey: true } : {}),
  })
  expect(response.status).toBe(200)
  return { body: (await response.json()) as TapAnswer, cookie: sessionCookie(response) }
}

/** What the browser gets back from a sign-in tap. */
interface TapAnswer {
  verified: boolean
  deviceKey?: {
    credential: string
    proof: string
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

type Tap = { body: TapAnswer; cookie: string }
type Copy = ReturnType<typeof copyFor>

/** What a browser holding a person's key says about a passkey: the tap's challenge, signed with that key. */
async function proofBy(holder: string, tap: Tap, claim: KeyProofClaim) {
  const { credential, proof: challenge } = tap.body.deviceKey ?? { credential: '', proof: '' }
  const signature = await withUserSecretKey(holder, (secret) =>
    Buffer.from(schnorr.sign(keyProofDigest(challenge, credential, claim), secret)).toString('hex'),
  )
  return { challenge, signature }
}

/** The browser of `userId` keeps a locked copy after a tap. */
async function keepCopy(userId: string, tap: Tap, copy: Copy) {
  const proof = await proofBy(userId, tap, { made: copy })
  const credential = tap.body.deviceKey?.credential
  return post('/me/locked-key', { credential, copy, proof }, tap.cookie)
}

/** The browser of `userId` says the stored copy opened. */
async function sayOpened(userId: string, tap: Tap) {
  const opened = tap.body.deviceKey?.locked?.ciphertext ?? ''
  const proof = await proofBy(userId, tap, { opened })
  return post('/me/key-opened', { credential: tap.body.deviceKey?.credential, proof }, tap.cookie)
}

/** Adds a passkey on the account page; `said` is what the browser adds to the new passkey's answer. */
async function addPasskey(cookie: string, aaguid?: string, said: object = {}) {
  const device = authenticator(aaguid)
  const options = await (await post('/auth/credentials/options', {}, cookie)).json()
  const verified = await post(
    '/auth/register/verify',
    { ...device.register(options.challenge), ...said },
    cookie,
  )
  expect(verified.status).toBe(200)
  const answer = (await verified.json()) as { credential: string; proof?: string }
  return { device, ...answer }
}

async function listed(cookie: string) {
  const response = await app.request('/me/credentials', { headers: { cookie } })
  return (
    (await response.json()) as {
      credentials: { id: string; store: string | null; opens?: string }[]
    }
  ).credentials
}
const opens = async (cookie: string) => (await listed(cookie)).map((passkey) => passkey.opens)

const revoke = (cookie: string, id: string | undefined) =>
  app.request(`/me/credentials/${id}`, { method: 'DELETE', headers: { cookie } })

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
  Reflect.deleteProperty(process.env, 'KEYS_NOT_OPENED_FOR')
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
    const { device, pubkey, userId } = await register('ada@example.test')
    const first = await signIn(device, true)
    expect((await keepCopy(userId, first, copyFor(pubkey))).status).toBe(200)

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
  const another = (pubkey: string) => ({ ...copyFor(pubkey), ciphertext: 'C'.repeat(64) })

  it('that has opened the key stands: another cannot replace it', async () => {
    const { device, pubkey, userId } = await register('ada@example.test')
    await keepCopy(userId, await signIn(device, true), copyFor(pubkey))
    expect((await sayOpened(userId, await signIn(device, true))).status).toBe(200)
    const second = await keepCopy(userId, await signIn(device, true), another(pubkey))
    expect(await second.json()).toMatchObject({ outcome: 'kept' })
    expect((await signIn(device, true)).body.deviceKey?.locked).toEqual(copyFor(pubkey))
  })

  it('that never opened gives way to a new one from a browser holding the key', async () => {
    const { device, pubkey, userId } = await register('ada@example.test')
    await keepCopy(userId, await signIn(device, true), copyFor(pubkey))
    const second = await keepCopy(userId, await signIn(device, true), another(pubkey))
    expect(await second.json()).toMatchObject({ outcome: 'saved' })
    expect((await signIn(device, true)).body.deviceKey?.locked).toEqual(another(pubkey))
  })

  it('that replaced another is not counted as opened, or dropped, on the word of a tap that got the first', async () => {
    const { device, pubkey, userId } = await register('ada@example.test')
    await keepCopy(userId, await signIn(device, true), copyFor(pubkey))
    const [opening, failing] = [await signIn(device, true), await signIn(device, true)]
    await keepCopy(userId, await signIn(device, true), another(pubkey))

    expect((await sayOpened(userId, opening)).status).toBe(403)
    const { credential, proof: challenge } = failing.body.deviceKey ?? {}
    await post('/me/locked-key/did-not-open', { credential, challenge }, failing.cookie)
    const now = await signIn(device, true)
    expect(now.body.deviceKey?.locked).toEqual(another(pubkey))
    expect(await opens(now.cookie)).toEqual(['ready'])
  })

  it('that does not open goes, unless it has opened before', async () => {
    const { device, pubkey, userId } = await register('ada@example.test')
    const didNotOpen = async () => {
      const { body, cookie } = await signIn(device, true)
      const { credential, proof: challenge } = body.deviceKey ?? {}
      const said = await post('/me/locked-key/did-not-open', { credential, challenge }, cookie)
      return ((await said.json()) as { dropped: boolean }).dropped
    }
    await keepCopy(userId, await signIn(device, true), copyFor(pubkey))
    expect(await didNotOpen()).toBe(true)
    const again = await signIn(device, true)
    expect(again.body.deviceKey?.locked).toBeUndefined()

    await keepCopy(userId, again, copyFor(pubkey))
    await sayOpened(userId, await signIn(device, true))
    expect(await didNotOpen()).toBe(false)
    expect((await signIn(device, true)).body.deviceKey?.locked).toEqual(copyFor(pubkey))
  })

  it('refuses a copy of a key that is not the person’s', async () => {
    const { device, userId } = await register('ada@example.test')
    const other = 'f'.repeat(64)
    expect((await keepCopy(userId, await signIn(device, true), copyFor(other))).status).toBe(403)
  })

  it('refuses a copy for another person’s passkey', async () => {
    const ada = await register('ada@example.test')
    const bob = await register('bob@example.test')
    const adaTap = await signIn(ada.device, true)
    const bobTap = await signIn(bob.device, true)
    // Bob's session and key, with the challenge Ada's tap was given.
    const tap = { body: adaTap.body, cookie: bobTap.cookie }
    expect((await keepCopy(bob.userId, tap, copyFor(bob.pubkey))).status).toBe(403)
  })

  it('refuses one from a browser that does not hold the person’s key', async () => {
    const { device, pubkey } = await register('ada@example.test')
    const stranger = await register('bob@example.test')
    const tap = await signIn(device, true)
    expect((await keepCopy(stranger.userId, tap, copyFor(pubkey))).status).toBe(403)
    expect((await signIn(device, true)).body.deviceKey?.handOver).toBeDefined()
  })

  it('refuses a proof used before, or one made for another copy', async () => {
    const { device, pubkey, userId } = await register('ada@example.test')
    const tap = await signIn(device, true)
    const proof = await proofBy(userId, tap, { made: copyFor(pubkey) })
    const send = (copy: Copy, by = proof) =>
      post(
        '/me/locked-key',
        { credential: tap.body.deviceKey?.credential, copy, proof: by },
        tap.cookie,
      )
    expect((await send(copyFor(pubkey))).status).toBe(200)
    expect((await send(copyFor(pubkey))).status).toBe(403)

    const next = await signIn(device, true)
    const forFirst = await proofBy(userId, next, { made: copyFor(pubkey) })
    expect((await send(another(pubkey), forFirst)).status).toBe(403)
    expect((await signIn(device, true)).body.deviceKey?.locked).toEqual(copyFor(pubkey))
  })

  it('replaces a copy of a key the person no longer holds, and has not opened the new key yet', async () => {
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
    await query('update webauthn_credentials set key_opened_at = now() where id = $1', [
      credential?.id,
    ])
    const tap = await signIn(device, true)
    expect(tap.body.deviceKey?.handOver?.pubkey).toBe(pubkey)
    expect((await keepCopy(userId, tap, copyFor(pubkey))).status).toBe(200)
    expect(await opens(tap.cookie)).toEqual(['ready'])
    expect((await signIn(device, true)).body.deviceKey?.locked).toEqual(copyFor(pubkey))
  })

  it('refuses a copy for a passkey removed after its tap', async () => {
    const { device, pubkey, userId } = await register('ada@example.test')
    const tap = await signIn(device, true)
    expect(tap.body.deviceKey?.handOver).toBeDefined()
    await query('update webauthn_credentials set revoked_at = now() where user_id = $1', [userId])
    expect((await keepCopy(userId, tap, copyFor(pubkey))).status).toBe(403)
    const kept = await queryOne<{ n: number }>('select count(*)::int as n from locked_keys')
    expect(kept?.n).toBe(0)
  })

  it('is deleted when its passkey is revoked', async () => {
    const { device, pubkey, userId } = await register('ada@example.test')
    await keepCopy(userId, await signIn(device, true), copyFor(pubkey))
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
    const { device: phone } = await addPasskey(cookie)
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
    const { device: phone } = await addPasskey(first.cookie)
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
    const { device: hello, pubkey, userId } = await register('ada@example.test', WINDOWS_HELLO)
    const tap = await signIn(hello, true)
    const { cookie } = tap
    expect((await keepCopy(userId, tap, copyFor(pubkey))).status).toBe(200)
    expect(await offered(cookie, true)).toEqual([hello.credentialIdB64])
    expect(await ownPasskeys(cookie)).toEqual([{ cannotLock: false, signedInWith: true }])
  })
})

describe('a spare passkey made ready to open the key (ESTI-1)', () => {
  /** Ada, whose first passkey has opened her key. */
  async function ada() {
    const person = await register('ada@example.test')
    await keepCopy(person.userId, await signIn(person.device, true), copyFor(person.pubkey))
    const tap = await signIn(person.device, true)
    expect((await sayOpened(person.userId, tap)).status).toBe(200)
    return { ...person, cookie: tap.cookie }
  }

  /** The browser that holds the key locks it to the passkey just added. */
  const lockAsSaved = (
    userId: string,
    cookie: string,
    pubkey: string,
    added: { credential: string; proof?: string },
  ) =>
    keepCopy(
      userId,
      {
        cookie,
        body: {
          verified: true,
          deviceKey: { credential: added.credential, proof: added.proof ?? '' },
        },
      },
      copyFor(pubkey),
    )

  async function handedOver() {
    const row = await queryOne<{ n: number }>(
      "select count(*)::int as n from audit_events where action = 'key.handed_over'",
    )
    return row?.n
  }

  it('is ready as it is saved, and its first tap elsewhere gets the copy, never the key', async () => {
    const { userId, pubkey, cookie } = await ada()
    const before = await handedOver()
    const added = await addPasskey(cookie)
    expect((await lockAsSaved(userId, cookie, pubkey, added)).status).toBe(200)
    expect(await opens(cookie)).toEqual(['opened', 'ready'])

    const { body } = await signIn(added.device, true)
    expect(body.deviceKey?.locked).toEqual(copyFor(pubkey))
    expect(body.deviceKey?.handOver).toBeUndefined()
    expect(await handedOver()).toBe(before)
  })

  it('with no lock as it was saved, one tap where the key is open makes it ready, and hands nothing over', async () => {
    const { userId, pubkey, cookie } = await ada()
    const before = await handedOver()
    const added = await addPasskey(cookie)
    expect(await opens(cookie)).toEqual(['opened', 'once'])
    const tap = await signIn(added.device, true, true)
    expect(tap.body.deviceKey?.handOver).toBeUndefined()
    expect((await keepCopy(userId, tap, copyFor(pubkey))).status).toBe(200)
    expect(await opens(cookie)).toEqual(['opened', 'ready'])
    expect(await handedOver()).toBe(before)
  })

  it('has opened the key only once a browser proves it', async () => {
    const { userId, pubkey, cookie } = await ada()
    const stranger = await register('bob@example.test')
    const added = await addPasskey(cookie)
    await lockAsSaved(userId, cookie, pubkey, added)
    expect((await sayOpened(stranger.userId, await signIn(added.device, true))).status).toBe(403)
    expect(await opens(cookie)).toEqual(['opened', 'ready'])
    expect((await sayOpened(userId, await signIn(added.device, true))).status).toBe(200)
    expect(await opens(cookie)).toEqual(['opened', 'opened'])
  })

  it('counts for Revoke only once it has opened the key', async () => {
    const { userId, pubkey, cookie } = await ada()
    const [first] = await listed(cookie)
    const added = await addPasskey(cookie)
    expect((await revoke(cookie, first?.id)).status).toBe(409)
    await lockAsSaved(userId, cookie, pubkey, added)
    expect((await revoke(cookie, first?.id)).status).toBe(409)
    await sayOpened(userId, await signIn(added.device, true))
    expect((await revoke(cookie, first?.id)).status).toBe(200)
  })

  it('while one that opens nothing can always go', async () => {
    const { cookie } = await ada()
    const added = await addPasskey(cookie)
    expect((await revoke(cookie, added.credential)).status).toBe(200)
  })

  it('in Windows Hello, or one that gave no lock when asked, says it never opens the apps, until it does', async () => {
    const { userId, pubkey, cookie } = await ada()
    await addPasskey(cookie, WINDOWS_HELLO)
    const added = await addPasskey(cookie, undefined, { gaveNoLock: true })
    expect(await opens(cookie)).toEqual(['opened', 'never', 'never'])
    await keepCopy(userId, await signIn(added.device, true, true), copyFor(pubkey))
    expect(await opens(cookie)).toEqual(['opened', 'never', 'ready'])
  })

  it('made through a recovery link says it never opens the apps', async () => {
    const { userId } = await ada()
    const { token: recoveryToken } = await createRecovery({ userId, createdBy: null })
    const options = await (await post('/auth/recover/options', { recoveryToken })).json()
    const recovered = await post(
      '/auth/recover/verify',
      authenticator().register(options.challenge),
    )
    expect((await opens(sessionCookie(recovered))).at(-1)).toBe('never')
  })

  it('is asked for by itself, and only if it is yours', async () => {
    const { cookie } = await ada()
    const bob = await register('bob@example.test')
    const added = await addPasskey(cookie)
    const ask = (credential: string) => post('/auth/reauth/options', { credential }, cookie)
    const { allowCredentials } = await (await ask(added.credential)).json()
    expect(allowCredentials.map(({ id }: { id: string }) => id)).toEqual([
      added.device.credentialIdB64,
    ])
    const bobs = (await listed((await signIn(bob.device, false)).cookie))[0]?.id as string
    expect((await ask(bobs)).status).toBe(404)
  })
})

describe('a person whose key Estiva ID is told not to open', () => {
  function refuse(pubkey: string) {
    process.env.KEYS_NOT_OPENED_FOR = pubkey
    resetConfigForTests()
    app = createApp()
  }

  it('is never handed it, while everyone else is', async () => {
    const ada = await register('ada@example.test')
    const bob = await register('bob@example.test')
    refuse(ada.pubkey)
    expect((await signIn(ada.device, true)).body.deviceKey?.handOver).toBeUndefined()
    expect((await signIn(bob.device, true)).body.deviceKey?.handOver).toBeDefined()
  })

  it('has to be named by public key in hex: anything else stops the service, not the check', () => {
    expect(() => refuse('npub1qa')).toThrow()
  })

  it('has nothing signed for them, and their locked copy still opens', async () => {
    const { device, pubkey, userId } = await register('ada@example.test')
    await keepCopy(userId, await signIn(device, true), copyFor(pubkey))
    const event = {
      kind: 9,
      content: 'hi',
      tags: [['h', 'team']],
      created_at: Math.floor(Date.now() / 1000),
    }
    const { token } = await issueToken({ pubkey, clientId: 'estiva-peek' })
    const sign = () =>
      app.request('/sign', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ event }),
      })
    expect((await sign()).status).toBe(200)
    refuse(pubkey)
    expect((await sign()).status).toBe(403)
    expect((await signIn(device, true)).body.deviceKey?.locked).toEqual(copyFor(pubkey))
  })
})
