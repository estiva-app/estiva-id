/**
 * Signing in again in a browser that is already signed in (PEEKS-31), from a
 * sign-in screen drawn before the first tap: a browser holds one sign-in, so
 * Sign out leaves nothing running there, and the person's open apps carry on.
 */
import { createHash, randomBytes } from 'node:crypto'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { config, resetConfigForTests } from '../../config.js'
import { closePool, query } from '../../db/pool.js'
import { createInvite } from '../../domain/invites.js'
import { sessionOpensKey } from '../../domain/locked-keys.js'
import { createRecovery } from '../../domain/recovery.js'
import { createSession } from '../../domain/sessions.js'
import { createTestAccount } from '../../domain/test-accounts.js'
import { findUserByEmail } from '../../domain/users.js'
import { SoftwareAuthenticator } from '../../test/authenticator.js'
import { prepareDatabase, truncateAll } from '../../test/db.js'
import { requestToken, signIn } from '../../test/token.js'
import { createApp } from '../app.js'
import { resetTestLoginRateLimitForTests } from './test-login.js'

const app = createApp()
const REDIRECT = 'https://ship.test/callback'
const CLIENT = 'estiva-ship'
const DAY = 24 * 60 * 60

const post = (path: string, body: unknown, cookie?: string) =>
  app.request(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(cookie ? { cookie } : {}) },
    body: JSON.stringify(body ?? {}),
  })

const authenticator = () =>
  new SoftwareAuthenticator({
    rpId: config().RP_ID,
    origin: config().RP_ORIGINS[0] as string,
  })

/** The sign-in cookie an answer sets, as the browser sends it back. */
function cookieOf(response: Response): string {
  const set = response.headers.getSetCookie().find((one) => one.startsWith('estiva_id_session='))
  if (!set) throw new Error('the answer signed nobody in')
  return set.split(';')[0] as string
}

async function challenge(path: string, body: unknown, cookie?: string): Promise<string> {
  return ((await (await post(path, body, cookie)).json()) as { challenge: string }).challenge
}

/** Somebody new, with a passkey, signed in in a browser of their own. */
async function newPerson(email: string) {
  const passkey = authenticator()
  const invite = await createInvite({ email, role: 'member', createdBy: null })
  const enrolled = await post(
    '/auth/register/verify',
    passkey.register(await challenge('/auth/register/options', { inviteToken: invite.token })),
  )
  return { passkey, cookie: cookieOf(enrolled) }
}

/** One passkey tap on the sign-in screen, in the browser holding `cookie`. */
async function tap(passkey: SoftwareAuthenticator, cookie?: string): Promise<string> {
  const options = await challenge('/auth/login/options', {}, cookie)
  const response = await post('/auth/login/verify', passkey.authenticate(options), cookie)
  expect(response.status).toBe(200)
  return cookieOf(response)
}

/** Open an app in the browser holding `cookie`: what it renews with. */
async function openApp(cookie: string): Promise<string> {
  const response = await signIn(app, cookie, CLIENT, REDIRECT)
  const body = (await response.json()) as { refresh_token?: string }
  if (!body.refresh_token) throw new Error(`the app did not open: ${JSON.stringify(body)}`)
  return body.refresh_token
}

async function renew(refreshToken: string): Promise<{ status: number; next: string }> {
  const response = await requestToken(app, {
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
    client_id: CLIENT,
  })
  const body = (await response.json()) as { refresh_token?: string }
  return { status: response.status, next: body.refresh_token ?? '' }
}

async function idOf(email: string): Promise<string> {
  const user = await findUserByEmail(email)
  if (!user) throw new Error(`nobody is ${email}`)
  return user.id
}

/** Whether this sign-in still opens Estiva ID. */
const opens = async (cookie: string) =>
  (await app.request('/me', { headers: { cookie } })).status === 200

beforeAll(async () => {
  await prepareDatabase()
})

beforeEach(async () => {
  await truncateAll()
  resetTestLoginRateLimitForTests()
  await query('update app_credentials set redirect_uris = $1 where client_id = $2', [
    [REDIRECT],
    CLIENT,
  ])
})

afterAll(async () => {
  await closePool()
})

describe('the same person signing in again in one browser', () => {
  it('leaves one sign-in, so Sign out ends every app opened before or after', async () => {
    const ada = await newPerson('ada@example.test')
    const peek = await openApp(ada.cookie)

    const second = await tap(ada.passkey, ada.cookie)
    const ship = await openApp(second)

    await post('/auth/logout', {}, second)
    expect(await opens(ada.cookie)).toBe(false)
    expect(await opens(second)).toBe(false)
    expect((await renew(peek)).status).toBe(400)
    expect((await renew(ship)).status).toBe(400)
  })

  it('keeps an app that was already open renewing', async () => {
    const ada = await newPerson('ada@example.test')
    const peek = await openApp(ada.cookie)

    await tap(ada.passkey, ada.cookie)

    const renewed = await renew(peek)
    expect(renewed.status).toBe(200)
    expect((await renew(renewed.next)).status).toBe(200)
  })

  it('keeps an app whose renewal was on its way when the tap came', async () => {
    const ada = await newPerson('ada@example.test')
    const chains: string[] = []
    for (let open = 0; open < 4; open++) chains.push(await openApp(ada.cookie))
    const options = await challenge('/auth/login/options', {}, ada.cookie)

    const [signedIn, ...renewals] = await Promise.all([
      post('/auth/login/verify', ada.passkey.authenticate(options), ada.cookie),
      ...chains.map(renew),
    ])

    const current: string[] = []
    for (const renewal of renewals) {
      expect(renewal.status).toBe(200)
      const after = await renew(renewal.next)
      expect(after.status).toBe(200)
      current.push(after.next)
    }
    await post('/auth/logout', {}, cookieOf(signedIn))
    for (const token of current) expect((await renew(token)).status).toBe(400)
  })

  it('still ends the chain when a spent renewal from the first sign-in is replayed', async () => {
    const ada = await newPerson('ada@example.test')
    const spent = await openApp(ada.cookie)
    const current = (await renew(spent)).next
    const next = (await renew(current)).next

    await tap(ada.passkey, ada.cookie)

    expect((await renew(spent)).status).toBe(400)
    expect((await renew(next)).status).toBe(400)
  })

  it('leaves a sign-in in another browser alone', async () => {
    const ada = await newPerson('ada@example.test')
    const elsewhere = await tap(ada.passkey)
    const app2 = await openApp(elsewhere)

    const second = await tap(ada.passkey, ada.cookie)
    await post('/auth/logout', {}, second)

    expect(await opens(elsewhere)).toBe(true)
    expect((await renew(app2)).status).toBe(200)
  })

  it('counts for a test account too', async () => {
    const qa = await createTestAccount({ email: 'qa-1@example.test', displayName: 'QA-1' })
    const body = { email: 'qa-1@example.test', secret: qa.secret }
    const first = cookieOf(await post('/auth/test-login', body))
    const peek = await openApp(first)

    const second = cookieOf(await post('/auth/test-login', body, first))
    const renewed = await renew(peek)
    expect(renewed.status).toBe(200)

    await post('/auth/logout', {}, second)
    expect(await opens(first)).toBe(false)
    expect((await renew(renewed.next)).status).toBe(400)
  })

  it('starts a new sign-in for a test account that asks for an older one', async () => {
    const qa = await createTestAccount({ email: 'qa-1@example.test', displayName: 'QA-1' })
    const body = { email: 'qa-1@example.test', secret: qa.secret }
    const first = cookieOf(await post('/auth/test-login', body))

    const old = await post(
      '/auth/test-login',
      { ...body, tapped_ago_seconds: 13 * DAY, last_used_ago_seconds: 60 },
      first,
    )

    const { expires_at } = (await old.json()) as { expires_at: string }
    expect((Date.parse(expires_at) - Date.now()) / 1000 / DAY).toBeCloseTo(1, 2)
    expect(await opens(first)).toBe(false)
  })

  it('gives an app that was on its way in a renewal all the same', async () => {
    const ada = await newPerson('ada@example.test')
    const verifier = randomBytes(32).toString('base64url')
    const params = new URLSearchParams({
      client_id: CLIENT,
      redirect_uri: REDIRECT,
      response_type: 'code',
      code_challenge: createHash('sha256').update(verifier, 'utf8').digest('base64url'),
      code_challenge_method: 'S256',
    })
    const sent = await app.request(`/authorize?${params}`, { headers: { cookie: ada.cookie } })
    const code = new URL(sent.headers.get('location') as string).searchParams.get('code')

    await tap(ada.passkey, ada.cookie)

    const entered = await requestToken(app, {
      grant_type: 'authorization_code',
      code: code as string,
      client_id: CLIENT,
      redirect_uri: REDIRECT,
      code_verifier: verifier,
    })
    const { refresh_token } = (await entered.json()) as { refresh_token?: string }
    expect((await renew(refresh_token ?? '')).status).toBe(200)
  })

  it('lasts 14 days and 7 unused ones from the second tap, in the cookie too', async () => {
    const ada = await newPerson('ada@example.test')
    await query(
      `update sessions set authenticated_at = now() - interval '13 days',
                           expires_at = now() + interval '1 day',
                           idle_expires_at = now() + interval '1 hour'`,
    )
    const options = await challenge('/auth/login/options', {}, ada.cookie)
    const response = await post('/auth/login/verify', ada.passkey.authenticate(options), ada.cookie)

    const maxAge = Number(/Max-Age=(\d+)/.exec(response.headers.get('set-cookie') ?? '')?.[1])
    expect(maxAge / DAY).toBeCloseTo(14, 2)
    const { rows } = await query<{ tap: number; end: number; idle: number }>(
      `select extract(epoch from now() - authenticated_at)::float / 86400 as tap,
              extract(epoch from expires_at - now())::float / 86400 as end,
              extract(epoch from idle_expires_at - now())::float / 86400 as idle
         from sessions where revoked_at is null`,
    )
    expect(rows).toHaveLength(1)
    expect(rows[0]?.tap).toBeCloseTo(0, 2)
    expect(rows[0]?.end).toBeCloseTo(14, 2)
    expect(rows[0]?.idle).toBeCloseTo(7, 2)
  })

  it('does not bring back a sign-in ended from another device', async () => {
    const ada = await newPerson('ada@example.test')
    const peek = await openApp(ada.cookie)
    const laptop = await tap(ada.passkey)
    await post('/me/sessions/revoke-others', {}, laptop)

    const again = await tap(ada.passkey, ada.cookie)

    expect(await opens(again)).toBe(true)
    expect(await opens(ada.cookie)).toBe(false)
    expect((await renew(peek)).status).toBe(400)
  })

  it('gives a copy of the old cookie nothing: no fresh tap, and no use once the moment is past', async () => {
    const ada = await newPerson('ada@example.test')
    const addPasskey = async (cookie: string) =>
      (await post('/auth/credentials/options', {}, cookie)).status
    expect(await addPasskey(ada.cookie)).toBe(200)

    const second = await tap(ada.passkey, ada.cookie)

    expect(second).not.toBe(ada.cookie)
    expect(await addPasskey(second)).toBe(200)
    // A request that was on its way still passes, as nobody who just tapped.
    expect(await opens(ada.cookie)).toBe(true)
    expect(await addPasskey(ada.cookie)).toBe(403)

    await query("update replaced_session_tokens set replaced_at = now() - interval '11 seconds'")
    expect(await opens(ada.cookie)).toBe(false)
    expect(await opens(second)).toBe(true)
  })

  it('ends with a sign-out from a browser that never got the new cookie', async () => {
    const ada = await newPerson('ada@example.test')
    const peek = await openApp(ada.cookie)
    const lost = await tap(ada.passkey, ada.cookie)
    await query("update replaced_session_tokens set replaced_at = now() - interval '1 hour'")

    await app.request('/logout', {
      method: 'POST',
      headers: { cookie: ada.cookie, 'sec-fetch-site': 'same-origin' },
    })

    expect(await opens(lost)).toBe(false)
    expect((await renew(peek)).status).toBe(400)
  })

  it('carries on, or is ended by somebody else, from a browser that never got the new cookie', async () => {
    const ada = await newPerson('ada@example.test')
    const grace = await newPerson('grace@example.test')
    const peek = await openApp(ada.cookie)
    const lost = await tap(ada.passkey, ada.cookie)
    await query("update replaced_session_tokens set replaced_at = now() - interval '1 hour'")

    const third = await tap(ada.passkey, ada.cookie)
    expect(await opens(third)).toBe(true)
    const renewed = await renew(peek)
    expect(renewed.status).toBe(200)

    await tap(grace.passkey, ada.cookie)
    for (const cookie of [lost, third]) expect(await opens(cookie)).toBe(false)
    expect((await renew(renewed.next)).status).toBe(400)
  })

  it('keeps one sign-in when two taps arrive at once, and Sign out ends it', async () => {
    const ada = await newPerson('ada@example.test')
    const peek = await openApp(ada.cookie)

    const both = await Promise.all([tap(ada.passkey, ada.cookie), tap(ada.passkey, ada.cookie)])

    const live = await query('select id from sessions where revoked_at is null')
    expect(live.rowCount).toBe(1)
    await post('/auth/logout', {}, both[0])
    for (const cookie of both) expect(await opens(cookie)).toBe(false)
    expect((await renew(peek)).status).toBe(400)
  })

  it('belongs to the passkey tapped last, which decides whether one it adds may open the key', async () => {
    const ada = await newPerson('ada@example.test')
    const added = authenticator()
    await post(
      '/auth/register/verify',
      added.register(await challenge('/auth/credentials/options', {}, ada.cookie)),
      ada.cookie,
    )
    const second = await tap(added, ada.cookie)

    const passkeys = async (cookie: string) =>
      (
        (await (await app.request('/me/credentials', { headers: { cookie } })).json()) as {
          credentials: { id: string; signedInWith: boolean }[]
        }
      ).credentials
    const now = (await passkeys(second)).filter((one) => one.signedInWith)
    expect(now).toHaveLength(1)
    const [newest] = (
      await query<{ id: string }>(
        'select id from webauthn_credentials order by created_at desc limit 1',
      )
    ).rows
    expect(now[0]?.id).toBe(newest?.id)

    const { rows } = await query<{ id: string }>(
      'update webauthn_credentials set opens_key = false where id = $1 returning id',
      [newest?.id],
    )
    expect(rows).toHaveLength(1)
    const session = await query<{ id: string }>('select id from sessions where revoked_at is null')
    expect(await sessionOpensKey(session.rows[0]?.id as string)).toBe(false)
  })
})

describe('a sign-in that hands no app over', () => {
  it('ends the other person’s sign-in and apps when somebody else signs in', async () => {
    const ada = await newPerson('ada@example.test')
    const grace = await newPerson('grace@example.test')
    const adasApp = await openApp(ada.cookie)
    const adaId = await idOf('ada@example.test')

    const graces = await tap(grace.passkey, ada.cookie)

    expect(await opens(ada.cookie)).toBe(false)
    expect((await renew(adasApp)).status).toBe(400)
    expect(await opens(graces)).toBe(true)
    const ended = await query(
      `select 1 from audit_events where action = 'session.revoke' and actor_user_id = $1
                                    and detail->>'via' = 'replaced'`,
      [adaId],
    )
    expect(ended.rowCount).toBe(1)
  })

  it('ends the other person’s sign-in and apps when somebody takes an invite', async () => {
    const ada = await newPerson('ada@example.test')
    const adasApp = await openApp(ada.cookie)
    const invite = await createInvite({
      email: 'grace@example.test',
      role: 'member',
      createdBy: null,
    })
    const options = await challenge('/auth/register/options', { inviteToken: invite.token })

    await post('/auth/register/verify', authenticator().register(options), ada.cookie)

    expect(await opens(ada.cookie)).toBe(false)
    expect((await renew(adasApp)).status).toBe(400)
  })

  it('ends the sign-in and apps from before a recovery', async () => {
    const ada = await newPerson('ada@example.test')
    const before = await openApp(ada.cookie)
    const recovery = await createRecovery({
      userId: await idOf('ada@example.test'),
      createdBy: null,
    })
    const options = await challenge('/auth/recover/options', { recoveryToken: recovery.token })

    const recovered = await post(
      '/auth/recover/verify',
      authenticator().register(options),
      ada.cookie,
    )

    expect(await opens(cookieOf(recovered))).toBe(true)
    expect(await opens(ada.cookie)).toBe(false)
    expect((await renew(before)).status).toBe(400)
  })

  describe('from a bot signed in as the person', () => {
    beforeEach(() => {
      process.env.DEVELOPER_BOT_CLIENT_IDS = CLIENT
      resetConfigForTests()
    })
    afterEach(() => {
      process.env.DEVELOPER_BOT_CLIENT_IDS = ''
      resetConfigForTests()
    })

    it('ends the bot’s sign-in, and never makes its apps the person’s own', async () => {
      const ada = await newPerson('ada@example.test')
      const bot = await createSession({
        userId: await idOf('ada@example.test'),
        delegate: { clientId: CLIENT, tag: 'test-bot' },
      })
      const botCookie = `estiva_id_session=${bot.token}`
      const botsApp = await openApp(botCookie)

      await tap(ada.passkey, botCookie)

      expect((await renew(botsApp)).status).toBe(400)
      const live = await query('select id from sessions where id = $1 and revoked_at is null', [
        bot.id,
      ])
      expect(live.rowCount).toBe(0)
    })
  })
})
