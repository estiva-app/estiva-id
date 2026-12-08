/**
 * PER-22 acceptance: a person's bot gets a session as them from a link they
 * approve with a passkey, everything it signs says so, and revoking it stops
 * the next request.
 *
 * The refusals are most of this file, because they are what makes the happy
 * path acceptable: only the owner can approve, only a personal bot can ask, the
 * session reaches app sign-in and nothing else, and an ended delegation cannot
 * be laundered into the person's own token.
 */
import { createHash, randomBytes } from 'node:crypto'
import { decodeJwt } from 'jose'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { config, resetConfigForTests } from '../../config.js'
import { closePool, query } from '../../db/pool.js'
import { findAppPolicy } from '../../domain/apps.js'
import { createInvite } from '../../domain/invites.js'
import { createOwnBot, createRoleIdentity, issueServiceCredential } from '../../domain/roles.js'
import { SoftwareAuthenticator } from '../../test/authenticator.js'
import { prepareDatabase, truncateAll } from '../../test/db.js'
import { requestToken } from '../../test/token.js'
import { createApp } from '../app.js'
import { resetDeviceRateLimitForTests } from './device.js'

const app = createApp()
const cfg = config()

const REDIRECT = 'https://peek.test/callback'
const PEEK = 'estiva-peek'

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  app.request(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  })

function sessionCookie(response: Response): string {
  const header = response.headers.get('set-cookie')
  if (!header) throw new Error('expected a session cookie')
  return header.split(';')[0] as string
}

/** A person with a passkey, enrolled the way a real one is. */
async function enrol(email: string, displayName: string) {
  const device = new SoftwareAuthenticator({
    rpId: cfg.RP_ID,
    origin: cfg.RP_ORIGINS[0] as string,
  })
  const invite = await createInvite({ email, displayName, role: 'admin', createdBy: null })
  const options = (await (
    await post('/auth/register/options', { inviteToken: invite.token })
  ).json()) as { challenge: string }
  const verified = await post('/auth/register/verify', device.register(options.challenge))
  expect(verified.status).toBe(200)
  const body = (await verified.json()) as { pubkey: string }
  const row = await query<{ id: string }>('select id from users where email = $1', [email])
  return {
    id: row.rows[0]?.id as string,
    device,
    pubkey: body.pubkey,
    cookie: sessionCookie(verified),
  }
}

async function startRequest(clientId: string, clientSecret: string) {
  const response = await post('/device/authorize', { clientId, clientSecret, label: 'test rig' })
  return {
    status: response.status,
    body: (await response.json()) as {
      device_code: string
      user_code: string
      verification_uri_complete: string
    },
  }
}

async function approve(userCode: string, device: SoftwareAuthenticator) {
  const options = (await (await post(`/device/requests/${userCode}/options`, {})).json()) as {
    challenge: string
  }
  return post(`/device/requests/${userCode}/approve`, device.authenticate(options.challenge))
}

const poll = (deviceCode: string, clientId: string, clientSecret: string) =>
  post('/device/token', { deviceCode, clientId, clientSecret })

/** The whole flow, ending with the bot holding a session cookie. */
async function delegatedCookie(bot: { clientId: string; secret: string }, owner: Person) {
  const started = await startRequest(bot.clientId, bot.secret)
  expect((await approve(started.body.user_code, owner.device)).status).toBe(200)
  // Past the polling interval, so the collect is not answered `slow_down`.
  await query('update device_authorizations set last_polled_at = null')
  const collected = await poll(started.body.device_code, bot.clientId, bot.secret)
  expect(collected.status).toBe(200)
  const body = (await collected.json()) as {
    session_token: string
    cookie_name: string
    delegate_tag: string
    pubkey: string
  }
  return { ...body, cookie: `${body.cookie_name}=${body.session_token}` }
}

/** What Peek does in the headless browser: `/authorize`, then the code grant. */
async function peekToken(cookie: string) {
  const verifier = randomBytes(32).toString('base64url')
  const challenge = createHash('sha256').update(verifier, 'utf8').digest('base64url')
  const params = new URLSearchParams({
    client_id: PEEK,
    redirect_uri: REDIRECT,
    response_type: 'code',
    code_challenge: challenge,
    code_challenge_method: 'S256',
  })
  const authorized = await app.request(`/authorize?${params.toString()}`, { headers: { cookie } })
  const code = new URL(authorized.headers.get('location') ?? '').searchParams.get('code')
  return {
    code,
    exchange: () =>
      requestToken(app, {
        grant_type: 'authorization_code',
        code: code ?? '',
        client_id: PEEK,
        redirect_uri: REDIRECT,
        code_verifier: verifier,
      }),
  }
}

type Person = Awaited<ReturnType<typeof enrol>>

let miky: Person
let bot: { clientId: string; secret: string }
let peekKind: number

beforeAll(async () => {
  await prepareDatabase()
})

beforeEach(async () => {
  await truncateAll()
  resetDeviceRateLimitForTests()
  await query('update app_credentials set redirect_uris = $1 where client_id = $2', [
    [REDIRECT],
    PEEK,
  ])
  miky = await enrol('miky@example.test', 'Miky Example')
  bot = await createOwnBot({ ownerUserId: miky.id, label: 'Claude' })
  // Miky's Claude is a developer's test bot, named in the deployment's settings.
  process.env.DEVELOPER_BOT_CLIENT_IDS = bot.clientId
  resetConfigForTests()
  const policy = await findAppPolicy(PEEK)
  peekKind = policy?.allowedKinds.find((k) => ![0, 27235, 22242].includes(k)) as number
})

afterAll(async () => {
  process.env.DEVELOPER_BOT_CLIENT_IDS = ''
  resetConfigForTests()
  await closePool()
})

describe('the device flow', () => {
  it('gives the bot a session as its owner, and every token from it names the bot', async () => {
    const started = await startRequest(bot.clientId, bot.secret)
    expect(started.status).toBe(200)
    expect(started.body.user_code).toMatch(/^[B-Z]{4}-[B-Z]{4}$/)
    expect(started.body.verification_uri_complete).toContain(started.body.user_code)

    // Before approval, the bot is told to keep waiting.
    const pending = await poll(started.body.device_code, bot.clientId, bot.secret)
    expect(pending.status).toBe(400)
    expect(await pending.json()).toEqual({ error: 'authorization_pending' })

    // The approval screen says who is asking and whose passkey will do.
    const shown = await app.request(`/device/requests/${started.body.user_code.toLowerCase()}`)
    expect(await shown.json()).toMatchObject({
      clientId: bot.clientId,
      ownerDisplayName: 'Miky Example',
      label: 'test rig',
    })

    expect((await approve(started.body.user_code, miky.device)).status).toBe(200)
    await query('update device_authorizations set last_polled_at = null')

    const collected = await poll(started.body.device_code, bot.clientId, bot.secret)
    expect(collected.status).toBe(200)
    const session = (await collected.json()) as {
      session_token: string
      cookie_name: string
      pubkey: string
      delegate_tag: string
    }
    expect(session.pubkey).toBe(miky.pubkey)
    expect(session.delegate_tag).toBe(`${bot.clientId}-as-miky`)

    // Collected once. A second collect is not a second session.
    await query('update device_authorizations set last_polled_at = null')
    const again = await poll(started.body.device_code, bot.clientId, bot.secret)
    expect(await again.json()).toEqual({ error: 'invalid_grant' })

    const cookie = `${session.cookie_name}=${session.session_token}`
    const me = await app.request('/me', { headers: { cookie } })
    expect(await me.json()).toMatchObject({
      pubkey: miky.pubkey,
      delegate: { clientId: bot.clientId },
    })

    const { exchange } = await peekToken(cookie)
    const token = (await (await exchange()).json()) as {
      access_token: string
      refresh_token: string
      expires_in: number
    }
    const claims = decodeJwt(token.access_token)
    expect(claims.sub).toBe(miky.pubkey)
    expect(claims.act).toEqual({ sub: bot.clientId })
    expect(token.expires_in).toBe(cfg.DELEGATED_JWT_TTL_SECONDS)

    // The refresh grant keeps naming the bot.
    const refreshed = (await (
      await requestToken(app, {
        grant_type: 'refresh_token',
        refresh_token: token.refresh_token,
        client_id: PEEK,
      })
    ).json()) as { access_token: string }
    expect(decodeJwt(refreshed.access_token).act).toEqual({ sub: bot.clientId })
  })

  it('signs as the person with the bot tag, audits it, and stops on revoke', async () => {
    const delegated = await delegatedCookie(bot, miky)
    const token = (await (await (await peekToken(delegated.cookie)).exchange()).json()) as {
      access_token: string
    }
    const bearer = { authorization: `Bearer ${token.access_token}` }

    const signed = await post(
      '/sign',
      { event: { kind: peekKind, tags: [['client', 'peek']], content: 'hello' } },
      bearer,
    )
    expect(signed.status).toBe(200)
    const { event } = (await signed.json()) as {
      event: { pubkey: string; tags: string[][]; id: string }
    }
    expect(event.pubkey).toBe(miky.pubkey)
    // The app's own client tag is replaced, not joined.
    expect(event.tags.filter((t) => t[0] === 'client')).toEqual([
      ['client', `${bot.clientId}-as-miky`],
    ])

    const audit = await query<{ detail: Record<string, unknown> }>(
      `select detail from audit_events where action = 'sign.granted' and detail->>'eventId' = $1`,
      [event.id],
    )
    expect(audit.rows[0]?.detail).toMatchObject({ delegate: bot.clientId })

    // Revoke from the account page, with the person's own session.
    const listed = (await (
      await app.request('/me/delegations', { headers: { cookie: miky.cookie } })
    ).json()) as { delegations: { id: string }[] }
    expect(listed.delegations).toHaveLength(1)
    const revoked = await post(
      `/me/delegations/${listed.delegations[0]?.id}/revoke`,
      {},
      { cookie: miky.cookie },
    )
    expect(revoked.status).toBe(200)

    // The very next request, with a token that has not expired.
    const after = await post('/sign', { event: { kind: peekKind, content: 'again' } }, bearer)
    expect(after.status).toBe(401)
    const nip44 = await post('/nip44/encrypt', { plaintext: 'x' }, bearer)
    expect(nip44.status).toBe(401)
  })

  it('does not let an ended delegation become the person’s own token', async () => {
    const delegated = await delegatedCookie(bot, miky)
    const { exchange } = await peekToken(delegated.cookie)
    await query('update sessions set revoked_at = now() where delegate_client_id is not null')
    const response = await exchange()
    expect(response.status).toBe(400)
  })

  it('mints and renews no token once the deployment no longer names the bot', async () => {
    const delegated = await delegatedCookie(bot, miky)
    const first = await (await peekToken(delegated.cookie)).exchange()
    expect(first.status).toBe(200)
    const { refresh_token } = (await first.json()) as { refresh_token: string }
    const { exchange } = await peekToken(delegated.cookie)

    process.env.DEVELOPER_BOT_CLIENT_IDS = ''
    resetConfigForTests()

    expect((await exchange()).status).toBe(400)
    const renewed = await requestToken(app, {
      grant_type: 'refresh_token',
      refresh_token,
      client_id: PEEK,
    })
    expect(renewed.status).toBe(400)
  })

  it('lets a bot taken off the list collect nothing it asked for before', async () => {
    const started = await startRequest(bot.clientId, bot.secret)
    expect((await approve(started.body.user_code, miky.device)).status).toBe(200)
    process.env.DEVELOPER_BOT_CLIENT_IDS = ''
    resetConfigForTests()
    await query('update device_authorizations set last_polled_at = null')
    const collected = await poll(started.body.device_code, bot.clientId, bot.secret)
    expect(collected.status).toBe(403)
    expect(
      (await query('select 1 from sessions where delegate_client_id is not null')).rows,
    ).toHaveLength(0)
  })

  it('reaches app sign-in only — not the account or admin surface', async () => {
    const { cookie } = await delegatedCookie(bot, miky)
    for (const path of ['/me/profile', '/me/credentials', '/me/delegations', '/admin/people']) {
      const response = await app.request(path, { headers: { cookie } })
      expect(response.status, path).toBe(403)
    }
    const bots = await post('/me/bots', { label: 'another' }, { cookie })
    expect(bots.status).toBe(403)
  })
})

describe('who may ask, and who may approve', () => {
  it('refuses an approval by anybody but the bot’s owner', async () => {
    const colleague = await enrol('ada@example.test', 'Ada')
    const started = await startRequest(bot.clientId, bot.secret)
    const response = await approve(started.body.user_code, colleague.device)
    expect(response.status).toBe(403)

    await query('update device_authorizations set last_polled_at = null')
    const polled = await poll(started.body.device_code, bot.clientId, bot.secret)
    expect(await polled.json()).toEqual({ error: 'authorization_pending' })
  })

  it('refuses a person’s own bot the deployment does not name as a developer’s, and logs why', async () => {
    const ada = await enrol('ada@example.test', 'Ada')
    const adasBot = await createOwnBot({ ownerUserId: ada.id, label: 'Claude' })
    const started = await startRequest(adasBot.clientId, adasBot.secret)
    expect(started.status).toBe(403)
    expect(started.body).toMatchObject({ error: { detail: { reason: 'not_a_developer_bot' } } })
    const audit = await query<{ detail: unknown }>(
      `select detail from audit_events where action = 'delegation.request' and outcome = 'refused'`,
    )
    expect(audit.rows.map((r) => r.detail)).toEqual([{ reason: 'not_a_developer_bot' }])
    expect((await query('select 1 from device_authorizations')).rows).toHaveLength(0)
  })

  it('refuses a workspace role, which has nobody to act as', async () => {
    const role = await createRoleIdentity({ displayName: 'Relay Operator' })
    const credential = await issueServiceCredential({
      userId: role.id,
      clientId: 'relay-operator',
      name: 'Relay Operator',
      allowedKinds: [],
    })
    const started = await startRequest(credential.clientId, credential.secret)
    expect(started.status).toBe(401)
  })

  it('refuses a wrong secret, to ask and to collect', async () => {
    expect((await startRequest(bot.clientId, 'wrong')).status).toBe(401)
    const started = await startRequest(bot.clientId, bot.secret)
    expect((await poll(started.body.device_code, bot.clientId, 'wrong')).status).toBe(401)
  })

  it('stops a denied request', async () => {
    const started = await startRequest(bot.clientId, bot.secret)
    expect((await post(`/device/requests/${started.body.user_code}/deny`, {})).status).toBe(200)
    const polled = await poll(started.body.device_code, bot.clientId, bot.secret)
    expect(await polled.json()).toEqual({ error: 'access_denied' })
  })

  it('tells a bot polling too fast to slow down', async () => {
    const started = await startRequest(bot.clientId, bot.secret)
    await poll(started.body.device_code, bot.clientId, bot.secret)
    const second = await poll(started.body.device_code, bot.clientId, bot.secret)
    expect(await second.json()).toEqual({ error: 'slow_down' })
  })
})

/**
 * A link that can no longer be acted on says why (EST-8). On 30 Nov Miky
 * reopened two links the bot had already signed in with and was told to "ask
 * the bot for a new one".
 */
describe('a link that cannot be acted on says why', () => {
  const lookUp = async (userCode: string) => {
    const response = await app.request(`/device/requests/${userCode}`)
    const body = (await response.json()) as {
      error: { message: string; detail?: { reason?: string } }
    }
    return {
      status: response.status,
      reason: body.error.detail?.reason,
      message: body.error.message,
    }
  }

  const expire = () =>
    query(`update device_authorizations set expires_at = now() - interval '1 minute'`)

  it('says a link the bot has signed in with was used, even once it is old', async () => {
    await delegatedCookie(bot, miky)
    const code = (await query<{ user_code: string }>('select user_code from device_authorizations'))
      .rows[0]?.user_code as string
    const looked = await lookUp(code)
    expect(looked).toMatchObject({ status: 404, reason: 'used' })
    expect(looked.message).toMatch(/already used/i)
    await expire()
    expect(await lookUp(code)).toMatchObject({ reason: 'used' })
  })

  it('says an approved link the bot has not collected yet is approved, not that it is signed in', async () => {
    const started = await startRequest(bot.clientId, bot.secret)
    expect((await approve(started.body.user_code, miky.device)).status).toBe(200)
    const looked = await lookUp(started.body.user_code)
    expect(looked).toMatchObject({ status: 404, reason: 'approved' })
    expect(looked.message).not.toMatch(/signed in/i)
    // Pressing Approve again, from a second tab, says the same.
    const again = await post(`/device/requests/${started.body.user_code}/options`, {})
    expect(again.status).toBe(404)
    expect(
      ((await again.json()) as { error: { detail?: { reason?: string } } }).error.detail?.reason,
    ).toBe('approved')
  })

  it('says an approved link the bot never collected has expired, once it is old', async () => {
    const started = await startRequest(bot.clientId, bot.secret)
    await approve(started.body.user_code, miky.device)
    await expire()
    expect(await lookUp(started.body.user_code)).toMatchObject({ reason: 'expired' })
  })

  it('says a denied link was denied, even once it is old', async () => {
    const started = await startRequest(bot.clientId, bot.secret)
    await post(`/device/requests/${started.body.user_code}/deny`, {})
    expect(await lookUp(started.body.user_code)).toMatchObject({ status: 404, reason: 'denied' })
    await expire()
    expect(await lookUp(started.body.user_code)).toMatchObject({ reason: 'denied' })
  })

  it('says a link nobody acted on has expired', async () => {
    const started = await startRequest(bot.clientId, bot.secret)
    await expire()
    const looked = await lookUp(started.body.user_code)
    expect(looked).toMatchObject({ status: 404, reason: 'expired' })
    expect(looked.message).toMatch(/expired/i)
  })

  it('says a code it does not know is not valid', async () => {
    expect(await lookUp('BCDF-GHJK')).toMatchObject({ status: 404, reason: 'unknown' })
    expect(await lookUp('not-a-code')).toMatchObject({ status: 404, reason: 'unknown' })
  })
})
