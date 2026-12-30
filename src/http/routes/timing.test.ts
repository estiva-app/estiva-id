/**
 * `POST /timing`: what reaches Sentry is read off the envelope this server
 * sends, so a field that leaks anywhere on the way fails here.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { resetConfigForTests } from '../../config.js'
import { closePool, query } from '../../db/pool.js'
import { issueToken } from '../../domain/jwt.js'
import { createUserWithKey } from '../../domain/users.js'
import { prepareDatabase, truncateAll } from '../../test/db.js'
import { createApp } from '../app.js'

const ORIGIN = 'http://localhost:5191'
const TIMINGS_DSN = 'https://tim456@o1.ingest.de.sentry.io/77'
const ERRORS_DSN = 'https://abc123@o1.ingest.de.sentry.io/42'
const CHROME =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
const PLANTED_TITLE = 'plantedtitle board offsite'
const PLANTED_ADDRESS = 'plantedaddress-5a1c9e'

let app: ReturnType<typeof createApp>
let personToken: string
let personPubkey: string
let qaToken: string
let sentry: ReturnType<typeof vi.fn>
let clock = Date.now()

const timing = () => ({
  release: 'ded93b9c',
  screen: 'issue',
  how: 'new-tab',
  waitMs: 2400,
  ready: 'placeholder-gone',
})

function send(token: string | undefined, body: unknown, headers: Record<string, string> = {}) {
  return app.request('/timing', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      origin: ORIGIN,
      'user-agent': CHROME,
      'x-forwarded-for': '203.0.113.7',
      'cf-connecting-ip': '203.0.113.7',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...headers,
    },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  })
}

const sentCalls = () =>
  sentry.mock.calls.map((call) => ({
    url: String(call[0]),
    body: String((call[1] as RequestInit).body),
  }))
const sentEvent = () => JSON.parse(sentCalls()[0]?.body.split('\n')[2] ?? 'null')

beforeAll(async () => {
  process.env.SENTRY_DSNS = `estiva-ship=${ERRORS_DSN},estiva-peek=${ERRORS_DSN}`
  process.env.TIMINGS_DSNS = `estiva-ship=${TIMINGS_DSN},estiva-leaf=${TIMINGS_DSN}`
  resetConfigForTests()
  await prepareDatabase()
  app = createApp()
})

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ['Date'] })
  clock += 2 * 60 * 60_000
  vi.setSystemTime(clock)
  await truncateAll()
  await query('update app_credentials set redirect_uris = $1 where client_id = $2', [
    [`${ORIGIN}/auth/callback`],
    'estiva-ship',
  ])
  const ada = await createUserWithKey({ email: 'ada@example.test' })
  personPubkey = ada.pubkey
  personToken = (await issueToken({ pubkey: ada.pubkey, clientId: 'estiva-ship' })).token
  const qa = await createUserWithKey({ email: 'qa-1@example.test', testAccount: true })
  qaToken = (await issueToken({ pubkey: qa.pubkey, clientId: 'estiva-ship' })).token
  sentry = vi.fn(async () => new Response('{}', { status: 200 }))
  vi.stubGlobal('fetch', sentry)
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

afterAll(async () => {
  process.env.SENTRY_DSNS = ''
  process.env.TIMINGS_DSNS = ''
  resetConfigForTests()
  await closePool()
})

describe('POST /timing', () => {
  it('refuses a timing without a sign-in, and sends nothing to Sentry', async () => {
    const response = await send(undefined, timing())
    expect(response.status).toBe(401)
    expect(sentry).not.toHaveBeenCalled()
  })

  it('refuses a timing with a token that is not ours', async () => {
    const response = await send('not.a.token', timing())
    expect(response.status).toBe(401)
    expect(sentry).not.toHaveBeenCalled()
  })

  it('sends Sentry a transaction as long as the wait, named by kind of screen, how it was opened and who', async () => {
    const response = await send(personToken, timing())
    expect(response.status).toBe(202)
    expect(await response.json()).toEqual({ sent: true })
    const [call] = sentCalls()
    expect(call?.url).toBe('https://o1.ingest.de.sentry.io/api/77/envelope/')
    expect(call?.body.split('\n')[1]).toBe('{"type":"transaction"}')
    const event = sentEvent()
    expect(event.type).toBe('transaction')
    expect(event.transaction).toBe('open issue')
    expect(Math.round((event.timestamp - event.start_timestamp) * 1000)).toBe(2400)
    expect(event.release).toBe('ded93b9c')
    expect(event.user).toEqual({ id: personPubkey })
    expect(event.tags).toEqual({
      app: 'estiva-ship',
      account: 'person',
      screen: 'issue',
      how: 'new-tab',
      ready: 'placeholder-gone',
      browser: 'Chrome',
    })
  })

  it('sends when Peek’s saved picture showed as a second number beside the wait, never as the wait', async () => {
    await send(personToken, { ...timing(), waitMs: 2400, pictureMs: 180 })
    const event = sentEvent()
    expect(Math.round((event.timestamp - event.start_timestamp) * 1000)).toBe(2400)
    expect(event.measurements).toEqual({ picture: { value: 180, unit: 'millisecond' } })
  })

  it('leaves out a picture number that is not one of ours, and still sends the wait', async () => {
    for (const pictureMs of [-1, 1.5, 2401, 3_600_000, '180', { value: 'plantedtitle' }]) {
      sentry.mockClear()
      expect((await send(personToken, { ...timing(), pictureMs })).status).toBe(202)
      const event = sentEvent()
      expect(event.measurements).toBeUndefined()
      expect(sentCalls()[0]?.body).not.toContain('plantedtitle')
    }
  })

  it('sends a page load’s steps (copy read, first ask, first answer) as measurements beside the wait', async () => {
    await send(personToken, {
      ...timing(),
      waitMs: 2400,
      pictureMs: 900,
      copyMs: 600,
      askMs: 700,
      answerMs: 1500,
    })
    expect(sentEvent().measurements).toEqual({
      picture: { value: 900, unit: 'millisecond' },
      copy: { value: 600, unit: 'millisecond' },
      ask: { value: 700, unit: 'millisecond' },
      answer: { value: 1500, unit: 'millisecond' },
    })
  })

  it('sends the relay’s last answer before the page was ready, and leaves out one past the wait', async () => {
    await send(personToken, { ...timing(), waitMs: 2400, answerMs: 1500, lastMs: 2300 })
    expect(sentEvent().measurements).toEqual({
      answer: { value: 1500, unit: 'millisecond' },
      last: { value: 2300, unit: 'millisecond' },
    })
    sentry.mockClear()
    await send(personToken, { ...timing(), waitMs: 2400, lastMs: 2401 })
    expect(sentEvent().measurements).toBeUndefined()
  })

  it('leaves out a step that is not one of ours, keeps the others, and still sends the wait', async () => {
    for (const bad of [-1, 1.5, 2401, '600', { value: 'plantedtitle' }]) {
      sentry.mockClear()
      expect(
        (
          await send(personToken, {
            ...timing(),
            waitMs: 2400,
            copyMs: bad,
            askMs: bad,
            answerMs: 1500,
          })
        ).status,
      ).toBe(202)
      expect(sentEvent().measurements).toEqual({ answer: { value: 1500, unit: 'millisecond' } })
      expect(sentCalls()[0]?.body).not.toContain('plantedtitle')
    }
  })

  it('sends no steps for an open inside the app, even when the browser sent some', async () => {
    await send(personToken, {
      ...timing(),
      how: 'in-app',
      waitMs: 2400,
      copyMs: 600,
      askMs: 700,
      answerMs: 1500,
    })
    expect(sentEvent().measurements).toBeUndefined()
  })

  // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-page-open-timing-also-carries-where-its-wait-went-and-a-move-inside-the-app-sends-it-too.md
  const spent = {
    spentSignInMs: 0,
    spentCodeMs: 300,
    spentCopyMs: 200,
    spentIdMs: 800,
    spentRelayMs: 250,
    spentWorkMs: 450,
  }

  it('sends where the wait went — six steps adding up to it, the two counts — and the kind of open, beside every moment of the load', async () => {
    await send(personToken, {
      ...timing(),
      waitMs: 2000,
      pictureMs: 100,
      copyMs: 500,
      askMs: 600,
      answerMs: 900,
      lastMs: 1800,
      ...spent,
      idAsks: 2,
      relayAsks: 3,
      kept: false,
    })
    const event = sentEvent()
    // Sentry keeps ten custom measurements and drops the rest unseen: the five moments stay measurements, and where
    // the wait went goes on the open's own span, where nothing is dropped (sign-in and work went missing on 8 Dec).
    expect(Object.keys(event.measurements)).toEqual(['picture', 'copy', 'ask', 'answer', 'last'])
    expect(event.contexts.trace.data).toEqual({
      'spent.sign_in': 0,
      'spent.code': 300,
      'spent.copy': 200,
      'spent.estiva_id': 800,
      'spent.relay': 250,
      'spent.work': 450,
      'asks.estiva_id': 2,
      'asks.relay': 3,
    })
    expect(event.tags.open).toBe('nothing-kept')
  })

  it('sends the steps of a move inside the app too, as a move, with nothing said about what was kept', async () => {
    await send(personToken, {
      ...timing(),
      how: 'in-app',
      waitMs: 2000,
      ...spent,
      idAsks: 2,
      kept: true,
    })
    const event = sentEvent()
    expect(event.contexts.trace.data?.['spent.estiva_id']).toBe(800)
    expect(event.contexts.trace.data?.['asks.estiva_id']).toBe(2)
    expect(event.tags.open).toBe('in-app')
  })

  it('calls a page load that kept something a new tab or reload, and gives one that did not say no kind at all', async () => {
    await send(personToken, { ...timing(), kept: true })
    expect(sentEvent().tags.open).toBe('new-tab-or-reload')
    sentry.mockClear()
    await send(personToken, timing())
    expect(sentEvent().tags.open).toBeUndefined()
  })

  it('names a Leaf page load by what Leaf says it kept, and a Leaf bundle that says nothing gets no kind', async () => {
    await query('update app_credentials set redirect_uris = $1 where client_id = $2', [
      [`${ORIGIN}/auth/callback`],
      'estiva-leaf',
    ])
    const leafToken = (await issueToken({ pubkey: personPubkey, clientId: 'estiva-leaf' })).token
    await send(leafToken, { ...timing(), screen: 'document', kept: false })
    expect(sentEvent().tags.open).toBe('nothing-kept')
    sentry.mockClear()
    await send(leafToken, { ...timing(), screen: 'document', kept: true })
    expect(sentEvent().tags.open).toBe('new-tab-or-reload')
    sentry.mockClear()
    await send(leafToken, { ...timing(), screen: 'document' })
    expect(sentEvent().tags.open).toBeUndefined()
  })

  it('leaves out all six steps when they do not add up to the wait or one is not a whole number, and still sends the wait', async () => {
    for (const bad of [
      { ...spent, spentWorkMs: 451 },
      { ...spent, spentIdMs: 799.5, spentWorkMs: 450.5 },
      { ...spent, spentRelayMs: -250, spentWorkMs: 950 },
      { ...spent, spentCopyMs: 'plantedtitle' },
    ]) {
      sentry.mockClear()
      expect((await send(personToken, { ...timing(), waitMs: 2000, ...bad })).status).toBe(202)
      expect(sentEvent().measurements).toBeUndefined()
      expect(sentEvent().contexts.trace.data).toBeUndefined()
      expect(sentCalls()[0]?.body).not.toContain('plantedtitle')
    }
  })

  it('leaves out a count that is not a whole number within reason, and a kept that is not yes or no', async () => {
    await send(personToken, { ...timing(), idAsks: 2.5, relayAsks: 1e9, kept: 'plantedtitle' })
    const event = sentEvent()
    expect(event.measurements).toBeUndefined()
    expect(event.contexts.trace.data).toBeUndefined()
    expect(event.tags.open).toBeUndefined()
    expect(sentCalls()[0]?.body).not.toContain('plantedtitle')
  })

  it('says how much of the page the copy had, and whether the copy has let data go, on a page load only', async () => {
    await send(personToken, {
      ...timing(),
      how: 'reload',
      kept: true,
      copyHad: 'none',
      copyLetGo: true,
    })
    expect(sentEvent().tags).toMatchObject({ copy_had: 'none', copy_let_go: 'yes' })
    sentry.mockClear()
    await send(personToken, {
      ...timing(),
      how: 'reload',
      kept: true,
      copyHad: 'all',
      copyLetGo: false,
    })
    expect(sentEvent().tags).toMatchObject({ copy_had: 'all', copy_let_go: 'no' })
    sentry.mockClear()
    await send(personToken, { ...timing(), how: 'in-app', copyHad: 'all', copyLetGo: false })
    expect(sentEvent().tags).not.toHaveProperty('copy_had')
    expect(sentEvent().tags).not.toHaveProperty('copy_let_go')
  })

  it('leaves out how much the copy had when it is not one of the three words, and a let-go that is not yes or no', async () => {
    await send(personToken, {
      ...timing(),
      how: 'reload',
      copyHad: 'plantedtitle',
      copyLetGo: 'plantedaddress',
    })
    expect(sentEvent().tags).not.toHaveProperty('copy_had')
    expect(sentEvent().tags).not.toHaveProperty('copy_let_go')
    expect(sentCalls()[0]?.body).not.toMatch(/planted/)
  })

  it('sends the slowest relay request — its wait, kind, whether it waited for the connection, and the kinds it asked, sorted once each — on the open’s span', async () => {
    await send(personToken, {
      ...timing(),
      how: 'in-app',
      waitMs: 4300,
      slowestRelayMs: 3600,
      slowestRelayLane: 'live',
      slowestRelayBeforeLive: true,
      slowestRelayKinds: [30851, 9, 9, 1059],
    })
    expect(sentEvent().contexts.trace.data).toEqual({
      'slowest_relay.ms': 3600,
      'slowest_relay.lane': 'live',
      'slowest_relay.before_live': true,
      'slowest_relay.kinds': '9,1059,30851',
    })
  })

  it('sends nothing of the slowest relay request when its wait is not a whole number within the open', async () => {
    for (const ms of [4301, -1, 12.5, 'plantedtitle'])
      for (const how of ['new-tab', 'in-app']) {
        sentry.mockClear()
        await send(personToken, {
          ...timing(),
          how,
          waitMs: 4300,
          slowestRelayMs: ms,
          slowestRelayLane: 'web',
          slowestRelayKinds: [9],
        })
        expect(sentEvent().contexts.trace.data).toBeUndefined()
        expect(sentCalls()[0]?.body).not.toContain('plantedtitle')
      }
  })

  it('keeps the slowest wait but drops a kind of request, a connection flag or a list of kinds that is not one of ours, so no id, person or team rides along', async () => {
    for (const bad of [
      {
        slowestRelayLane: 'plantedtitle',
        slowestRelayBeforeLive: 'yes',
        slowestRelayKinds: [9, 'plantedaddress'],
      },
      { slowestRelayKinds: [9, { '#h': ['plantedaddress'] }] },
      { slowestRelayKinds: [9, 70000] },
      { slowestRelayKinds: [9, 9.5] },
      { slowestRelayKinds: Array.from({ length: 13 }, (_, i) => i) },
      { slowestRelayKinds: 'f'.repeat(64) },
      { slowestRelayKinds: [] },
    ]) {
      sentry.mockClear()
      await send(personToken, { ...timing(), waitMs: 4300, slowestRelayMs: 3600, ...bad })
      expect(sentEvent().contexts.trace.data).toEqual({ 'slowest_relay.ms': 3600 })
      const envelope = sentCalls()[0]?.body ?? ''
      for (const planted of ['plantedtitle', 'plantedaddress', 'f'.repeat(64)])
        expect(envelope).not.toContain(planted)
    }
  })

  it('sends the open’s freezes — the longest, when it began, and all of them together — on the open’s span', async () => {
    await send(personToken, {
      ...timing(),
      how: 'in-app',
      waitMs: 4300,
      longestFreezeMs: 2700,
      longestFreezeAtMs: 350,
      frozenMs: 3100,
    })
    expect(sentEvent().contexts.trace.data).toEqual({
      'freeze.longest': 2700,
      'freeze.longest_at': 350,
      'freeze.all': 3100,
    })
  })

  it('sends zeros for an open whose browser saw no freeze, and nothing when the browser does not report them', async () => {
    await send(personToken, { ...timing(), waitMs: 4300, longestFreezeMs: 0, frozenMs: 0 })
    expect(sentEvent().contexts.trace.data).toEqual({ 'freeze.longest': 0, 'freeze.all': 0 })
    sentry.mockClear()
    await send(personToken, { ...timing(), waitMs: 4300 })
    expect(sentEvent().contexts.trace.data).toBeUndefined()
  })

  it('sends none of the freezes when one is not a whole number, or they do not fit each other or the open', async () => {
    const fine = { longestFreezeMs: 2700, longestFreezeAtMs: 350, frozenMs: 3100 }
    await send(personToken, { ...timing(), waitMs: 4300, ...fine })
    expect(sentEvent().contexts.trace.data).toMatchObject({ 'freeze.longest': 2700 })
    for (const bad of [
      { longestFreezeMs: 'plantedtitle' },
      { longestFreezeMs: 12.5 },
      { longestFreezeMs: -1 },
      { longestFreezeMs: 3200 }, // longer than all of them
      { longestFreezeMs: 0 }, // none, yet it began somewhere
      { longestFreezeAtMs: 'plantedtitle' },
      { longestFreezeAtMs: undefined },
      { longestFreezeAtMs: 1601 }, // ends after the open
      { frozenMs: 4301 }, // longer than the open
      { frozenMs: { '#h': ['plantedtitle'] } },
    ]) {
      sentry.mockClear()
      await send(personToken, { ...timing(), waitMs: 4300, ...fine, ...bad })
      expect(sentEvent().contexts.trace.data, JSON.stringify(bad)).toBeUndefined()
      expect(sentCalls()[0]?.body).not.toContain('plantedtitle')
    }
  })

  it('sends no picture number when the browser sent none', async () => {
    await send(personToken, timing())
    expect(sentEvent().measurements).toBeUndefined()
  })

  it('sends an open the person left while it was loading, marked left', async () => {
    await send(personToken, { ...timing(), waitMs: 4000, ready: 'left' })
    expect(sentEvent().tags.ready).toBe('left')
  })

  it('marks a QA account as QA', async () => {
    await send(qaToken, timing())
    expect(sentEvent().tags.account).toBe('qa')
  })

  it('sends no address, title, IP address or field off the list, whatever the browser sent', async () => {
    await send(personToken, {
      ...timing(),
      screen: `/issue/${PLANTED_ADDRESS}`,
      title: PLANTED_TITLE,
      url: `${ORIGIN}/issue/${PLANTED_ADDRESS}`,
      user: { ip_address: '203.0.113.7', email: 'ada@example.test' },
      pubkey: 'f'.repeat(64),
    })
    const envelope = sentCalls()[0]?.body ?? ''
    for (const planted of [
      'plantedtitle',
      'offsite',
      'plantedaddress',
      '203.0.113.7',
      'ip_address',
      'example.test',
      'f'.repeat(64),
    ])
      expect(envelope).not.toContain(planted)
    expect(sentEvent().tags.screen).toBe('<unknown>')
  })

  it('refuses a body that is not a timing, and sends nothing', async () => {
    for (const body of [
      'not json',
      { ...timing(), how: 'teleport' },
      { ...timing(), ready: 'whenever' },
      { ...timing(), waitMs: -1 },
      { ...timing(), waitMs: 1.5 },
      { ...timing(), waitMs: 3_600_000 },
      { ...timing(), waitMs: '2400' },
    ]) {
      expect((await send(personToken, body)).status).toBe(400)
    }
    expect(sentry).not.toHaveBeenCalled()
  })

  it('accepts and drops a timing from an app with an errors address but none for timings', async () => {
    await query('update app_credentials set redirect_uris = $1 where client_id = $2', [
      [`${ORIGIN}/auth/callback`],
      'estiva-peek',
    ])
    const ada = await createUserWithKey({ email: 'peek-user@example.test' })
    const peekToken = (await issueToken({ pubkey: ada.pubkey, clientId: 'estiva-peek' })).token
    const response = await send(peekToken, { ...timing(), screen: '/app/desk' })
    expect(response.status).toBe(202)
    expect(await response.json()).toEqual({ sent: false, reason: 'not_collected' })
    expect(sentry).not.toHaveBeenCalled()
  })

  it('spends no budget on a body that is not a timing', async () => {
    for (let i = 0; i < 300; i++) await send(personToken, { ...timing(), how: 'teleport' })
    expect((await send(personToken, timing())).status).toBe(202)
  })

  it('stops one person at 300 timings an hour', async () => {
    for (let i = 0; i < 300; i++) expect((await send(personToken, timing())).status).toBe(202)
    const response = await send(personToken, timing())
    expect(response.status).toBe(429)
    expect(sentry).toHaveBeenCalledTimes(300)
  })

  it('stops an app at 1,000 timings an hour across everyone, so Sentry’s month cannot be used up', async () => {
    const tokens: string[] = []
    for (let i = 0; i < 4; i++) {
      const user = await createUserWithKey({ email: `many-${i}@example.test` })
      tokens.push((await issueToken({ pubkey: user.pubkey, clientId: 'estiva-ship' })).token)
    }
    // Each person's together: one after another, a busy machine ran past the time limit (ESTI-1).
    for (const token of tokens) {
      const sent = await Promise.all(Array.from({ length: 250 }, () => send(token, timing())))
      expect(sent.filter(({ status }) => status === 202)).toHaveLength(250)
    }
    const ada = await send(personToken, timing())
    expect(ada.status).toBe(429)
    expect(sentry).toHaveBeenCalledTimes(1000)
    // A thousand requests through the whole route: more than the usual limit on a busy runner.
  }, 15_000)

  it('counts timings apart from error reports, so a day of opens never crowds out a crash', async () => {
    for (let i = 0; i < 300; i++) await send(personToken, timing())
    expect((await send(personToken, timing())).status).toBe(429)
    const crash = await app.request('/report', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: ORIGIN,
        'user-agent': CHROME,
        authorization: `Bearer ${personToken}`,
      },
      body: JSON.stringify({
        release: 'ded93b9c',
        how: 'boundary',
        error: { type: 'TypeError', message: 'x is undefined', frames: [] },
        screen: 'issue',
        trail: [],
      }),
    })
    expect(crash.status).toBe(202)
    expect(await crash.json()).toEqual({ sent: true })
  })

  it('answers a preflight from a registered app', async () => {
    const response = await app.request('/timing', {
      method: 'OPTIONS',
      headers: { origin: ORIGIN, 'access-control-request-method': 'POST' },
    })
    expect(response.status).toBe(204)
    expect(response.headers.get('access-control-allow-origin')).toBe(ORIGIN)
  })
})
