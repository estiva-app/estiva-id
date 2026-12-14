/**
 * The key test (PEEKS-1): its results reach Sentry named by the person and
 * rebuilt from an allowed list, only from Estiva ID's own page; and its frame
 * is the one page the registered apps on this domain may show in theirs.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { resetConfigForTests } from '../../config.js'
import { closePool, query } from '../../db/pool.js'
import { insertCredential } from '../../domain/credentials.js'
import { SESSION_COOKIE, createSession } from '../../domain/sessions.js'
import { createUserWithKey } from '../../domain/users.js'
import { prepareDatabase, truncateAll } from '../../test/db.js'
import { createApp } from '../app.js'
import { uiIsBuilt } from '../ui.js'

const OWN = 'http://localhost:8787'
const ID_DSN = 'https://idw789@o1.ingest.de.sentry.io/43'
const SAFARI_IPHONE =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1'
// Base64url of the phone passkey's id, as the page sends it.
const PHONE_PASSKEY = 'cGhvbmUtcGFzc2tleS1pZC0wMDAx'

let app: ReturnType<typeof createApp>
let cookie: string
let pubkey: string
let sentry: ReturnType<typeof vi.fn>

const device = (overrides: Record<string, unknown> = {}) => ({
  step: 'device',
  passkey: {
    credentialId: PHONE_PASSKEY,
    how: 'other-device',
    canLock: true,
    reopened: true,
    fingerprint: '1a2b3c4d',
  },
  timings: { frameReadyMs: 180, sign100Ms: 420, decrypt55Ms: 95 },
  ...overrides,
})

function send(body: unknown, headers: Record<string, string> = {}) {
  return app.request('/key-test/result', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      origin: OWN,
      cookie,
      'user-agent': SAFARI_IPHONE,
      ...headers,
    },
    body: JSON.stringify(body),
  })
}

const sentEvents = () =>
  sentry.mock.calls.map((call) =>
    JSON.parse(String((call[1] as RequestInit).body).split('\n')[2] ?? 'null'),
  )

beforeAll(async () => {
  process.env.SENTRY_DSNS = `estiva-id-web=${ID_DSN}`
  resetConfigForTests()
  await prepareDatabase()
  app = createApp()
})

beforeEach(async () => {
  await truncateAll()
  const ada = await createUserWithKey({ email: 'ada@example.test', displayName: 'Ada' })
  pubkey = ada.pubkey
  await insertCredential({
    userId: ada.id,
    credentialId: PHONE_PASSKEY,
    publicKey: new Uint8Array(65),
    signCount: 0,
    transports: ['hybrid', 'internal'],
    backedUp: true,
    deviceType: 'multiDevice',
    aaguid: 'd3452668-01fd-4c12-926c-83a4204853aa',
  })
  cookie = `${SESSION_COOKIE}=${(await createSession({ userId: ada.id })).token}`
  sentry = vi.fn(async () => new Response('{}', { status: 200 }))
  vi.stubGlobal('fetch', sentry)
})

afterEach(() => {
  vi.unstubAllGlobals()
})

afterAll(async () => {
  process.env.SENTRY_DSNS = ''
  resetConfigForTests()
  await closePool()
})

describe('POST /key-test/result', () => {
  it('sends a device run to Sentry named by the person, saying a phone answered by code', async () => {
    const response = await send(device())
    expect(response.status).toBe(202)

    const [event] = sentEvents()
    expect(sentry.mock.calls[0]?.[0]).toBe('https://o1.ingest.de.sentry.io/api/43/envelope/')
    expect(event.user).toEqual({ id: pubkey })
    expect(event.tags).toMatchObject({ step: 'device', system: 'iPhone' })
    expect(event.contexts.browser.name).toBe('Safari')
    expect(event.contexts.key_test.passkey).toMatchObject({
      answeredBy: 'a phone by code',
      canLock: true,
      reopened: true,
      fingerprint: '1a2b3c4d',
    })
    expect(event.contexts.key_test.timings).toEqual({
      frameReadyMs: 180,
      sign100Ms: 420,
      decrypt55Ms: 95,
    })
  })

  it('sends an error from the second ask, the one without the lock, to Sentry', async () => {
    const response = await send({ step: 'error', stage: 'without-lock', error: 'NotAllowedError' })
    expect(response.status).toBe(202)
    expect(sentEvents()[0].contexts.key_test).toMatchObject({ stage: 'without-lock' })
  })

  it('sends lockRefused when a passkey refused the prompt with the lock but answered without it (Windows Hello)', async () => {
    const response = await send(
      device({
        passkey: {
          credentialId: PHONE_PASSKEY,
          how: 'this-device',
          canLock: false,
          lockRefused: true,
        },
      }),
    )
    expect(response.status).toBe(202)
    expect(sentEvents()[0].contexts.key_test.passkey).toMatchObject({
      canLock: false,
      lockRefused: true,
    })
  })

  it('says where each passkey is stored: the person’s in the password manager, the test one in Windows Hello', async () => {
    const response = await send(
      device({
        passkey: { credentialId: PHONE_PASSKEY, how: 'this-device', canLock: false },
        testPasskey: {
          credentialId: 'dGVzdC1wYXNza2V5LWlkLTAwMDE',
          prfEnabled: true,
          canLock: true,
          removed: true,
          aaguid: '6028b017-b1d4-4c02-b4b3-afcdafc96bb2',
        },
      }),
    )
    expect(response.status).toBe(202)
    expect(sentEvents()).toHaveLength(1)
    const sent = sentEvents()[0].contexts.key_test
    expect(sent.passkey.storedIn).toBe('Microsoft Password Manager')
    expect(sent.testPasskey).toMatchObject({
      aaguid: '6028b017-b1d4-4c02-b4b3-afcdafc96bb2',
      storedIn: 'Windows Hello',
    })
  })

  it('sends that a new test passkey refused the lock but answered without it (Windows Hello)', async () => {
    const response = await send(
      device({
        passkey: {
          credentialId: PHONE_PASSKEY,
          how: 'this-device',
          canLock: false,
          lockRefused: true,
        },
        testPasskey: {
          credentialId: 'dGVzdC1wYXNza2V5LWlkLTAwMDE',
          prfEnabled: true,
          canLock: false,
          removed: false,
          lockRefused: true,
        },
      }),
    )
    expect(response.status).toBe(202)
    expect(sentEvents()[0].contexts.key_test.testPasskey).toMatchObject({
      canLock: false,
      lockRefused: true,
    })
  })

  it('sends an error from tapping the new test passkey as its own stage', async () => {
    const response = await send({
      step: 'error',
      stage: 'test-passkey-tap',
      error: 'NotAllowedError',
    })
    expect(response.status).toBe(202)
    expect(sentEvents()[0].contexts.key_test).toMatchObject({ stage: 'test-passkey-tap' })
  })

  it('drops a test passkey maker id that is not a plain id, so no text the page sends reaches Sentry', async () => {
    for (const aaguid of [
      'Windows Hello',
      '6028B017-B1D4-4C02-B4B3-AFCDAFC96BB2',
      '6028b017-b1d4',
    ]) {
      const response = await send(
        device({
          passkey: { credentialId: PHONE_PASSKEY, how: 'this-device', canLock: false },
          testPasskey: {
            credentialId: 'dGVzdC1wYXNza2V5LWlkLTAwMDE',
            prfEnabled: true,
            canLock: true,
            removed: true,
            aaguid,
          },
        }),
      )
      expect(response.status).toBe(202)
    }
    expect(sentEvents()).toHaveLength(3)
    for (const event of sentEvents()) {
      expect(event.contexts.key_test.testPasskey).not.toHaveProperty('aaguid')
      expect(event.contexts.key_test.testPasskey.storedIn).toBeNull()
    }
  })

  it('names a passkey by a short hash, never by its id', async () => {
    await send(device())
    const body = String((sentry.mock.calls[0]?.[1] as RequestInit).body)
    expect(body).not.toContain(PHONE_PASSKEY)
    expect(sentEvents()[0].contexts.key_test.passkey.ref).toMatch(/^[0-9a-f]{8}$/)
  })

  it('names the person by key only: no email, display name or passkey nickname reaches Sentry', async () => {
    await query(`update webauthn_credentials set nickname = 'Ada work iPhone'`)
    await send(device())
    const body = String((sentry.mock.calls[0]?.[1] as RequestInit).body)
    expect(body).not.toContain('ada@example.test')
    expect(body).not.toContain('Ada work iPhone')
    expect(sentEvents()[0].user).toEqual({ id: pubkey })
  })

  it('drops anything the allowed list does not name', async () => {
    await send(
      device({
        note: 'my real nsec1abc',
        timings: { frameReadyMs: 1, sign100Ms: 2, decrypt55Ms: 3, extra: 9 },
      }),
    )
    const body = String((sentry.mock.calls[0]?.[1] as RequestInit).body)
    expect(body).not.toContain('nsec1abc')
    expect(body).not.toContain('extra')
  })

  it('refuses a result that is not one, and sends nothing', async () => {
    const response = await send({ step: 'device', passkey: { how: 'other-device' } })
    expect(response.status).toBe(400)
    expect(sentry).not.toHaveBeenCalled()
  })

  it('refuses a result without a sign-in', async () => {
    const response = await send(device(), { cookie: '' })
    expect(response.status).toBe(401)
    expect(sentry).not.toHaveBeenCalled()
  })

  it('refuses a result sent from another site with the person’s cookie', async () => {
    const response = await send(device(), { origin: 'https://attacker.example' })
    expect(response.status).toBe(403)
    expect(sentry).not.toHaveBeenCalled()
  })

  it('refuses a result with the person’s cookie but no Origin, as a script outside the page sends it', async () => {
    const response = await send(device(), { origin: '' })
    expect(response.status).toBe(403)
    expect(sentry).not.toHaveBeenCalled()
  })

  it('sends what an app’s check found: how many days ago, and that it was the app’s own copy', async () => {
    const response = await send({
      step: 'app-check',
      app: 'peek',
      kept: { localStorage: false, indexedDb: true, daysAgo: 8, own: true },
    })
    expect(response.status).toBe(202)
    const [event] = sentEvents()
    expect(event.tags.checked_from).toBe('peek')
    expect(event.contexts.key_test.kept).toEqual({
      localStorage: false,
      indexedDb: true,
      daysAgo: 8,
      own: true,
    })
  })

  it('sends whether Estiva ID’s cookie note was there and whether writing it stuck, so a Safari quit tells refused from wiped', async () => {
    await send({
      step: 'app-check',
      app: 'peek',
      kept: { localStorage: false, indexedDb: false, cookie: false, cookieWrites: true },
    })
    const [event] = sentEvents()
    expect(event.contexts.key_test.kept).toEqual({
      localStorage: false,
      indexedDb: false,
      cookie: false,
      cookieWrites: true,
    })
  })

  it('sends how many minutes ago the cookie note was written, and drops a cookie value that is not a yes/no or a count', async () => {
    await send({
      step: 'app-check',
      app: 'peek',
      kept: { localStorage: false, indexedDb: false, cookie: true, cookieMinutesAgo: 42 },
    })
    await send({
      step: 'app-check',
      app: 'peek',
      kept: {
        localStorage: false,
        indexedDb: false,
        cookie: 'estiva_kt_peek=1734',
        cookieWrites: 'yes',
        cookieMinutesAgo: 'soon',
      },
    })
    const [kept, dropped] = sentEvents()
    expect(kept.contexts.key_test.kept).toEqual({
      localStorage: false,
      indexedDb: false,
      cookie: true,
      cookieMinutesAgo: 42,
    })
    expect(dropped.contexts.key_test.kept).toEqual({ localStorage: false, indexedDb: false })
    expect(JSON.stringify(dropped)).not.toContain('estiva_kt')
  })

  it('sends that a tap inside Ship stored its own copy where nothing was kept (Safari)', async () => {
    const response = await send({
      step: 'app-tap',
      app: 'ship',
      tap: { outcome: 'works', fingerprint: '33b68830', stored: true },
    })
    expect(response.status).toBe(202)
    const [event] = sentEvents()
    expect(event.tags.checked_from).toBe('ship')
    expect(event.contexts.key_test.tap).toEqual({
      outcome: 'works',
      fingerprint: '33b68830',
      stored: true,
    })
  })
})

describe('framing', () => {
  beforeEach(async () => {
    await query('update app_credentials set redirect_uris = $1 where client_id = $2', [
      [
        'http://localhost:5173/auth/callback',
        'http://127.0.0.1:43111/callback',
        'https://evillocalhost/callback',
      ],
      'estiva-ship',
    ])
  })

  it('lets the registered apps on this domain frame the key test, and no loopback address or lookalike host', async () => {
    // Imported here, so the rest of this file still runs on code without the route.
    const { framingOrigins } = await import('./key-test.js')
    const origins = await framingOrigins()
    expect(origins).toContain('http://localhost:5173')
    expect(origins).not.toContain('http://127.0.0.1:43111')
    expect(origins).not.toContain('https://evillocalhost')
  })

  it.runIf(uiIsBuilt())('serves the frame with those apps as its only ancestors', async () => {
    const response = await app.request('/key-test/frame', { headers: { accept: 'text/html' } })
    expect(response.status).toBe(200)
    expect(response.headers.get('content-security-policy')).toContain('http://localhost:5173')
    expect(response.headers.get('content-security-policy')).not.toContain('127.0.0.1')
    expect(response.headers.get('x-frame-options')).toBeNull()

    const page = await app.request('/key-test', { headers: { accept: 'text/html' } })
    expect(page.headers.get('content-security-policy')).toBe("frame-ancestors 'none'")
  })
})
