/**
 * PEEK-122 acceptance: an app can end the session, and cannot be used to end
 * somebody up on an arbitrary origin while doing it.
 *
 * The valuable assertions are the refusals and the idempotence. A logout that
 * redirects wherever it is asked is an open redirector that needs no session to
 * reach, and a logout that `401`s when there is nothing to revoke turns a
 * double-click into an error page.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { resetConfigForTests } from '../../config.js'
import { closePool, query } from '../../db/pool.js'
import { createSession, resolveSession, revokeSession } from '../../domain/sessions.js'
import { createUserWithKey } from '../../domain/users.js'
import { prepareDatabase, truncateAll } from '../../test/db.js'
import { FakeTab, appPage } from '../../test/tab.js'
import { createApp } from '../app.js'
import { DEVICE_KEY_CHANNEL, signOutPage } from '../sign-out-pages.js'

const app = createApp()

const REDIRECT = 'https://ship.test/callback'
const CLIENT = 'estiva-ship'

function logoutUrl(overrides: Record<string, string> = {}) {
  const params = new URLSearchParams({
    client_id: CLIENT,
    post_logout_redirect_uri: REDIRECT,
    state: 'opaque-state',
    ...overrides,
  })
  return `/logout?${params.toString()}`
}

/** The tab arrives from Ship, as its Sign out sends it, unless told otherwise. */
const logout = (url: string, cookie?: string, headers: Record<string, string> = {}) =>
  app.request(url, {
    headers: { referer: 'https://ship.test/', ...(cookie ? { cookie } : {}), ...headers },
  })

const PEEK_PAGE = 'https://peek.test/signed-out.html'
const SHIP_PAGE = 'https://ship.test/signed-out.html'

/** Where the tab goes from the page it was answered with, when every app answers. */
async function goThrough(response: Response) {
  expect(response.status).toBe(200)
  const tab = new FakeTab({ [PEEK_PAGE]: appPage(), [SHIP_PAGE]: appPage() })
  const html = await response.text()
  vi.useFakeTimers()
  try {
    tab.open(html)
    await vi.advanceTimersByTimeAsync(5_000)
  } finally {
    vi.useRealTimers()
  }
  return tab
}

const setApp = (clientId: string, redirectUri: string, signedOutUri: string | null) =>
  query('update app_credentials set redirect_uris = $1, signed_out_uri = $2 where client_id = $3', [
    [redirectUri],
    signedOutUri,
    clientId,
  ])

let ada: Awaited<ReturnType<typeof createUserWithKey>>
let sessionToken: string
let cookie: string

beforeAll(async () => {
  await prepareDatabase()
})

beforeEach(async () => {
  await truncateAll()
  await setApp(CLIENT, REDIRECT, SHIP_PAGE)
  await setApp('estiva-peek', 'https://peek.test/callback', PEEK_PAGE)
  ada = await createUserWithKey({ email: 'ada@example.test', displayName: 'Ada' })
  const session = await createSession({ userId: ada.id })
  sessionToken = session.token
  cookie = `estiva_id_session=${session.token}`
})

afterAll(async () => {
  await closePool()
})

describe('GET /logout', () => {
  it('revokes the session and sends the person back to the app', async () => {
    const tab = await goThrough(await logout(logoutUrl(), cookie))
    expect(tab.shown.at(-1)).toBe(`${REDIRECT}?state=opaque-state`)

    // The actual point: the session is gone server-side, so the next silent
    // probe from any app finds nothing.
    expect(await resolveSession(sessionToken)).toBeUndefined()
  })

  it('clears the cookie so the browser stops presenting it', async () => {
    const response = await logout(logoutUrl(), cookie)
    expect(response.headers.get('set-cookie') ?? '').toMatch(/estiva_id_session=/)
  })

  /**
   * The refusal that matters most. This endpoint answers without a session, so
   * an unvalidated `post_logout_redirect_uri` would be an open redirector
   * anybody could reach — worse than `/authorize`'s, which at least needs one.
   */
  it('refuses an unregistered post_logout_redirect_uri rather than redirecting', async () => {
    const response = await logout(
      logoutUrl({ post_logout_redirect_uri: 'https://attacker.test/steal' }),
      cookie,
    )
    expect(response.status).toBe(400)
    // And it did not log anybody out on the way to refusing.
    expect(await resolveSession(sessionToken)).toBeDefined()
  })

  it('refuses an unknown client', async () => {
    const response = await logout(logoutUrl({ client_id: 'not-an-app' }), cookie)
    expect(response.status).toBe(400)
  })

  /**
   * "Make there be no session" is satisfied by there already being none.
   * Refusing would make a double-click, or a bookmarked logout link, an error.
   */
  it('is idempotent — logging out twice is not an error', async () => {
    await logout(logoutUrl(), cookie)
    const tab = await goThrough(await logout(logoutUrl(), cookie))
    expect(tab.shown).toEqual([PEEK_PAGE, `${REDIRECT}?state=opaque-state`])
  })

  it('succeeds for a browser that never had a session', async () => {
    const tab = await goThrough(await logout(logoutUrl()))
    expect(tab.shown).toEqual([PEEK_PAGE, `${REDIRECT}?state=opaque-state`])
  })

  it('records who was logged out, and how', async () => {
    await logout(logoutUrl(), cookie)
    const rows = await query<{ outcome: string; detail: Record<string, unknown> }>(
      "select outcome, detail from audit_events where action = 'session.revoke' order by id",
    )
    expect(rows.rows).toHaveLength(1)
    expect(rows.rows[0]?.outcome).toBe('success')
    expect(rows.rows[0]?.detail).toMatchObject({ via: 'end_session' })
  })

  it('advertises itself in discovery', async () => {
    const response = await app.request('/.well-known/openid-configuration')
    const document = (await response.json()) as { end_session_endpoint?: string }
    expect(document.end_session_endpoint).toMatch(/\/logout$/)
  })
})

describe('GET /logout, for a person whose key opens on the device (PEEKS-20)', () => {
  beforeEach(() => {
    process.env.DEVICE_KEYS = 'all'
    resetConfigForTests()
  })
  afterEach(() => {
    Reflect.deleteProperty(process.env, 'DEVICE_KEYS')
    resetConfigForTests()
  })

  it('tells the signers on the browser, then goes on to the app with its state', async () => {
    const response = await logout(logoutUrl(), cookie)
    expect(response.headers.get('clear-site-data')).toBe('"storage"')
    expect(response.headers.get('cache-control')).toBe('no-store')
    const tab = await goThrough(response)
    expect(tab.told).toEqual([`${DEVICE_KEY_CHANNEL}: changed`])
    expect(tab.holdsKey).toBe(false)
    expect(tab.shown.at(-1)).toBe(`${REDIRECT}?state=opaque-state`)
    expect(await resolveSession(sessionToken)).toBeUndefined()
  })

  it('leaves the person’s key and its signers alone when their agent’s session signs out', async () => {
    const agent = await createSession({
      userId: ada.id,
      delegate: { clientId: CLIENT, tag: 'Ada’s Claude' },
    })
    const response = await logout(logoutUrl(), `estiva_id_session=${agent.token}`)
    expect(response.headers.get('clear-site-data')).toBeNull()
    const tab = await goThrough(response)
    expect(tab.told).toEqual([])
    expect(tab.holdsKey).toBe(true)
  })

  it('takes the key a sign-in that was already over left on the browser', async () => {
    await revokeSession(sessionToken)
    expect((await goThrough(await logout(logoutUrl(), cookie))).holdsKey).toBe(false)
  })

  it('cannot be made to run script through the address it goes on to', () => {
    const page = signOutPage({
      pages: [],
      end: 'https://ship.test/callback?x=</script><script>alert(1)</script>"',
      forgetKey: true,
    })
    expect(page).not.toContain('</script><script>alert(1)')
    // One script element, the page's own, however the address spells its tags.
    expect(page.toLowerCase().split('<script').length - 1).toBe(1)
  })
})

describe('which apps a sign-out goes through (LEAFO-12)', () => {
  it('goes through the other apps, and not the one it came from, which cleared before it left', async () => {
    const tab = await goThrough(await logout(logoutUrl(), cookie))
    expect(tab.shown).toEqual([PEEK_PAGE, `${REDIRECT}?state=opaque-state`])
  })

  it('goes through every app from Estiva ID’s own page, and ends on its sign-in', async () => {
    const response = await app.request('/logout', {
      method: 'POST',
      headers: { cookie, 'sec-fetch-site': 'same-origin' },
    })
    expect((await goThrough(response)).shown).toEqual([PEEK_PAGE, SHIP_PAGE, '/'])
    expect(await resolveSession(sessionToken)).toBeUndefined()
  })

  it.each([
    ['on another address than the app’s own', 'https://attacker.test/signed-out.html'],
    ['without https', 'http://peek.test/signed-out.html'],
  ])('never sends the tab to a page %s', async (_, page) => {
    await setApp('estiva-peek', 'https://peek.test/callback', page)
    const response = await logout(logoutUrl(), cookie)
    expect(await response.text()).not.toContain(page)
  })

  it('leaves a disabled app out', async () => {
    await query("update app_credentials set status = 'disabled' where client_id = 'estiva-peek'")
    const tab = await goThrough(await logout(logoutUrl(), cookie))
    expect(tab.shown).toEqual([`${REDIRECT}?state=opaque-state`])
  })
})

describe('a sign-out that did not start in an app (LEAFO-12)', () => {
  it.each([
    ['a link on another site', { referer: 'https://elsewhere.test/page' }],
    ['a link that says nothing about where it was', { referer: '' }],
    ['a link through Estiva ID’s Continue page', { referer: 'http://localhost:8787/unlock' }],
    ['an address that only begins like an app’s', { referer: 'https://ship.test.attacker.test/' }],
    ['another registered app’s page', { referer: 'https://peek.test/' }],
    ['a picture in an app’s own page', { 'sec-fetch-dest': 'image' }],
    ['a frame in an app’s own page', { 'sec-fetch-dest': 'iframe' }],
    ['a script’s own request in an app’s page', { 'sec-fetch-dest': 'empty' }],
  ])('asks first, and signs nobody out: %s', async (_, headers) => {
    const response = await logout(logoutUrl(), cookie, headers)
    expect(response.status).toBe(302)
    expect(response.headers.get('location')).toBe(logoutUrl().replace('/logout', '/sign-out'))
    expect(response.headers.get('set-cookie')).toBeNull()
    expect(await resolveSession(sessionToken)).toBeDefined()
  })

  it('asks first when an app’s page opens the bare address, which names no app', async () => {
    const response = await logout('/logout', cookie)
    expect(response.headers.get('location')).toBe('/sign-out')
    expect(await resolveSession(sessionToken)).toBeDefined()
  })

  const answer = (headers: Record<string, string>) =>
    app.request(logoutUrl(), { method: 'POST', headers: { cookie, ...headers } })

  it('signs out of every app, the named one too, once the person says so', async () => {
    const response = await answer({ 'sec-fetch-site': 'same-origin' })
    expect((await goThrough(response)).shown).toEqual([
      PEEK_PAGE,
      SHIP_PAGE,
      `${REDIRECT}?state=opaque-state`,
    ])
    expect(await resolveSession(sessionToken)).toBeUndefined()
  })

  it('takes that answer from no other page', async () => {
    const response = await answer({ 'sec-fetch-site': 'cross-site', origin: 'https://evil.test' })
    expect(response.status).toBe(403)
    expect(await resolveSession(sessionToken)).toBeDefined()
  })
})

describe('the apps a sign-out could not reach (LEAFO-12)', () => {
  const noteSet = (response: Response) =>
    response.headers.getSetCookie().find((set) => set.startsWith('estiva_signed_out='))

  it('leaves a new note at every sign-out, which the apps can read', async () => {
    const note = noteSet(await logout(logoutUrl(), cookie))
    expect(note).toMatch(/^estiva_signed_out=\d+; /)
    expect(note).not.toMatch(/httponly/i)
  })

  it('ends the sign-in a sign-out with no network left, at the next request', async () => {
    const response = await app.request('/me', {
      headers: { cookie: `${cookie}; estiva_signed_out=1700.unheard` },
    })
    expect(response.status).toBe(401)
    expect(await resolveSession(sessionToken)).toBeUndefined()
    // Not heard yet: no page has wiped the key on this browser.
    expect(noteSet(response)).toBeUndefined()
  })

  it('wipes the key at the first page opened after it, then opens that page', async () => {
    const headers = {
      cookie: `${cookie}; estiva_signed_out=1700.unheard`,
      'sec-fetch-dest': 'document',
    }
    const response = await app.request('/authorize?client_id=x', { headers })
    expect(response.status).toBe(200)
    const html = await response.text()
    expect(html).toContain('indexedDB.open("estiva-device-key",1)')
    expect(html).toContain('location.reload()')
    expect(html).not.toContain('client_id=x')
    expect(await resolveSession(sessionToken)).toBeUndefined()
    // The same number, so an app that has cleared for it does not clear again.
    expect(noteSet(response)).toMatch(/^estiva_signed_out=1700; /)

    const again = await app.request('/logout/next', {
      headers: { ...headers, cookie: 'estiva_signed_out=1700' },
    })
    expect(await again.text()).not.toContain('indexedDB')
  })

  it('wipes the key also when the sign-in had already run out', async () => {
    const response = await app.request('/authorize?client_id=x', {
      headers: { cookie: 'estiva_signed_out=1700.unheard', 'sec-fetch-dest': 'document' },
    })
    expect(await response.text()).toContain('indexedDB.open("estiva-device-key",1)')
    expect(noteSet(response)).toMatch(/^estiva_signed_out=1700; /)
  })

  it('leaves somebody who signed in since signed in', async () => {
    const response = await app.request('/me', {
      headers: { cookie: `${cookie}; estiva_signed_out=1700` },
    })
    expect(response.status).toBe(200)
    expect(await resolveSession(sessionToken)).toBeDefined()
  })
})
