import { Hono } from 'hono'
/**
 * The signer on the person's device (deabcb2d): what the signer page learns
 * from Estiva ID, and who may read it. The page reads each app's limits with
 * the sign-in cookie from its own origin; nobody else gets the list, an ended
 * sign-in answers 401 (the one answer the page wipes the key on), and an
 * address two apps registered is answered for nobody.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { closePool, query } from '../../db/pool.js'
import { SESSION_COOKIE, createSession, revokeSession } from '../../domain/sessions.js'
import { framingOrigins } from '../../domain/signer-apps.js'
import { createUserWithKey } from '../../domain/users.js'
import { prepareDatabase, truncateAll } from '../../test/db.js'
import { createApp } from '../app.js'
import { dropDeviceHalf } from '../middleware/device-half.js'
import { uiIsBuilt } from '../ui.js'

let app: ReturnType<typeof createApp>
let cookie: string
let pubkey: string
let userId: string

const limits = (headers: Record<string, string> = {}) =>
  app.request('/signer/limits', {
    headers: { cookie, 'sec-fetch-site': 'same-origin', ...headers },
  })

interface Body {
  pubkey: string
  deviceKeys: boolean
  delegated: boolean
  deployment: { nip98UrlPrefixes: string[]; relayAuthUrls: string[] }
  apps: { origin: string; clientId: string; allowedKinds: number[]; status: string }[]
}

beforeAll(async () => {
  await prepareDatabase()
  app = createApp()
})

beforeEach(async () => {
  await truncateAll()
  const ada = await createUserWithKey({ email: 'ada@example.test', displayName: 'Ada' })
  pubkey = ada.pubkey
  userId = ada.id
  cookie = `${SESSION_COOKIE}=${(await createSession({ userId: ada.id })).token}`
  await query('update app_credentials set redirect_uris = $1 where client_id = $2', [
    ['http://localhost:5173/auth/callback', 'http://127.0.0.1:43111/callback'],
    'estiva-peek',
  ])
  await query('update app_credentials set redirect_uris = $1 where client_id = $2', [
    ['http://localhost:5174/auth/callback'],
    'estiva-ship',
  ])
})

afterAll(async () => {
  await closePool()
})

describe('the signer page reads who is signed in and what each app may sign', () => {
  it('names the signed-in person and each app by its address, with its kinds and the deployment bounds', async () => {
    const response = await limits()
    expect(response.status).toBe(200)
    expect(response.headers.get('cache-control')).toBe('no-store')
    const body = (await response.json()) as Body
    expect(body.pubkey).toBe(pubkey)
    expect(body.deployment).toEqual({
      nip98UrlPrefixes: ['http://relay.test/'],
      relayAuthUrls: ['ws://relay.test'],
    })
    const peek = body.apps.find((a) => a.origin === 'http://localhost:5173')
    expect(peek?.clientId).toBe('estiva-peek')
    expect(peek?.allowedKinds.length).toBeGreaterThan(0)
    expect(peek?.allowedKinds).not.toContain(0)
    // A command-line sign-in's loopback address is no app the signer answers.
    expect(body.apps.map((a) => a.origin)).not.toContain('http://127.0.0.1:43111')
  })

  it('answers an address two apps registered for nobody, so neither app’s limits can win', async () => {
    await query('update app_credentials set redirect_uris = $1 where client_id = $2', [
      ['http://localhost:5173/other-callback'],
      'estiva-leaf',
    ])
    const body = (await (await limits()).json()) as Body
    expect(body.apps.map((a) => a.origin)).not.toContain('http://localhost:5173')
    expect(body.apps.map((a) => a.origin)).toContain('http://localhost:5174')
  })

  it('lists a disabled app, so the signer refuses it rather than staying silent', async () => {
    await query(`update app_credentials set status = 'disabled' where client_id = 'estiva-ship'`)
    const body = (await (await limits()).json()) as Body
    expect(body.apps.find((a) => a.clientId === 'estiva-ship')?.status).toBe('disabled')
  })

  it('answers 401 with no sign-in, or for a person who has left, which is when the page wipes the key', async () => {
    expect((await limits({ cookie: '' })).status).toBe(401)
    await query(`update users set status = 'offboarded' where id = $1`, [userId])
    expect((await limits()).status).toBe(401)
  })

  it('answers a bot signed in as its person, and says so, so the signer is not silent to it (PEEKS-26)', async () => {
    expect(((await (await limits()).json()) as Body).delegated).toBe(false)
    await query(
      `insert into app_credentials (client_id, name, allowed_kinds, client_secret_hash)
       values ('ada-claude', 'Ada’s Claude', '{27235}', 'not-a-real-hash')`,
    )
    const { token } = await createSession({
      userId,
      delegate: { clientId: 'ada-claude', tag: 'Ada’s Claude' },
    })
    const response = await limits({ cookie: `${SESSION_COOKIE}=${token}` })
    expect(response.status).toBe(200)
    expect(await response.json()).toMatchObject({ pubkey, delegated: true })
  })

  it('refuses a read from any page but its own origin, so a company’s apps are not a public list', async () => {
    expect((await limits({ 'sec-fetch-site': 'same-site' })).status).toBe(403)
    expect((await limits({ 'sec-fetch-site': 'cross-site' })).status).toBe(403)
    expect((await limits({ 'sec-fetch-site': '' })).status).toBe(403)
  })
})

describe('the signer page', () => {
  it('is for the active apps on this domain, and no loopback address, lookalike host or disabled app', async () => {
    expect(await framingOrigins()).toEqual(['http://localhost:5173', 'http://localhost:5174'])

    await query('update app_credentials set redirect_uris = $1 where client_id = $2', [
      ['https://evillocalhost/callback', 'http://localhost:5173/auth/callback'],
      'estiva-peek',
    ])
    await query("update app_credentials set status = 'disabled' where client_id = $1", [
      'estiva-ship',
    ])
    expect(await framingOrigins()).toEqual(['http://localhost:5173'])
  })

  it.runIf(uiIsBuilt())('may be framed by the registered apps on this domain only', async () => {
    const response = await app.request('/signer', { headers: { accept: 'text/html' } })
    expect(response.status).toBe(200)
    const csp = response.headers.get('content-security-policy') ?? ''
    expect(csp).toContain('http://localhost:5173')
    expect(csp).not.toContain('127.0.0.1')
    expect(response.headers.get('x-frame-options')).toBeNull()
  })
})

describe('the phone’s copy of the key, locked to the half its cookie keeps (PEEKS-6)', () => {
  const ID = 'a'.repeat(32)
  // A real copy's sizes: a 12-byte iv, the 32-byte key with AES-GCM's 16-byte tag.
  const copy = () => ({
    pubkey,
    iv: Buffer.alloc(12, 1).toString('base64url'),
    ciphertext: Buffer.alloc(48, 2).toString('base64url'),
  })
  const call = (method: string, id = ID, body?: unknown, headers: Record<string, string> = {}) =>
    app.request(`/signer-copies/${id}`, {
      method,
      headers: {
        cookie,
        'sec-fetch-site': 'same-origin',
        'content-type': 'application/json',
        ...headers,
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    })

  it('gives the copy back to the sign-in that saved it, with the phone’s half riding along in the cookie', async () => {
    const half = { cookie: `estiva_half=${ID}.c2VjcmV0LWhhbGY; ${cookie}` }
    expect((await call('PUT', ID, copy(), half)).status).toBe(204)
    const response = await call('GET', ID, undefined, half)
    expect(response.status).toBe(200)
    expect(await response.json()).toEqual(copy())
  })

  it('drops the phone’s half before Estiva ID’s own routes see the request', async () => {
    const own = createApp()
    own.get('/__cookie_seen', (c) => c.text(c.req.header('cookie') ?? '(none)'))
    const response = await own.request('/__cookie_seen', {
      headers: { cookie: `a=1; estiva_half=${ID}.c2VjcmV0LWhhbGY; b=2` },
    })
    expect(await response.text()).toBe('a=1; b=2')
  })

  it('keeps no copy for another sign-in of the same person, nor of a key the person does not hold', async () => {
    await call('PUT', ID, copy())
    const other = `${SESSION_COOKIE}=${(await createSession({ userId })).token}`
    expect((await call('GET', ID, undefined, { cookie: other })).status).toBe(404)
    expect((await call('PUT', ID, copy(), { cookie: other })).status).toBe(403)
    expect((await call('PUT', 'b'.repeat(32), { ...copy(), pubkey: 'f'.repeat(64) })).status).toBe(
      403,
    )
  })

  it('no longer gives back a copy of a key the person has replaced', async () => {
    expect((await call('PUT', ID, copy())).status).toBe(204)
    await query(`update user_keys set status = 'rotated' where user_id = $1`, [userId])
    expect((await call('GET', ID)).status).toBe(404)
  })

  it('deletes the copy when the sign-in that saved it signs out, so both halves go', async () => {
    const session = await createSession({ userId })
    await call('PUT', ID, copy(), { cookie: `${SESSION_COOKIE}=${session.token}` })
    await revokeSession(session.token)
    const left = await query('select count(*)::int as n from device_copies where id = $1', [ID])
    expect(left.rows[0]?.n).toBe(0)
  })

  it('is kept and read only from the signer page’s own origin', async () => {
    expect((await call('PUT', ID, copy(), { 'sec-fetch-site': 'same-site' })).status).toBe(403)
    await call('PUT', ID, copy())
    expect((await call('GET', ID, undefined, { 'sec-fetch-site': 'cross-site' })).status).toBe(403)
  })

  it('refuses anything that is not a copy, and drops one the signer deletes', async () => {
    expect((await call('PUT', ID, { ...copy(), ciphertext: 'not-a-key' })).status).toBe(400)
    await call('PUT', ID, copy())
    expect((await call('DELETE', ID)).status).toBe(204)
    expect((await call('GET', ID)).status).toBe(404)
  })
})

describe('the phone’s half, on arrival', () => {
  it('reaches no route: only the other cookies go on', async () => {
    const seen = new Hono()
      .use(dropDeviceHalf)
      .get('/', (c) => c.text(c.req.header('cookie') ?? '(none)'))
    const half = 'estiva_half=0123.c2VjcmV0'
    const sent = async (cookie: string) => (await seen.request('/', { headers: { cookie } })).text()
    expect(await sent(`a=1; ${half}; b=2`)).toBe('a=1; b=2')
    expect(await sent(half)).toBe('(none)')
  })
})
