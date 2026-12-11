/**
 * The signer on the person's device (deabcb2d): what the signer page learns
 * from Estiva ID, and who may read it. The page reads each app's limits with
 * the sign-in cookie from its own origin; nobody else gets the list, an ended
 * sign-in answers 401 (the one answer the page wipes the key on), and an
 * address two apps registered is answered for nobody.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { closePool, query } from '../../db/pool.js'
import { SESSION_COOKIE, createSession } from '../../domain/sessions.js'
import { createUserWithKey } from '../../domain/users.js'
import { prepareDatabase, truncateAll } from '../../test/db.js'
import { createApp } from '../app.js'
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

  it('refuses a read from any page but its own origin, so a company’s apps are not a public list', async () => {
    expect((await limits({ 'sec-fetch-site': 'same-site' })).status).toBe(403)
    expect((await limits({ 'sec-fetch-site': 'cross-site' })).status).toBe(403)
    expect((await limits({ 'sec-fetch-site': '' })).status).toBe(403)
  })
})

describe('the signer page', () => {
  it.runIf(uiIsBuilt())('may be framed by the registered apps on this domain only', async () => {
    const response = await app.request('/signer', { headers: { accept: 'text/html' } })
    expect(response.status).toBe(200)
    const csp = response.headers.get('content-security-policy') ?? ''
    expect(csp).toContain('http://localhost:5173')
    expect(csp).not.toContain('127.0.0.1')
    expect(response.headers.get('x-frame-options')).toBeNull()
  })
})
