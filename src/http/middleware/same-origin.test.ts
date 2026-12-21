/**
 * PEEKS-21: another estiva.app page cannot make a change here with the person's
 * sign-in.
 *
 * The browser sends the `SameSite=Lax` cookie with a form or a `no-cors` fetch
 * from `peek.estiva.app`, because it is the same site. What the person would
 * lose is the change itself, so each case looks at the sessions table: are the
 * other devices still signed in?
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { closePool } from '../../db/pool.js'
import { createSession, peekSession } from '../../domain/sessions.js'
import { createUserWithKey } from '../../domain/users.js'
import { prepareDatabase, truncateAll } from '../../test/db.js'
import { createApp } from '../app.js'

const app = createApp()
/** What Peek, Ship and Leaf send here from their own address, with a token. */
const APP_WRITES = [
  '/token',
  '/sign',
  '/nip44/encrypt',
  '/nip44/decrypt',
  '/directory/lookup',
  '/report',
  '/timing',
]
const OWN = 'http://localhost:8787'
const SIBLING = 'https://peek.estiva.app'

let cookie: string
let otherDevice: string

beforeAll(async () => {
  await prepareDatabase()
})

beforeEach(async () => {
  await truncateAll()
  const ada = await createUserWithKey({ email: 'ada@example.test', displayName: 'Ada' })
  // Tapped just now, so the recent-tap check asks for nothing more.
  cookie = `estiva_id_session=${(await createSession({ userId: ada.id })).token}`
  otherDevice = (await createSession({ userId: ada.id })).token
})

afterAll(async () => {
  await closePool()
})

/** "Sign my other devices out", sent the way a form on another page would. */
function signOthersOut(headers: Record<string, string>) {
  return app.request('/me/sessions/revoke-others', {
    method: 'POST',
    headers: { cookie, 'content-type': 'text/plain', ...headers },
    body: '{}',
  })
}

async function refusedAsCrossOrigin(res: Response) {
  expect(res.status).toBe(403)
  const body = (await res.json()) as { error: { detail?: { reason?: string } } }
  expect(body.error.detail?.reason).toBe('cross_origin')
}

const otherDeviceSignedIn = async () => (await peekSession(otherDevice)) !== undefined

describe('a change sent with the sign-in from another page', () => {
  it('is refused from another estiva.app address, and the other devices stay signed in', async () => {
    await refusedAsCrossOrigin(
      await signOthersOut({ 'sec-fetch-site': 'same-site', origin: SIBLING }),
    )
    expect(await otherDeviceSignedIn()).toBe(true)
  })

  it('is refused from another site', async () => {
    await refusedAsCrossOrigin(
      await signOthersOut({ 'sec-fetch-site': 'cross-site', origin: 'https://evil.example' }),
    )
    expect(await otherDeviceSignedIn()).toBe(true)
  })

  it('is refused when the browser says no page sent it (Sec-Fetch-Site: none)', async () => {
    await refusedAsCrossOrigin(await signOthersOut({ 'sec-fetch-site': 'none' }))
    expect(await otherDeviceSignedIn()).toBe(true)
  })

  it('is refused by its Origin when the browser sends no Sec-Fetch-Site', async () => {
    await refusedAsCrossOrigin(await signOthersOut({ origin: SIBLING }))
    await refusedAsCrossOrigin(await signOthersOut({ origin: 'null' }))
    expect(await otherDeviceSignedIn()).toBe(true)
  })

  it('cannot sign the browser in to another account', async () => {
    const res = await app.request('/auth/login/verify', {
      method: 'POST',
      headers: { 'content-type': 'text/plain', 'sec-fetch-site': 'same-site', origin: SIBLING },
      body: '{}',
    })
    await refusedAsCrossOrigin(res)
    expect(res.headers.get('set-cookie')).toBeNull()
  })
})

describe('a change sent from where it belongs', () => {
  it("goes through from Estiva ID's own page", async () => {
    const res = await signOthersOut({ 'sec-fetch-site': 'same-origin', origin: OWN })
    expect(res.status).toBe(200)
    expect(await otherDeviceSignedIn()).toBe(false)
  })

  it('goes through by its own Origin when the browser sends no Sec-Fetch-Site', async () => {
    const res = await signOthersOut({ origin: OWN })
    expect(res.status).toBe(200)
    expect(await otherDeviceSignedIn()).toBe(false)
  })

  it('goes through from the command line, which sends neither', async () => {
    const res = await signOthersOut({})
    expect(res.status).toBe(200)
    expect(await otherDeviceSignedIn()).toBe(false)
  })

  it.each(APP_WRITES)('%s still answers an app on its own address', async (path) => {
    const res = await app.request(path, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'sec-fetch-site': 'same-site',
        origin: SIBLING,
      },
      body: '{}',
    })
    const body = (await res.json().catch(() => ({}))) as {
      error?: { detail?: { reason?: string } }
    }
    expect(body.error?.detail?.reason).not.toBe('cross_origin')
  })
})
