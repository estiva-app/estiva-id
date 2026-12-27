/** Whose handle is whose, asked by anyone at the company's address (NIP-05). */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { closePool, query } from '../../db/pool.js'
import { createUserWithKey, setUserStatus } from '../../domain/users.js'
import { prepareDatabase, truncateAll } from '../../test/db.js'
import { createApp } from '../app.js'

const app = createApp()
const NOBODY = { names: {}, relays: {} }

async function person(handle: string, host = 'estiva.test') {
  const user = await createUserWithKey({ email: `${handle}@example.test`, displayName: handle })
  await query('insert into user_handles (user_id, community_host, handle) values ($1, $2, $3)', [
    user.id,
    host,
    handle,
  ])
  return user
}

const ask = async (query: string) =>
  (await app.request(`/.well-known/nostr.json${query}`)).json() as Promise<unknown>

beforeAll(async () => {
  process.env.COMMUNITY_HOST = 'estiva.test'
  const { resetConfigForTests } = await import('../../config.js')
  resetConfigForTests()
  await prepareDatabase()
})
beforeEach(truncateAll)
afterAll(closePool)

describe('whose handle is whose', () => {
  it('names the person who has the handle, whatever case it is asked in', async () => {
    const { pubkey } = await person('katerina')
    const answer = { names: { katerina: pubkey }, relays: { [pubkey]: ['wss://estiva.test'] } }
    expect(await ask('?name=katerina')).toEqual(answer)
    expect(await ask('?name=Katerina')).toEqual(answer)
  })

  it('names nobody once the person has left, and names them again when they are put back', async () => {
    const { id, pubkey } = await person('katerina')
    await setUserStatus(id, 'offboarded')
    expect(await ask('?name=katerina')).toEqual(NOBODY)
    await setUserStatus(id, 'active')
    expect(await ask('?name=katerina')).toMatchObject({ names: { katerina: pubkey } })
  })

  it('names the key the person has now, never one they had before', async () => {
    const { id, pubkey } = await person('katerina')
    await query("update user_keys set status = 'rotated' where user_id = $1", [id])
    expect(await ask('?name=katerina')).toEqual(NOBODY)
    const now = 'b'.repeat(64)
    await query("insert into user_keys (user_id, pubkey, envelope) values ($1, $2, '{}')", [
      id,
      now,
    ])
    expect(now).not.toBe(pubkey)
    expect(await ask('?name=katerina')).toMatchObject({ names: { katerina: now } })
  })

  it('names nobody for a handle nobody has, or one held in another company', async () => {
    await person('anna', 'other.test')
    expect(await ask('?name=nobody')).toEqual(NOBODY)
    expect(await ask('?name=anna')).toEqual(NOBODY)
  })

  it('never lists people when no handle is asked for', async () => {
    await person('katerina')
    expect(await ask('')).toEqual(NOBODY)
    expect(await ask('?name=')).toEqual(NOBODY)
    expect(await ask('?name=%25')).toEqual(NOBODY)
  })

  it('names nobody, and does not fail, for a name no handle can be', async () => {
    const answer = await app.request('/.well-known/nostr.json?name=%00')
    expect(answer.status).toBe(200)
    expect(await answer.json()).toEqual(NOBODY)
  })

  it('names nobody for the company address itself, even if somebody took "_" as a handle', async () => {
    await person('_')
    expect(await ask('?name=_')).toEqual(NOBODY)
  })

  it('leaves an unfinished sign-out for Estiva ID to finish', async () => {
    const answer = await app.request('https://estiva.test/.well-known/nostr.json?name=x', {
      headers: { cookie: 'estiva_signed_out=1766860000000.unheard', 'sec-fetch-dest': 'document' },
    })
    expect(answer.headers.get('set-cookie')).toBeNull()
    expect(await answer.json()).toEqual(NOBODY)
  })

  it('can be read by a page on any site, and no copy of the answer is kept', async () => {
    const answer = await app.request('/.well-known/nostr.json?name=x', {
      headers: { origin: 'https://somewhere.example' },
    })
    expect(answer.headers.get('access-control-allow-origin')).toBe('*')
    expect(answer.headers.get('cache-control')).toBe('no-store')
  })
})
