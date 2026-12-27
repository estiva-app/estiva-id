/**
 * Whose handle is whose, for anyone who asks (NIP-05):
 *
 *     GET /.well-known/nostr.json?name=katerina
 *
 * The company's own address passes this one question here, so the answer is
 * live: somebody who has left is named no more from the moment they leave.
 * Public, one handle at a time; without a name it answers nobody, never a list.
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-handle-is-the-persons-when-the-companys-address-says-so.md
 */
import { Hono } from 'hono'
import { config } from '../../config.js'
import { queryOne } from '../../db/pool.js'
import { HANDLE_PATTERN } from '../../domain/profile.js'
import type { AppEnv } from '../app.js'

async function holderOf(handle: string, communityHost: string): Promise<string | undefined> {
  const row = await queryOne<{ pubkey: string }>(
    `select k.pubkey
       from user_handles h
       join users u on u.id = h.user_id and u.status = 'active'
       join user_keys k on k.user_id = u.id and k.status = 'active'
      where h.handle = $1 and h.community_host = $2`,
    [handle, communityHost],
  )
  return row?.pubkey
}

export function handleRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>()

  routes.get('/.well-known/nostr.json', async (c) => {
    const host = config().COMMUNITY_HOST
    const name = c.req.query('name')?.trim().toLowerCase()
    const pubkey =
      name && HANDLE_PATTERN.test(name) && host ? await holderOf(name, host) : undefined
    // Any page may ask, as NIP-05 needs, and nothing keeps an answer past the moment it stops being true.
    c.header('access-control-allow-origin', '*')
    c.header('cache-control', 'no-store')
    if (!name || !pubkey) return c.json({ names: {}, relays: {} })
    return c.json({ names: { [name]: pubkey }, relays: { [pubkey]: [`wss://${host}`] } })
  })

  return routes
}
