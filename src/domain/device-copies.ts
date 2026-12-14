/**
 * A phone's copy of the key, locked to the phone's own half (PEEKS-6).
 *
 * Safari, and every browser on iPhone, wipes the signer's storage inside an
 * app's page when it quits; Estiva ID's cookies outlive the quit. The signer
 * keeps a random half in a cookie and saves here the key locked to it, which
 * this service cannot open: the half is dropped from every request on arrival
 * (`http/middleware/device-half.ts`). A copy belongs to the sign-in that saved
 * it, opens only for that sign-in while it lasts, and goes with its sign-out
 * (migration 018).
 *
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-key-lives-only-on-their-devices-and-a-lost-key-is-replaced-not-restored.md
 */
import { query, queryOne } from '../db/pool.js'
import { liveSessionSql } from './sessions.js'

export interface DeviceCopy {
  pubkey: string
  /** base64url: 12 bytes. */
  iv: string
  /** base64url: the 32-byte key and AES-GCM's 16-byte tag. */
  ciphertext: string
}

/** At most this many copies per sign-in: one per app's frame, and a few kept again. */
const PER_SESSION = 8

const ID = /^[0-9a-f]{32}$/
const PUBKEY = /^[0-9a-f]{64}$/
const IV = /^[A-Za-z0-9_-]{16}$/
const CIPHERTEXT = /^[A-Za-z0-9_-]{64}$/

export const isCopyId = (id: string): boolean => ID.test(id)

/** The copy a signer sent, or undefined when it is anything else. */
export function readCopy(body: unknown): DeviceCopy | undefined {
  if (typeof body !== 'object' || body === null) return undefined
  const { pubkey, iv, ciphertext } = body as Record<string, unknown>
  if (typeof pubkey !== 'string' || !PUBKEY.test(pubkey)) return undefined
  if (typeof iv !== 'string' || !IV.test(iv)) return undefined
  if (typeof ciphertext !== 'string' || !CIPHERTEXT.test(ciphertext)) return undefined
  return { pubkey, iv, ciphertext }
}

/**
 * Keep a copy for this sign-in. Refused for a key the person does not hold
 * now, and for an id another sign-in already holds.
 */
export async function saveDeviceCopy(
  sessionId: string,
  userId: string,
  id: string,
  copy: DeviceCopy,
): Promise<'saved' | 'refused'> {
  const result = await query(
    `insert into device_copies (id, session_id, user_id, pubkey, iv, ciphertext)
     select $1, $2, $3, $4, $5, $6
       from user_keys k
       join sessions s on s.id = $2 and s.user_id = $3 and ${liveSessionSql('s')}
      where k.user_id = $3 and k.pubkey = $4 and k.status = 'active'
     on conflict (id) do update
        set pubkey = excluded.pubkey, iv = excluded.iv, ciphertext = excluded.ciphertext,
            created_at = now()
      where device_copies.session_id = excluded.session_id`,
    [
      id,
      sessionId,
      userId,
      copy.pubkey,
      Buffer.from(copy.iv, 'base64url'),
      Buffer.from(copy.ciphertext, 'base64url'),
    ],
  )
  if ((result.rowCount ?? 0) === 0) return 'refused'
  await query(
    `delete from device_copies
      where session_id = $1
        and id not in (select id from device_copies where session_id = $1
                        order by created_at desc limit ${PER_SESSION})`,
    [sessionId],
  )
  // A sign-in that ran out rather than signed out leaves copies nothing opens: they go too.
  await query(
    `delete from device_copies c
      using sessions s
      where c.user_id = $1 and s.id = c.session_id and not ${liveSessionSql('s')}`,
    [userId],
  )
  return 'saved'
}

/** This sign-in's copy, while the sign-in lasts and the person still holds its key. */
export async function findDeviceCopy(
  sessionId: string,
  id: string,
): Promise<DeviceCopy | undefined> {
  const row = await queryOne<{ pubkey: string; iv: Buffer; ciphertext: Buffer }>(
    `select c.pubkey, c.iv, c.ciphertext
       from device_copies c
       join sessions s on s.id = c.session_id and ${liveSessionSql('s')}
       join user_keys k on k.user_id = c.user_id and k.pubkey = c.pubkey and k.status = 'active'
      where c.id = $1 and c.session_id = $2`,
    [id, sessionId],
  )
  return row
    ? {
        pubkey: row.pubkey,
        iv: row.iv.toString('base64url'),
        ciphertext: row.ciphertext.toString('base64url'),
      }
    : undefined
}

export async function deleteDeviceCopy(sessionId: string, id: string): Promise<void> {
  await query('delete from device_copies where id = $1 and session_id = $2', [id, sessionId])
}
