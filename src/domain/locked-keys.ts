/**
 * A person's key, locked by their passkey, for their next browser (7c249c6b).
 *
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-key-lives-only-on-their-devices-and-a-lost-key-is-replaced-not-restored.md
 *
 * The passkey's lock (WebAuthn PRF) never reaches this server, so a locked copy
 * is one Estiva ID keeps and cannot open. The browser makes it and checks it;
 * this module stores it and decides when the browser may be given the key to
 * make one.
 *
 * **The one place a secret key leaves Estiva ID.** `keys.ts` returns no key;
 * {@link handOverSecretKey} is the exception, and its callers are only the
 * answers to a passkey tap verified in the same request (`/auth/login/verify`,
 * `/auth/reauth/verify`), so a cookie or a bot's delegated session alone can
 * never reach it.
 */
import { bytesToHex } from '@noble/hashes/utils'
import { config } from '../config.js'
import { query, queryOne } from '../db/pool.js'
import { withUserSecretKey } from './keys.js'

/** The browser's lock format; bumped when the derivation or the AAD changes. */
export const LOCKED_KEY_VERSION = 1

export interface LockedCopy {
  pubkey: string
  version: number
  /** base64url */
  iv: string
  /** base64url */
  ciphertext: string
}

interface Row {
  pubkey: string
  version: number
  iv: Buffer
  ciphertext: Buffer
}

const toB64u = (bytes: Buffer) => bytes.toString('base64url')
const fromB64u = (text: string) => Buffer.from(text, 'base64url')

/**
 * Whether this person's key opens on their devices yet (`DEVICE_KEYS`). Only a
 * person's: a role's or a service's key stays with Estiva ID.
 */
export async function deviceKeysFor(userId: string): Promise<boolean> {
  const mode = config().DEVICE_KEYS
  if (mode === 'off') return false
  const row = await queryOne<{ kind: string; test_account: boolean }>(
    'select kind, test_account from users where id = $1',
    [userId],
  )
  if (!row || row.kind !== 'human') return false
  return mode === 'all' || row.test_account
}

/** The locked copy for one passkey, while that passkey and the key are live. */
export async function findLockedCopy(
  userId: string,
  credentialRowId: string,
): Promise<LockedCopy | undefined> {
  const row = await queryOne<Row>(
    `select l.pubkey, l.version, l.iv, l.ciphertext
       from locked_keys l
       join webauthn_credentials c on c.id = l.credential_row_id and c.revoked_at is null
       join user_keys k on k.user_id = l.user_id and k.pubkey = l.pubkey and k.status = 'active'
      where l.user_id = $1 and l.credential_row_id = $2`,
    [userId, credentialRowId],
  )
  if (!row) return undefined
  return {
    pubkey: row.pubkey,
    version: row.version,
    iv: toB64u(row.iv),
    ciphertext: toB64u(row.ciphertext),
  }
}

/**
 * Keep a locked copy the browser made. The first copy for a passkey stands:
 * a second one for the same passkey is ignored, so nothing can swap a good copy
 * for a bad one. Refused for a passkey that may not open the key, for another
 * person's passkey, and for a key that is not the person's active one.
 */
export async function saveLockedCopy(
  userId: string,
  credentialRowId: string,
  copy: LockedCopy,
): Promise<'saved' | 'kept' | 'refused'> {
  if (copy.version !== LOCKED_KEY_VERSION) return 'refused'
  const result = await query(
    `insert into locked_keys (credential_row_id, user_id, pubkey, version, iv, ciphertext)
     select c.id, c.user_id, $3, $4, $5, $6
       from webauthn_credentials c
       join user_keys k on k.user_id = c.user_id and k.pubkey = $3 and k.status = 'active'
      where c.id = $2 and c.user_id = $1 and c.revoked_at is null and c.opens_key
     on conflict (credential_row_id) do nothing`,
    [
      userId,
      credentialRowId,
      copy.pubkey,
      copy.version,
      fromB64u(copy.iv),
      fromB64u(copy.ciphertext),
    ],
  )
  if ((result.rowCount ?? 0) > 0) return 'saved'
  const existing = await findLockedCopy(userId, credentialRowId)
  return existing ? 'kept' : 'refused'
}

/** Whether a passkey may open the person's key (false: made through recovery). */
export async function credentialOpensKey(credentialRowId: string): Promise<boolean> {
  const row = await queryOne<{ opens_key: boolean }>(
    'select opens_key from webauthn_credentials where id = $1 and revoked_at is null',
    [credentialRowId],
  )
  return row?.opens_key ?? false
}

/**
 * Whether a passkey being added may open the key: only if the person already
 * has one that may. After a recovery every earlier passkey is retired, so what
 * the recovered sign-in adds stays as unable as it is. A first passkey from an
 * invite has no other and may.
 */
export async function newCredentialOpensKey(userId: string): Promise<boolean> {
  const row = await queryOne<{ total: number; opening: number }>(
    `select count(*)::int as total, count(*) filter (where opens_key)::int as opening
       from webauthn_credentials where user_id = $1 and revoked_at is null`,
    [userId],
  )
  return !row || row.total === 0 || row.opening > 0
}

/**
 * The person's secret key, as hex, for the browser to lock with the passkey
 * just tapped. Only for a passkey that may open the key and has no locked copy
 * yet; the caller has verified that tap in the same request.
 */
export async function handOverSecretKey(
  userId: string,
  credentialRowId: string,
): Promise<{ secretKey: string; pubkey: string } | undefined> {
  if (!(await credentialOpensKey(credentialRowId))) return undefined
  if (await findLockedCopy(userId, credentialRowId)) return undefined
  return withUserSecretKey(userId, (secretKey, pubkey) => ({
    secretKey: bytesToHex(secretKey),
    pubkey,
  }))
}
