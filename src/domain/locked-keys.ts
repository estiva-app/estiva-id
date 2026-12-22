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
  sessionId: string,
  credentialRowId: string,
  copy: LockedCopy,
): Promise<'saved' | 'kept' | 'refused'> {
  if (copy.version !== LOCKED_KEY_VERSION) return 'refused'
  // Only the browser that was just handed the key for this passkey, in this
  // session, may keep a copy: anything else could plant a copy nobody can open
  // and stop the passkey ever being handed the key. A copy of a key the person
  // no longer holds is replaced; a copy of the current one stands.
  const result = await query(
    `insert into locked_keys (credential_row_id, user_id, pubkey, version, iv, ciphertext)
     select c.id, c.user_id, $3, $4, $5, $6
       from webauthn_credentials c
       join user_keys k on k.user_id = c.user_id and k.pubkey = $3 and k.status = 'active'
      where c.id = $2 and c.user_id = $1 and c.revoked_at is null and c.opens_key
        and exists (
          select 1 from audit_events a
           where a.actor_user_id = $1
             and a.action = 'key.handed_over' and a.outcome = 'success'
             and a.detail->>'sessionId' = $7
             and a.detail->>'credentialRowId' = $2::text
             and a.occurred_at > now() - interval '15 minutes')
     on conflict (credential_row_id) do update
        set pubkey = excluded.pubkey, version = excluded.version, iv = excluded.iv,
            ciphertext = excluded.ciphertext, created_at = now()
      where locked_keys.pubkey <> excluded.pubkey`,
    [
      userId,
      credentialRowId,
      copy.pubkey,
      copy.version,
      fromB64u(copy.iv),
      fromB64u(copy.ciphertext),
      sessionId,
    ],
  )
  if ((result.rowCount ?? 0) > 0) return 'saved'
  const existing = await findLockedCopy(userId, credentialRowId)
  return existing ? 'kept' : 'refused'
}

/**
 * Windows Hello's maker ids. The one store known not to lock a key: asked for
 * its lock, it fails the whole prompt, which the browser reports as a cancel
 * (measured on Windows 11 in Edge and Chrome, PEEKS-1).
 */
export const WINDOWS_HELLO = [
  '08987058-cadc-4b81-b6e1-30de50dcbe96',
  '9ddd1817-af5a-4672-a2b9-3e3dd95000a9',
  '6028b017-b1d4-4c02-b4b3-afcdafc96bb2',
]

/**
 * The person's live passkeys that cannot lock their key (PEEKS-16): the ones
 * kept in Windows Hello. One that has a locked copy did lock it, so it is never
 * among them: when Windows learns to, nothing here has to change.
 */
export async function cannotLock(userId: string): Promise<Set<string>> {
  const result = await query<{ id: string }>(
    `select c.id
       from webauthn_credentials c
      where c.user_id = $1 and c.revoked_at is null and c.aaguid = any($2)
        and not exists (select 1 from locked_keys l where l.credential_row_id = c.id)`,
    [userId, WINDOWS_HELLO],
  )
  return new Set(result.rows.map((row) => row.id))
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
 * Whether a passkey added from this session may open the key: the same as the
 * passkey that signed the session in. A recovered sign-in's passkey may not,
 * so nothing it adds may either, however few passkeys are left. A session no
 * passkey signed in (a test account's) may.
 */
export async function sessionOpensKey(sessionId: string): Promise<boolean> {
  const row = await queryOne<{ opens_key: boolean | null }>(
    `select c.opens_key
       from sessions s left join webauthn_credentials c on c.id = s.credential_id
      where s.id = $1`,
    [sessionId],
  )
  return row ? (row.opens_key ?? true) : false
}

/**
 * Whether an invite's passkey may open the key: only the person's first. An
 * invite to an account whose passkeys are all gone is a recovery by other
 * means, and restores the sign-in, never the key.
 */
export async function firstEnrolment(userId: string): Promise<boolean> {
  const row = await queryOne<{ any: boolean }>(
    'select exists (select 1 from webauthn_credentials where user_id = $1) as any',
    [userId],
  )
  return row ? !row.any : false
}

/**
 * The person's secret key, as hex, for the browser to lock with the passkey
 * just tapped. Only for a passkey that may open the key and has no locked copy
 * yet; the caller has verified that tap in the same request. A browser whose
 * copy never arrives is handed the key again at its next tap: acceptable while
 * Estiva ID still holds the key itself, and each hand-over is audited.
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
