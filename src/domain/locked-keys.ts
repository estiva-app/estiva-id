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
import { randomBytes } from 'node:crypto'
import { schnorr } from '@noble/curves/secp256k1'
import { bytesToHex } from '@noble/hashes/utils'
import { config } from '../config.js'
import { query, queryOne, withTransaction } from '../db/pool.js'
import { consumeChallenge, storeChallenge } from './challenges.js'
import { type KeyProofClaim, keyProofDigest } from './key-proof.js'
import { getActivePubkey, keyNotOpened, withUserSecretKey } from './keys.js'
import { WINDOWS_HELLO } from './passkey-stores.js'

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
 * A one-time challenge for the browser that made this passkey ceremony to sign
 * with the person's key (ESTI-1), so Estiva ID knows it holds the key without
 * having handed it over. Nothing for a passkey that may not open the key.
 */
export async function askKeyProof(
  userId: string,
  credentialRowId: string,
): Promise<string | undefined> {
  if (!(await deviceKeysFor(userId)) || !(await credentialOpensKey(credentialRowId))) {
    return undefined
  }
  const challenge = randomBytes(32).toString('base64url')
  await storeChallenge({ challenge, ceremony: 'key-proof', userId, credentialRowId })
  return challenge
}

export interface KeyProof {
  challenge: string
  /** hex: the person's key over {@link keyProofDigest} */
  signature: string
}

async function keyProven(
  userId: string,
  credentialRowId: string,
  proof: KeyProof,
  claim: KeyProofClaim,
): Promise<boolean> {
  const claimed = await consumeChallenge(proof.challenge, 'key-proof')
  if (claimed?.userId !== userId || claimed.credentialRowId !== credentialRowId) return false
  const pubkey = await getActivePubkey(userId)
  if (!pubkey) return false
  try {
    return schnorr.verify(
      proof.signature,
      keyProofDigest(proof.challenge, credentialRowId, claim),
      pubkey,
    )
  } catch {
    return false
  }
}

/**
 * Keep a locked copy the browser made. Only from a browser that proves it holds
 * the person's key: anything else could plant a copy nobody can open. A copy
 * that has opened the key stands, so nothing can swap a good copy for a bad
 * one; one that never has is provisional, and a new one replaces it. Refused
 * for a passkey that may not open the key, for another person's passkey, and
 * for a key that is not the person's active one.
 */
export async function saveLockedCopy(
  userId: string,
  credentialRowId: string,
  copy: LockedCopy,
  proof: KeyProof,
): Promise<'saved' | 'kept' | 'refused'> {
  if (copy.version !== LOCKED_KEY_VERSION) return 'refused'
  if (!(await keyProven(userId, credentialRowId, proof, { made: copy }))) return 'refused'
  const saved = await withTransaction(async (client) => {
    const result = await client.query(
      `insert into locked_keys (credential_row_id, user_id, pubkey, version, iv, ciphertext)
       select c.id, c.user_id, $3, $4, $5, $6
         from webauthn_credentials c
         join user_keys k on k.user_id = c.user_id and k.pubkey = $3 and k.status = 'active'
        where c.id = $2 and c.user_id = $1 and c.revoked_at is null and c.opens_key
          for update of c
       on conflict (credential_row_id) do update
          set pubkey = excluded.pubkey, version = excluded.version, iv = excluded.iv,
              ciphertext = excluded.ciphertext, created_at = now()
        where locked_keys.pubkey <> excluded.pubkey
           or exists (select 1 from webauthn_credentials c
                       where c.id = excluded.credential_row_id and c.key_opened_at is null)`,
      [
        userId,
        credentialRowId,
        copy.pubkey,
        copy.version,
        fromB64u(copy.iv),
        fromB64u(copy.ciphertext),
      ],
    )
    if ((result.rowCount ?? 0) === 0) return false
    await client.query(
      'update webauthn_credentials set key_opened_at = null, gave_no_lock_at = null where id = $1',
      [credentialRowId],
    )
    // A tap given the copy from before this one says nothing about this one.
    await client.query(
      "delete from webauthn_challenges where ceremony = 'key-proof' and credential_row_id = $1",
      [credentialRowId],
    )
    return true
  })
  if (saved) return 'saved'
  const existing = await findLockedCopy(userId, credentialRowId)
  return existing ? 'kept' : 'refused'
}

/**
 * A tap of this passkey opened its stored copy in a browser, which proves it
 * with the key. The proof names the copy, so one stored since is not counted.
 */
export async function recordKeyOpened(
  userId: string,
  credentialRowId: string,
  proof: KeyProof,
): Promise<boolean> {
  const copy = await findLockedCopy(userId, credentialRowId)
  if (!copy) return false
  if (!(await keyProven(userId, credentialRowId, proof, { opened: copy.ciphertext }))) return false
  const result = await query(
    `update webauthn_credentials c set key_opened_at = now(), gave_no_lock_at = null
       from locked_keys l join user_keys k on k.user_id = l.user_id and k.pubkey = l.pubkey
      where c.id = $2 and c.user_id = $1 and c.revoked_at is null
        and l.credential_row_id = c.id and k.status = 'active' and l.ciphertext = $3`,
    [userId, credentialRowId, fromB64u(copy.ciphertext)],
  )
  return (result.rowCount ?? 0) > 0
}

/**
 * The stored copy did not open with this passkey's own lock. One that never
 * has goes, so the passkey can be made ready again; one that has opened the key
 * before stays. The challenge from that tap is what allows it, once.
 */
export async function dropUnopenedCopy(
  userId: string,
  credentialRowId: string,
  challenge: string,
): Promise<boolean> {
  const claimed = await consumeChallenge(challenge, 'key-proof')
  if (claimed?.userId !== userId || claimed.credentialRowId !== credentialRowId) return false
  const result = await query(
    `delete from locked_keys l using webauthn_credentials c
      where c.id = l.credential_row_id and c.id = $2 and c.user_id = $1
        and c.key_opened_at is null`,
    [userId, credentialRowId],
  )
  return (result.rowCount ?? 0) > 0
}

/** Asked for its lock, this passkey answered without one. */
export async function recordNoLock(credentialRowId: string): Promise<void> {
  await query('update webauthn_credentials set gave_no_lock_at = now() where id = $1', [
    credentialRowId,
  ])
}

/**
 * What each of a person's passkeys does for their key, for their own list:
 *
 * - `opened`: it has opened the key in a browser.
 * - `ready`: it has a locked copy that no tap has opened yet.
 * - `once`: it has none yet; one use of it makes one.
 * - `never`: it signs them in and can't open the key: kept in Windows Hello,
 *   made through a recovery link, or it gave no lock when asked for one.
 */
export type Opens = 'opened' | 'ready' | 'once' | 'never'

export async function whatPasskeysOpen(userId: string): Promise<Map<string, Opens>> {
  const result = await query<{ id: string; opens: Opens }>(
    `select c.id,
            case when l.credential_row_id is not null and c.key_opened_at is not null then 'opened'
                 when l.credential_row_id is not null then 'ready'
                 when not c.opens_key or c.gave_no_lock_at is not null or c.aaguid = any($2)
                   then 'never'
                 else 'once' end as opens
       from webauthn_credentials c
       left join (select l.credential_row_id
                    from locked_keys l
                    join user_keys k on k.user_id = l.user_id and k.pubkey = l.pubkey
                                    and k.status = 'active') l on l.credential_row_id = c.id
      where c.user_id = $1 and c.revoked_at is null`,
    [userId, WINDOWS_HELLO],
  )
  return new Map(result.rows.map((row) => [row.id, row.opens]))
}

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
  const active = await getActivePubkey(userId)
  if (!active || keyNotOpened(active)) return undefined
  return withUserSecretKey(userId, (secretKey, pubkey) => ({
    secretKey: bytesToHex(secretKey),
    pubkey,
  }))
}
