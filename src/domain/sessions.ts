/**
 * Browser sessions on the identity origin.
 *
 * The session is an opaque random token in an httpOnly cookie. Only its SHA-256
 * hash is stored, so a database dump does not hand over live sessions — the
 * same reasoning that keeps secret keys sealed.
 *
 * This is *not* the token other apps consume. Apps get a short-lived JWT
 * (PEEK-29); the session is what lets a browser ask for one.
 */
import { createHash, randomBytes } from 'node:crypto'
import { config } from '../config.js'
import { query, queryOne, withTransaction } from '../db/pool.js'

export const SESSION_COOKIE = 'estiva_id_session'

/**
 * Who holds a session that is not the person's own (PER-22).
 *
 * `clientId` is the bot's service credential; `tag` is the `client` tag `/sign`
 * adds to every event signed through it. See `domain/delegation.ts`.
 */
export interface SessionDelegate {
  clientId: string
  tag: string
}

export interface Session {
  id: string
  userId: string
  /** Absent for the person's own session — every session before PER-22. */
  delegate?: SessionDelegate | undefined
  /** The last passkey tap: the sign-in, or a later confirmation (AUT-2). */
  authenticatedAt: Date
  /** The passkey that signed this session in; absent when none did (a test account's). */
  credentialId?: string | undefined
}

function hashToken(token: string): Buffer {
  return createHash('sha256').update(token, 'utf8').digest()
}

/**
 * How long a replaced cookie still answers: long enough for the requests that
 * were on their way. Refusing one would tell an open app its person signed out.
 */
const REPLACED_TOKEN_SECONDS = 10

/**
 * The id of the session whose token hashes to `$1`, or did before the person
 * signed in again (`renewSignIn`). `use` is for a request that uses the
 * session: a replaced token does so for {@link REPLACED_TOKEN_SECONDS} only.
 * `end` is for ending it or signing in over it, which it always may.
 */
function sessionIdSql(to: 'use' | 'end'): string {
  return `(select id from sessions where token_hash = $1
           union all
           select session_id from replaced_session_tokens where token_hash = $1
             ${to === 'use' ? `and replaced_at > now() - make_interval(secs => ${REPLACED_TOKEN_SECONDS})` : ''}
           limit 1)`
}

/**
 * The tap a request with token `$1` may lean on. A replaced token has none: it
 * never passes for the tap that replaced it (`requireRecentTap`).
 */
const TAP_SQL =
  'case when token_hash = $1 then authenticated_at else to_timestamp(0) end as authenticated_at'

/**
 * The condition for a session that can still be used, for `sessions` under
 * `alias`. Every query that asks "is this sign-in live?" uses it, so the idle
 * end cannot be forgotten in one of them.
 */
export function liveSessionSql(alias?: string): string {
  const a = alias ? `${alias}.` : ''
  return `(${a}revoked_at is null and ${a}expires_at > now()
           and (${a}idle_expires_at is null or ${a}idle_expires_at > now()))`
}

/**
 * The `set` clause that records a use: `last_seen_at`, and the idle end moved
 * forward for a session that has one. `$idle` is the parameter holding
 * {@link config}'s `SESSION_IDLE_SECONDS`.
 */
export function touchSessionSql(idle: string): string {
  return `last_seen_at = now(),
          idle_expires_at = case when idle_expires_at is null then null
                                 else now() + make_interval(secs => ${idle}) end`
}

/** Seconds from now until `at`, never below zero: a cookie's Max-Age for a session ending then. */
export function secondsUntil(at: Date): number {
  return Math.max(0, Math.floor((at.getTime() - Date.now()) / 1000))
}

/** Who is signing in, and with what. */
export interface SignIn {
  userId: string
  credentialId?: string | undefined
  userAgent?: string | undefined
  /**
   * Test accounts only (`/auth/test-login`): start the sign-in as if the tap
   * and the last use were this long ago, so a check can reach the 7- and
   * 14-day ends without waiting for them.
   */
  backdate?: { tappedAgoSeconds: number; lastUsedAgoSeconds: number } | undefined
}

export async function createSession(
  input: SignIn & {
    /** Makes this a delegated session, with its own, shorter lifetime and no idle end. */
    delegate?: SessionDelegate | undefined
  },
): Promise<{ id: string; token: string; expiresAt: Date }> {
  const cfg = config()
  const token = randomBytes(32).toString('base64url')
  const now = Date.now()
  const tappedAt = new Date(now - (input.backdate?.tappedAgoSeconds ?? 0) * 1000)
  const lastUsedAt = new Date(now - (input.backdate?.lastUsedAgoSeconds ?? 0) * 1000)
  const ttl = input.delegate ? cfg.DELEGATED_SESSION_TTL_SECONDS : cfg.SESSION_MAX_SECONDS
  const expiresAt = new Date(tappedAt.getTime() + ttl * 1000)
  const idleExpiresAt = input.delegate
    ? null
    : new Date(lastUsedAt.getTime() + cfg.SESSION_IDLE_SECONDS * 1000)

  const row = await queryOne<{ id: string }>(
    `insert into sessions
       (user_id, token_hash, credential_id, expires_at, user_agent, delegate_client_id, delegate_tag,
        authenticated_at, idle_expires_at, last_seen_at)
     values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
     returning id`,
    [
      input.userId,
      hashToken(token),
      input.credentialId ?? null,
      expiresAt,
      input.userAgent ?? null,
      input.delegate?.clientId ?? null,
      input.delegate?.tag ?? null,
      tappedAt,
      idleExpiresAt,
      input.backdate ? lastUsedAt : null,
    ],
  )
  if (!row) throw new Error('session insert returned nothing')
  return { id: row.id, token, expiresAt }
}

/**
 * The same person signed in again in the browser that holds `token` (PEEKS-31):
 * their sign-in carries on as if it had just started, a new 14 days included.
 * The apps opened in it, a code on its way to one and a renewal in the air all
 * hang on its id, so none of them notices.
 *
 * The token is new, so a copy of the old one gains nothing from this tap. The
 * old one can still end the sign-in, for a browser that never got this answer.
 *
 * The passkey is the new tap's: what the sign-in may do with the key follows it
 * (`sessionOpensKey`). Undefined when there is nothing to carry on: the token is
 * somebody else's, a bot's, or ended, and an ended sign-in never comes back.
 */
export async function renewSignIn(
  held: string,
  input: SignIn,
): Promise<{ id: string; token: string; expiresAt: Date } | undefined> {
  // A test account asked for a sign-in of a certain age: that is a new one.
  if (input.backdate) return undefined
  const cfg = config()
  const token = randomBytes(32).toString('base64url')
  return withTransaction(async (client) => {
    // Locked, so of two taps at once the second replaces the first one's token
    // and a sign-out meanwhile wins.
    const found = await client.query<{ id: string; token_hash: Buffer }>(
      `select id, token_hash from sessions
        where id = ${sessionIdSql('end')} and user_id = $2 and delegate_client_id is null
          and ${liveSessionSql()}
        for update`,
      [hashToken(held), input.userId],
    )
    const session = found.rows[0]
    if (!session) return undefined

    await client.query(
      'insert into replaced_session_tokens (token_hash, session_id) values ($1, $2)',
      [session.token_hash, session.id],
    )
    const renewed = await client.query<{ expires_at: Date }>(
      `update sessions
          set token_hash = $2, credential_id = $3, user_agent = $4, authenticated_at = now(),
              expires_at = now() + make_interval(secs => $5),
              idle_expires_at = now() + make_interval(secs => $6)
        where id = $1
        returning expires_at`,
      [
        session.id,
        hashToken(token),
        input.credentialId ?? null,
        input.userAgent ?? null,
        cfg.SESSION_MAX_SECONDS,
        cfg.SESSION_IDLE_SECONDS,
      ],
    )
    const row = renewed.rows[0]
    if (!row) throw new Error('the locked session is gone')
    return { id: session.id, token, expiresAt: row.expires_at }
  })
}

interface SessionRow {
  id: string
  user_id: string
  delegate_client_id: string | null
  delegate_tag: string | null
  authenticated_at: Date
  credential_id: string | null
}

function toSession(row: SessionRow): Session {
  return {
    id: row.id,
    userId: row.user_id,
    authenticatedAt: row.authenticated_at,
    credentialId: row.credential_id ?? undefined,
    delegate:
      row.delegate_client_id && row.delegate_tag
        ? { clientId: row.delegate_client_id, tag: row.delegate_tag }
        : undefined,
  }
}

/**
 * The live session a token names, without counting it as a use: the idle end
 * stays where it is. For a page's crash report (PROD-4), which says whose page
 * it was and must not keep an idle session alive.
 */
export async function peekSession(
  token: string,
  to: 'use' | 'end' = 'use',
): Promise<Session | undefined> {
  const row = await queryOne<SessionRow>(
    `select id, user_id, delegate_client_id, delegate_tag, ${TAP_SQL}, credential_id
       from sessions
      where id = ${sessionIdSql(to)}
        and ${liveSessionSql()}`,
    [hashToken(token)],
  )
  return row ? toSession(row) : undefined
}

/**
 * Resolve a session token, or undefined if absent, ended or revoked.
 *
 * Resolving it is a use: the idle end moves forward.
 */
export async function resolveSession(token: string): Promise<Session | undefined> {
  const row = await queryOne<SessionRow>(
    `update sessions
        set ${touchSessionSql('$2')}
      where id = ${sessionIdSql('use')}
        and ${liveSessionSql()}
      returning id, user_id, delegate_client_id, delegate_tag, ${TAP_SQL}, credential_id`,
    [hashToken(token), config().SESSION_IDLE_SECONDS],
  )
  return row ? toSession(row) : undefined
}

/**
 * The person confirmed with their passkey in the session they are in (AUT-2).
 *
 * Moves the tap time and nothing else. `expires_at` was set from the sign-in's
 * own tap and stays there, so confirming never makes a sign-in outlive its 14
 * days. Returns false when the session ended in the meantime.
 */
export async function markReauthenticated(sessionId: string): Promise<boolean> {
  const result = await query(
    `update sessions set authenticated_at = now() where id = $1 and ${liveSessionSql()}`,
    [sessionId],
  )
  return (result.rowCount ?? 0) > 0
}

/** Record a use of a live session by id: a renewal the route accepted. */
export async function touchSession(sessionId: string): Promise<void> {
  await query(
    `update sessions set ${touchSessionSql('$2')} where id = $1 and ${liveSessionSql()}`,
    [sessionId, config().SESSION_IDLE_SECONDS],
  )
}

/**
 * A session by id, **live or not** — for the grants that carry a session id
 * rather than a cookie (the code and refresh grants).
 *
 * Returned whatever its state, with `live` beside it, because the question
 * those grants ask is "was this a bot's?" first. A lookup that answered nothing
 * for an ended session would make an ended delegation indistinguishable from a
 * person's own session, and the token would come out without `act`.
 */
export async function findSessionById(
  sessionId: string,
): Promise<(Session & { live: boolean }) | undefined> {
  const row = await queryOne<SessionRow & { live: boolean }>(
    `select id, user_id, delegate_client_id, delegate_tag, authenticated_at, credential_id,
            ${liveSessionSql()} as live
       from sessions where id = $1`,
    [sessionId],
  )
  return row ? { ...toSession(row), live: row.live } : undefined
}

export async function revokeSession(token: string): Promise<void> {
  await query(
    `update sessions set revoked_at = now()
      where id = ${sessionIdSql('end')} and revoked_at is null`,
    [hashToken(token)],
  )
}

/** Sign out everywhere — used by offboarding and by "revoke my other sessions". */
export async function revokeAllSessions(userId: string): Promise<number> {
  const result = await query(
    'update sessions set revoked_at = now() where user_id = $1 and revoked_at is null',
    [userId],
  )
  return result.rowCount ?? 0
}

/**
 * Sign out everywhere *except here*.
 *
 * The self-serve version of the above, and deliberately not the same call.
 * Offboarding wants every session gone including the leaver's current one;
 * a person clicking "sign out my other devices" after losing a laptop does
 * not want to be signed out of the page they are clicking in. Reusing
 * {@link revokeAllSessions} for both would make the safe action feel like a
 * malfunction, and the natural fix — logging back in — is exactly what someone
 * with a stolen cookie would also be able to do.
 */
export async function revokeOtherSessions(userId: string, keepSessionId: string): Promise<number> {
  const result = await query(
    `update sessions set revoked_at = now()
      where user_id = $1 and id <> $2 and revoked_at is null`,
    [userId, keepSessionId],
  )
  return result.rowCount ?? 0
}
