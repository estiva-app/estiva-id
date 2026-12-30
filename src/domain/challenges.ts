/**
 * WebAuthn ceremony challenges.
 *
 * Single-use and short-lived. Consumption is a conditional UPDATE rather than a
 * read-then-write, so two concurrent replays of the same challenge cannot both
 * succeed — replaying a challenge is precisely the attack the nonce exists to
 * prevent.
 */
import { query, queryOne } from '../db/pool.js'

const TTL_SECONDS = 300

/**
 * `recovery` is separate from `registration` on purpose (PEEK-67).
 *
 * Both end in a new credential, but only the recovery route also retires the
 * old passkeys and burns the recovery link. Sharing a ceremony would let a
 * recovery challenge be redeemed at `/auth/register/verify`, which does neither
 * — leaving a live link and a lost device that still works. Separating them
 * makes that combination unrepresentable rather than merely unlikely.
 *
 * `delegation` is the same argument for approving a bot's request (PER-22): an
 * approval assertion must not open a session, and a sign-in must not approve.
 *
 * `reauthentication` again (AUT-2): confirming it is still you moves the tap
 * time of the session you are in, and must neither open one nor be satisfied
 * by a sign-in's challenge.
 *
 * `key-proof` is no passkey ceremony (ESTI-1): the person's key signs it, on the
 * browser that holds the key, for the one passkey it was given with.
 */
export type Ceremony =
  | 'registration'
  | 'authentication'
  | 'recovery'
  | 'delegation'
  | 'reauthentication'
  | 'key-proof'

export async function storeChallenge(input: {
  challenge: string
  ceremony: Ceremony
  userId?: string | undefined
  /** For a registration: whether the passkey it makes may open the key. */
  opensKey?: boolean | undefined
  /** For a key proof: the passkey it is about. */
  credentialRowId?: string | undefined
}): Promise<void> {
  await query(
    `insert into webauthn_challenges (challenge, ceremony, user_id, expires_at, opens_key,
                                      credential_row_id)
     values ($1, $2, $3, now() + make_interval(secs => $4), $5, $6)`,
    [
      input.challenge,
      input.ceremony,
      input.userId ?? null,
      TTL_SECONDS,
      input.opensKey ?? false,
      input.credentialRowId ?? null,
    ],
  )
}

/**
 * Atomically claim a challenge. Returns the user it was issued for, if any.
 * A second call with the same challenge returns undefined.
 */
export async function consumeChallenge(
  challenge: string,
  ceremony: Ceremony,
): Promise<
  { userId: string | null; opensKey: boolean; credentialRowId: string | null } | undefined
> {
  const row = await queryOne<{
    user_id: string | null
    opens_key: boolean
    credential_row_id: string | null
  }>(
    `update webauthn_challenges
        set consumed_at = now()
      where challenge = $1
        and ceremony = $2
        and consumed_at is null
        and expires_at > now()
      returning user_id, opens_key, credential_row_id`,
    [challenge, ceremony],
  )
  return row
    ? { userId: row.user_id, opensKey: row.opens_key, credentialRowId: row.credential_row_id }
    : undefined
}

/** Housekeeping. Expired rows are worthless once consumed or timed out. */
export async function purgeExpiredChallenges(): Promise<number> {
  const result = await query('delete from webauthn_challenges where expires_at < now()')
  return result.rowCount ?? 0
}
