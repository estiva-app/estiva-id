-- ---------------------------------------------------------------------------
-- Cookies a sign-in no longer answers to (PEEKS-31)
--
-- The same person signing in again in one browser carries their sign-in on under
-- a new cookie, so a copy of the old one gains nothing from the new passkey tap.
-- The old value stays here for two things: it can still *end* the sign-in, for a
-- browser that never got the new one, and it still answers for a few seconds,
-- for the requests that were on their way (`domain/sessions.ts`).
-- ---------------------------------------------------------------------------

create table replaced_session_tokens (
  -- SHA-256, as on the session itself.
  token_hash   bytea primary key,
  session_id   uuid not null references sessions(id) on delete cascade,
  replaced_at  timestamptz not null default now()
);

create index replaced_session_tokens_session_idx on replaced_session_tokens (session_id);
