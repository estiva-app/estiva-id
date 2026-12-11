-- ---------------------------------------------------------------------------
-- A person's key, locked by their passkey, for their next browser (7c249c6b)
--
-- Project "Peek, Ship and Leaf sign on your device". At sign-in the passkey's
-- lock (WebAuthn PRF) opens the person's key on the browser. The browser locks
-- the key with it and Estiva ID keeps that locked copy, which it cannot open,
-- so the person's next browser fetches it and the same tap opens it there.
-- One copy per passkey: each passkey's lock is its own.
--
-- why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-key-lives-only-on-their-devices-and-a-lost-key-is-replaced-not-restored.md
--
-- The server's own sealed copy (`user_keys`) stays, for this project: the
-- second project removes it.
-- ---------------------------------------------------------------------------

create table locked_keys (
  credential_row_id uuid primary key references webauthn_credentials(id) on delete cascade,
  user_id           uuid not null references users(id) on delete cascade,
  -- The key the copy holds. Bound into the AES-GCM associated data with the
  -- credential id, so a copy cannot be moved to another person or passkey.
  pubkey            text not null,
  version           smallint not null,
  iv                bytea not null,
  ciphertext        bytea not null,
  created_at        timestamptz not null default now()
);

create index locked_keys_user_idx on locked_keys (user_id);

-- A passkey that may open the key. False for one made through an admin's
-- recovery link, and for any passkey added from a session it opened: the link
-- restores the sign-in, never the key (Journal, 11 Dec 2026). Existing
-- passkeys were each made by their person.
alter table webauthn_credentials
  add column opens_key boolean not null default true;

-- Decided when the registration challenge is issued, from the passkey that
-- signed the session in (or a first enrolment from an invite), and carried to
-- the passkey the challenge makes. Never from a count of what is left.
alter table webauthn_challenges
  add column opens_key boolean not null default false;

-- Revoking a passkey deletes its locked copy, whichever path revokes it.
create function locked_keys_drop_on_revoke() returns trigger
  language plpgsql as $$
begin
  delete from locked_keys where credential_row_id = new.id;
  return new;
end;
$$;

create trigger webauthn_credentials_revoked_drops_locked_key
  after update of revoked_at on webauthn_credentials
  for each row when (new.revoked_at is not null)
  execute function locked_keys_drop_on_revoke();
