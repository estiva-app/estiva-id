-- ---------------------------------------------------------------------------
-- A phone's copy of the key, locked to the phone's own half (PEEKS-6)
--
-- Safari, and every browser on iPhone, wipes the signer's storage inside an
-- app's page when it quits, while Estiva ID's cookies outlive the quit. The
-- signer keeps a random half in a cookie and the key here, locked to that half,
-- so after a quit it puts the two together and nothing asks for a tap.
-- Estiva ID cannot open a copy: the half arrives in the cookie of the signer
-- page's request and is dropped there, before anything routes, logs or stores
-- it (`http/middleware/device-half.ts`).
--
-- Each copy belongs to the sign-in that saved it: signing out deletes the
-- session, and with it the copy, so both halves go.
--
-- why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-key-lives-only-on-their-devices-and-a-lost-key-is-replaced-not-restored.md
-- ---------------------------------------------------------------------------

create table device_copies (
  -- Chosen by the browser, and kept beside the half in its cookie.
  id          text primary key,
  session_id  uuid not null references sessions(id) on delete cascade,
  user_id     uuid not null references users(id) on delete cascade,
  -- The key the copy holds, bound into the AES-GCM associated data with the id.
  pubkey      text not null,
  iv          bytea not null,
  ciphertext  bytea not null,
  created_at  timestamptz not null default now()
);

create index device_copies_session_idx on device_copies (session_id);

-- A sign-out revokes its session rather than deleting it: its copies go then.
create function device_copies_go_with_session() returns trigger
language plpgsql as $$
begin
  delete from device_copies where session_id = new.id;
  return new;
end $$;

create trigger device_copies_go_with_session
  after update of revoked_at on sessions
  for each row when (new.revoked_at is not null and old.revoked_at is null)
  execute function device_copies_go_with_session();
