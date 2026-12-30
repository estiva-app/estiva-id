-- ---------------------------------------------------------------------------
-- Which passkeys really open the key (ESTI-1)
--
-- Project "Estiva ID cannot open anyone's key". A locked copy is made as a
-- passkey is saved, by the browser that holds the key, with no help from Estiva
-- ID. A copy nothing has opened yet is provisional: a passkey counts as one
-- that opens the person's key only once a tap of it has opened the copy in a
-- browser (Miky, 30 Dec 2026). Revoke, the reminder and the deletion of Estiva
-- ID's own copies go by that.
--
-- why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-key-lives-only-on-their-devices-and-a-lost-key-is-replaced-not-restored.md
-- ---------------------------------------------------------------------------

alter table webauthn_credentials
  -- When a tap of this passkey last opened its stored copy in a browser.
  add column key_opened_at timestamptz,
  -- When it was asked for its lock and answered without one. A later tap that
  -- gives the lock clears it.
  add column gave_no_lock_at timestamptz;

-- A browser proves that it holds the person's key by signing a one-time
-- challenge with it, given with the passkey ceremony it belongs to.
alter table webauthn_challenges
  add column credential_row_id uuid references webauthn_credentials(id) on delete cascade;

alter table webauthn_challenges
  drop constraint webauthn_challenges_ceremony_check;

alter table webauthn_challenges
  add constraint webauthn_challenges_ceremony_check
  check (ceremony in ('registration', 'authentication', 'recovery', 'delegation', 'reauthentication', 'key-proof'));
