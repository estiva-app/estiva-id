-- ---------------------------------------------------------------------------
-- Where an app clears what it keeps in the browser (LEAFO-12)
--
-- A sign-out sends the tab through each app's own signed-out page, because only
-- a page on the app's own address reaches the app's own storage in every
-- browser. One address per app, on the origin of one of its redirect addresses
-- (checked where it is read, `domain/signed-out-pages.ts`). An app without one
-- clears at its next open.
--
-- why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/signing-out-clears-what-every-app-keeps-on-that-computer-what-you-read-and-what-you-typed.md
-- ---------------------------------------------------------------------------

alter table app_credentials add column signed_out_uri text;
