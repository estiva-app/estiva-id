# Deploying Estiva ID

Target: the Hetzner box (`167.233.252.136`), reached through the `estiva-prod`
Cloudflare Tunnel. Public URL `https://id.estiva.app`.

## How this deploy works, and why

**Nothing connects inward.** The Hetzner firewall allows TCP 22 from one address,
and there are no inbound web ports at all — `cloudflared` dials *out* to
Cloudflare. So CI cannot SSH here, and is not given a key that would let it.

CI's only job is to publish an image. The box decides when to take it:

```
push to main → CI: lint, typecheck, test → build → ghcr.io/estiva-app/estiva-id:main
                                                            ↓
                          systemd timer on the box, every 2 min → update.sh
                                                            ↓
                                    pull → migrate → restart → health check
```

The cost is up to two minutes of deploy lag. The gain is no standing credential
for an access path that is deliberately closed.

**TLS is Cloudflare's job.** No Caddy, no Let's Encrypt, no certificates on the
box. The service speaks plain HTTP on `127.0.0.1:8787`.

---

## First deploy, by hand

### 1. Register the hostname on the tunnel

**The `estiva-prod` tunnel is dashboard-managed**, confirmed by its service unit:

```
ExecStart=/usr/bin/cloudflared --no-autoupdate tunnel --protocol http2 run --token-file /etc/cloudflared/token
```

**`--protocol http2` is on purpose** (since 5 Dec 2026): over the default QUIC,
two of the tunnel's four connections kept losing packets and dropping, and
requests on them stalled until the edge gave up (`Request failed … context
canceled` in `journalctl -u cloudflared`). It was switched to TCP to stop that;
the before and after counts are on Ship issue f24fb146. Do not remove the flag
without measuring the failures first. `cloudflared` is installed from the
GitHub release `.deb` (no apt source), so an upgrade is `dpkg -i` of the new
release after checking its SHA256 against the release notes, then
`systemctl restart cloudflared` at a quiet moment: the package does not restart
it, and every app is unreachable for about 30 s while the tunnel reconnects.
`--no-autoupdate` keeps it from changing under us.

`--token-file` means routing lives in Cloudflare's dashboard, not on the server.
**Editing `/etc/cloudflared/config.yml` does nothing** for this tunnel, and
`cloudflared tunnel route dns` is unnecessary — the dashboard creates the DNS
record when the hostname is added.

So, in https://one.dash.cloudflare.com → **Networks** → **Tunnels** →
**estiva-prod** → **Public Hostname** → **Add a public hostname**:

| Field | Value |
| -- | -- |
| Subdomain | `id` |
| Domain | `estiva.app` |
| Path | *(empty)* |
| Type | `HTTP` |
| URL | `localhost:8787` |

`HTTP`, not `HTTPS`: that is the hop from `cloudflared` to the local container,
which has no certificate. The public side is HTTPS regardless — Cloudflare
terminates it at the edge.

Repeat for each service later: `estiva.estiva.app` → the relay's port,
`peek.estiva.app` → Peek's. See
[`cloudflared-ingress.example.yml`](cloudflared-ingress.example.yml) only if the
tunnel is ever converted to file-managed.

### 2. Make the image pullable from the box

**A new GHCR package is private by default**, even when its repository is public,
so the box cannot pull it yet. Anonymous `docker pull ghcr.io/estiva-app/estiva-id:main`
fails with `unauthorized` until this is fixed.

Preferred, since the repo is public anyway:

> GitHub → the `estiva-app` org → **Packages** → `estiva-id` → **Package settings**
> → **Change visibility** → Public.

The box then needs no registry credentials at all, which keeps the "no standing
secrets on the server" posture.

If the image must stay private, create a read-only PAT with `read:packages` and
`docker login ghcr.io` **on the server** — never in GitHub Actions secrets, which
have no use for it.

### 3. Lay out the deploy directory

From a machine that has this repo checked out (SSH is restricted to the home IP,
so it has to be that one):

```bash
ssh root@167.233.252.136 'mkdir -p /opt/estiva-id'
scp deploy/docker-compose.yml deploy/update.sh deploy/estiva-id-update.service deploy/estiva-id-update.timer root@167.233.252.136:/opt/estiva-id/
```

Fetching these from GitHub on the server does not work while the repository is
private — only the *package* is public, which is all the deploy needs.

Then on the server:

```bash
chmod +x /opt/estiva-id/update.sh
```

### 4. Fill in `.env` — and back up the KEK immediately

```bash
openssl rand -hex 24   # POSTGRES_PASSWORD
openssl rand -hex 32   # KEY_ENCRYPTION_KEK
```

> **Record `KEY_ENCRYPTION_KEK` somewhere separate from the database backups,
> now — before the first user registers.**
>
> It decrypts every user's custodied Nostr key. Lose it and every identity in
> the database is unrecoverable ciphertext: there is no recovery path, and
> everyone's relay history stays signed by keys nobody can ever use again. Leak
> it *alongside* a database dump and the holder can sign as anyone.
>
> Those two failure modes are why the KEK and the dumps must never share a
> location. See PEEK-63.

`.env` should be `chmod 600` and owned by root.

### 5. Start it

```bash
cd /opt/estiva-id
docker compose pull
docker compose up -d postgres
docker compose run --rm -T estiva-id node dist/db/migrate.js
docker compose up -d estiva-id
```

Seed the app credentials — this is what `/sign` reads its per-app policy from,
and without it every signing request is refused as an unknown app:

```bash
docker compose run --rm -T estiva-id node dist/db/seed.js
```

## Changing an app's policy afterwards — the order matters

`src/db/seed.ts` feeds the database and nothing else. `/authorize`, `/token` and
`/sign` all read `app_credentials`, so **merging a change to that file does
nothing on its own** — however many times the image redeploys.

Re-seed to apply it. But re-seed *after* the box has pulled, because
`dist/db/seed.js` runs **out of the deployed image**: run it too early and it
writes the previous values back and exits 0. It is not a harmless no-op — a
premature re-seed looks exactly like a successful one.

```
merge → wait for the pull (the timer runs every 2 min) → re-seed → verify
```

The verify step is not optional; every failure mode here is silent.

```bash
docker exec estiva-id-postgres-1 psql -U estiva_id -d estiva_id -t -A -F'|' \
  -c "select client_id, allowed_kinds from app_credentials order by client_id;"
```

This cost real time on 2026-08-10, twice in one evening: a kind was added to an
app's allowlist, and a second `client_id` was added for a rename, and both were
merged, believed deployed, and absent from the database. The app went on failing
in exactly the way the fix addressed.

**A client-side change has a second delay on top.** Ship's `bundle.js` is served
`max-age=14400`, so a browser that already loaded the app keeps the old one for
up to four hours. Anything that removes what an old bundle still sends — an app
credential, a redirect URI — has to wait that out, or those sessions break in a
way only a hard reload fixes.

### 6. Verify through the tunnel

```bash
curl https://id.estiva.app/healthz
curl https://id.estiva.app/readyz
curl https://id.estiva.app/.well-known/openid-configuration
curl https://id.estiva.app/.well-known/jwks.json
```

`readyz` must report `"database":"ok"` and JWKS must return one key. That closes
PEEK-85 and the last outstanding criterion on PEEK-25.

### 7. Turn on automatic deploys

```bash
cp estiva-id-update.service estiva-id-update.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now estiva-id-update.timer
```

Check it:

```bash
systemctl list-timers estiva-id-update
journalctl -u estiva-id-update -f
```

### 8. Remove the validation container

```bash
docker rm -f estiva-test
```

---

## Operating it

**Watch a deploy:** `journalctl -u estiva-id-update -f`

**Deploy now, without waiting:** `systemctl start estiva-id-update`

**Roll back:** every build is also tagged with its commit sha.

```bash
cd /opt/estiva-id
docker compose stop estiva-id
docker run ... ghcr.io/estiva-app/estiva-id:<sha>
```

Pin the sha in `docker-compose.yml` and **stop the timer first**, or it will pull
`main` over your rollback within two minutes:

```bash
systemctl stop estiva-id-update.timer
```

**A migration that fails** aborts the deploy and leaves the previous container
running against the schema it was built for. That is deliberate: a stale service
is recoverable, a new binary on an unmigrated database is not. Fix forward with a
new migration — the runner refuses to re-run an applied file whose contents have
changed, so editing one is not an option.

## Testing this stack on a dev machine

The compose project here is named `estiva-id`; the repo's development stack is
`estiva-id-dev`, so the two can run side by side without one recreating the
other's containers.

Point it at a locally built image rather than GHCR:

```bash
docker build -t estiva-id:local . && ESTIVA_ID_IMAGE=estiva-id:local docker compose up -d
```

On Docker Desktop under WSL, ports published to `127.0.0.1` are not forwarded
into the WSL loopback, so `curl localhost:8787` fails even though the container
is healthy. Check from inside instead — this is a local quirk and not how the
Linux box behaves:

```bash
docker exec estiva-id-estiva-id-1 node -e "fetch('http://127.0.0.1:8787/readyz').then(r=>r.text()).then(console.log)"
```

## Backups

`/opt/backup/backup.sh`, nightly at 03:30 UTC via `estiva-backup.timer`. Covers
**the whole box** — Estiva ID and the relay — because a restore that recovers
half a machine is not a restore.

Each run writes one archive to `/var/backups/estiva/`, keeping 14:

| Inside | Why |
| --- | --- |
| `estiva-id.sql` | Users, passkeys, encrypted Nostr keys, audit log |
| `buzz.sql` | Events, channels, memberships |
| `estiva-id.env` | Includes `KEY_ENCRYPTION_KEK` — without it the database above is unrecoverable ciphertext |
| `buzz.env` | Includes `BUZZ_RELAY_PRIVATE_KEY`, the relay's identity |
| `minio.tar` | Blossom blobs |

### Why the secrets are inside the archive

Everything is encrypted to an **age public key**, and the private half is not on
the server — it lives in a password manager. The box can write backups it cannot
read, so a stolen archive yields ciphertext rather than every identity in the
system.

That is stronger than the original plan of keeping dumps and secrets in separate
places: separation protects you only until someone reaches both, whereas this
protects the archive itself. It also makes a restore **self-contained** — one
archive plus one key rebuilds the box, rather than a scavenger hunt through
password-manager entries where the one everybody forgets is the one that makes
the rest worthless.

`KEY_ENCRYPTION_KEK` is *also* held separately in a password manager. That
redundancy is deliberate: it is the single value whose loss cannot be recovered
from anything else.

### Restoring

```bash
age -d -i <backup-key> /var/backups/estiva/estiva-<stamp>.tar.gz.age | tar -xzf -
```

Then load `estiva-id.sql` / `buzz.sql` with `psql`, put the `.env` files back,
and untar `minio.tar` into the MinIO volume.

### Rehearse it — the script is checked in

The private key is **not on the server**, so supply it at rehearsal time:

```bash
IDENTITY=/path/to/backup-key.txt /opt/backup/restore-test.sh <user-id> <expected-pubkey>
```

Decrypts the newest archive into a scratch Postgres, restores it, and **signs an
event for a user whose key was custodied before the backup** — proving the
archive, the KEK inside it and the envelope format all still line up. Verified
2026-08-07: `verified: true, matchesOriginal: true`.

Write the key to a temp file from your password manager, run this, then delete
it. An untested backup is a belief; re-run after any change to the custody
format or the compose layout.

### Copies

**On the box:** `/var/backups/estiva/`, 14 nightly archives. Covers a bad
migration or an accidental `DROP`; covers nothing about losing the VM.

**On a laptop:** `deploy/fetch-backups.sh` pulls them to `~/estiva-backups`.

```bash
./deploy/fetch-backups.sh
```

It skips what it already has and checks every file really is an age archive
rather than a truncated transfer. **It only protects you as often as you run
it** — a stopgap, not a solution. Run it before anything risky.

The server holds only the *public* key (`/opt/backup/recipient.pub`), so it can
write backups it cannot read. Everything pulled to a laptop is ciphertext too;
the key that opens it lives only in a password manager.

### Still missing: somewhere that does not depend on remembering

Archives are 40 KB and already encrypted, so the destination barely matters —
Cloudflare R2, a Hetzner Storage Box, anywhere. It just has to be automatic.

## What is not automated

- **Backups** (PEEK-63) — the KEK and both databases. Urgent, and needed before
  the first real registration.
- **Log shipping.** Logs are JSON on stdout, held only by Docker's json-file
  driver — `docker logs estiva-id-estiva-id-1`, **not** the journal. The journal
  has `estiva-id-update` and nothing from the service itself, so a
  `journalctl | grep` that finds nothing is not evidence a thing never happened;
  it is evidence you are reading the wrong log. `docker logs` also starts at the
  last container start, so anything before the previous deploy is simply gone.
  Until this is shipped somewhere, `audit_events` is the only durable record,
  and it holds only what the code deliberately audits.
- **Monitoring.** Nothing watches `/readyz`. Worth fixing before Stage 2, when
  an outage here stops publishing across every app.
