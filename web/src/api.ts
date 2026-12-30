/**
 * The one place that talks to the service.
 *
 * Every route here answers errors in a single envelope with a stable machine
 * `code` (see `docs/API.md`), so unwrapping it once means the UI can branch on
 * `code` and `detail.reason` rather than on message strings.
 */
import {
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
  startAuthentication,
} from '@simplewebauthn/browser'
import {
  type CopyReports,
  type DeviceKeyAnswer,
  type KeyProof,
  type LockedCopy,
  holdsKeyOf,
  lockHeldKey,
  prfRequest,
  prfSecret,
  receive as receiveKey,
  withoutLock,
} from './deviceKey'
import { reportError } from './errorReports'
import { rememberPhone } from './rememberPhone'

/** A key that would not open is reported, never shown: the sign-in worked. */
const reportKeyFailure = (error: unknown) => reportError(error, 'error')

export type ErrorCode =
  | 'bad_request'
  | 'unauthenticated'
  | 'forbidden'
  | 'not_found'
  | 'conflict'
  | 'policy_violation'
  | 'internal'

export class ApiError extends Error {
  constructor(
    readonly code: ErrorCode,
    message: string,
    readonly status: number,
    readonly detail?: Record<string, unknown>,
  ) {
    super(message)
    this.name = 'ApiError'
  }
}

// --- Confirming it is still you (AUT-2) ---------------------------------------

type ConfirmListener = (asking: boolean) => void
const confirmListeners = new Set<ConfirmListener>()

/**
 * Hear when the page is asking for the passkey to confirm a change, so the
 * person sees why a passkey sheet appeared. Returns the unsubscribe.
 */
export function onConfirmStep(listener: ConfirmListener): () => void {
  confirmListeners.add(listener)
  return () => confirmListeners.delete(listener)
}

/**
 * The passkey assertion that moves this session's tap time. Any failure that
 * is not the service's own answer — a cancelled or timed-out sheet — becomes
 * one plain refusal, since nothing was changed either way.
 *
 * Requests refused together share one confirmation: the browser shows one
 * passkey sheet at a time, so a second would fail as "Not confirmed".
 */
let confirming: Promise<void> | null = null
function confirmItIsYou(): Promise<void> {
  confirming ??= askForPasskey().finally(() => {
    confirming = null
  })
  return confirming
}

async function askForPasskey(): Promise<void> {
  for (const listener of confirmListeners) listener(true)
  try {
    const options = await request<PublicKeyCredentialRequestOptionsJSON>('/auth/reauth/options', {
      method: 'POST',
    })
    const assertion = await startAuthentication({ optionsJSON: options })
    await request('/auth/reauth/verify', { method: 'POST', body: JSON.stringify(assertion) })
  } catch (error) {
    if (error instanceof ApiError) throw error
    throw new ApiError('forbidden', 'Not confirmed. Nothing changed.', 403, {
      reason: 'reauth_cancelled',
    })
  } finally {
    for (const listener of confirmListeners) listener(false)
  }
}

/**
 * Past 15 minutes from the last tap, changing passkeys, signing other devices
 * out and an admin's access-granting actions answer `reauth_required`. Every
 * caller gets the same answer to it: confirm with the passkey, then the one
 * retry — so no screen has to know which actions are guarded.
 */
async function request<T>(path: string, init: RequestInit = {}, confirmed = false): Promise<T> {
  try {
    return await send<T>(path, init)
  } catch (error) {
    if (confirmed || !(error instanceof ApiError) || error.detail?.reason !== 'reauth_required') {
      throw error
    }
    await confirmItIsYou()
    return request<T>(path, init, true)
  }
}

async function send<T>(path: string, init: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: {
      ...(init.body ? { 'content-type': 'application/json' } : {}),
      ...init.headers,
    },
    // The session is an httpOnly cookie on this origin. Without this a
    // same-origin fetch still sends it, but being explicit keeps the intent
    // obvious if the UI ever moves.
    credentials: 'same-origin',
  })

  const text = await response.text()
  const body: unknown = text ? JSON.parse(text) : null

  if (!response.ok) {
    const envelope = (
      body as { error?: { code?: ErrorCode; message?: string; detail?: Record<string, unknown> } }
    )?.error
    throw new ApiError(
      envelope?.code ?? 'internal',
      envelope?.message ?? `Request failed (${response.status})`,
      response.status,
      envelope?.detail,
    )
  }
  return body as T
}

// --- Identity ---------------------------------------------------------------

export interface Me {
  id: string
  email: string | null
  displayName: string | null
  status: 'active' | 'suspended' | 'offboarded'
  /** What they may do while active — a different axis from `status`. */
  role: 'admin' | 'member'
  pubkey: string | null
}

export const getMe = () => request<Me>('/me')

// --- The directory (PEEK-64) -------------------------------------------------

/**
 * What is known about someone's standing at the relay.
 *
 * `unknown` is an answer, not a missing value — and it survived PEEK-94, which
 * made the other two reachable. A relay that cannot be answered from still
 * produces it, and rendering it as anything softer is what would make a
 * half-offboarded person look fine.
 */
export type AdmissionStatus = 'admitted' | 'not-admitted' | 'unknown'

/**
 * Why admission could not be read at all (PEEK-102).
 *
 * Workspace-wide, so it arrives once beside the list rather than on every row.
 * Without it a grey chip meant four different things — including "somebody
 * offboarded the operator and disabled admission for everyone", which is how
 * that went unnoticed on production.
 */
export type AdmissionUnknownReason =
  | 'relay-not-configured'
  | 'operator-not-configured'
  | 'operator-inactive'
  | 'forbidden'
  | 'unreachable'

/** How far through setup somebody is. See `src/domain/directory.ts`. */
export type Enrolment = 'invited' | 'enrolling' | 'enrolled' | 'not-applicable'

export interface Person {
  /** `role` is an account with a key and no way to sign in (PEEK-34). */
  kind: 'user' | 'invite' | 'role'
  id: string
  email: string | null
  displayName: string | null
  handle: string | null
  nip05: string | null
  pubkey: string | null
  role: 'admin' | 'member'
  status: 'active' | 'suspended' | 'offboarded' | null
  enrolment: Enrolment
  passkeyCount: number
  lastSeenAt: string | null
  createdAt: string
  admission: AdmissionStatus
  /**
   * The identity this workspace drives relay admission through (PEEK-102).
   *
   * Marked because offboarding it disables admission for everybody — a
   * workspace-wide capability behind a row that looked like any other service
   * identity.
   */
  isOperator: boolean
  expiresAt: string | null
}

export const listPeople = () =>
  request<{ people: Person[]; admissionUnknownReason: AdmissionUnknownReason | null }>(
    '/admin/people',
  )

export const getPerson = (id: string) =>
  request<{
    person: Person
    credentials: Credential[]
    serviceCredential: ServiceCredentialView | null
    admissionUnknownReason: AdmissionUnknownReason | null
  }>(`/admin/people/${encodeURIComponent(id)}`)

export interface OffboardResult {
  userId: string
  pubkey: string | null
  passkeysRevoked: number
  sessionsRevoked: number
  handleRevoked: string | null
  /** False means the handle still resolves for anyone reading the old event. */
  attestationPublished: boolean
  publishError?: string | null
  /**
   * The fourth step, which this service can now take (PEEK-94).
   *
   * `revoked: false` is still reachable — no operator identity configured, the
   * relay unreachable, the operator not an admin — and then `command` comes
   * back so the step stays completable by hand.
   */
  relayAdmission: { revoked: true } | { revoked: false; reason: string; command: string }
}

export const offboardPerson = (id: string) =>
  request<OffboardResult>(`/admin/people/${encodeURIComponent(id)}/offboard`, { method: 'POST' })

/**
 * Putting somebody back (PEEK-102).
 *
 * Restores account status and relay admission. It does **not** give passkeys
 * back — offboarding revoked them because the devices were leaving with the
 * person — so `needsRecovery` says whether a recovery link is the next step.
 */
export interface ReinstateResult {
  userId: string
  pubkey: string | null
  relayAdmission: { admitted: true } | { admitted: false; reason: string; command: string }
  needsRecovery: boolean
}

export const reinstatePerson = (id: string) =>
  request<ReinstateResult>(`/admin/people/${encodeURIComponent(id)}/reinstate`, { method: 'POST' })

/**
 * Admit somebody to the relay by hand (PEEK-65).
 *
 * The repair path, not the happy one: enrolment admits the pubkey itself, and
 * this covers the case where the relay was unreachable at that moment. Without
 * it the people list could say "Not admitted" and offer nothing to do about it.
 */
export type AdmitResult =
  | { admitted: true; alreadyAdmitted: boolean }
  | { admitted: false; reason: string; command: string }

export const admitToRelay = (id: string) =>
  request<AdmitResult>(`/admin/people/${encodeURIComponent(id)}/admit`, { method: 'POST' })

/**
 * Publish somebody's `kind:0` again (PEEK-165).
 *
 * Admission publishes one from now on, so this is the repair for identities
 * that predate it — chiefly service identities, which never had one at all and
 * therefore appear in every app as a truncated pubkey.
 */
export const publishProfileFor = (id: string) =>
  request<{ published: boolean; eventId?: string; reason?: string }>(
    `/admin/people/${encodeURIComponent(id)}/publish-profile`,
    { method: 'POST' },
  )

// --- Adding a person (PEEK-65) ----------------------------------------------

/**
 * The invite an admin just created.
 *
 * `url` appears **once**. Only the token's hash is stored, so a lost link is
 * reissued rather than looked up — which is the same shape as a service
 * credential, and for the same reason: it is a bearer credential that will sit
 * in somebody's chat history.
 */
export interface CreatedInvite {
  id: string
  email: string
  displayName: string | null
  handle: string | null
  role: 'admin' | 'member'
  expiresAt: string
  url: string
  expiresInHours: number
}

export const createInvite = (input: {
  email: string
  displayName?: string
  handle?: string
  role?: 'admin' | 'member'
}) => request<CreatedInvite>('/invites', { method: 'POST', body: JSON.stringify(input) })

/**
 * Grant or withdraw admin (PEEK-163).
 *
 * `changed: false` means they already had that role — the server writes nothing
 * and records nothing, so the UI should say "already" rather than "done".
 */
export const setPersonRole = (id: string, role: 'admin' | 'member') =>
  request<{ from: 'admin' | 'member'; to: 'admin' | 'member'; changed: boolean }>(
    `/admin/people/${encodeURIComponent(id)}/role`,
    { method: 'POST', body: JSON.stringify({ role }) },
  )

// --- Role identities (PEEK-34) ----------------------------------------------

// `role-identities`, not `roles`: API routes mount before the UI catch-all, so
// a client route sharing a literal segment with one is swallowed by it.
export const createRoleIdentity = (displayName: string) =>
  request<{ identity: { id: string; pubkey: string } }>('/admin/role-identities', {
    method: 'POST',
    body: JSON.stringify({ displayName }),
  })

/**
 * Rename a role identity, republishing the `kind:0` that carries the name.
 *
 * A person renames themselves through `PUT /me/profile`, holding a session and
 * a passkey. A bot has neither, so an admin doing it here is the only way its
 * name can ever change — and until an agent started posting into conversations,
 * nothing needed it to (PEEK-149).
 *
 * `published` reports whether the new name reached the relay. The rename is
 * saved either way: the store is the record and the relay is a projection of
 * it, so an outage must leave a stale projection visible rather than lose the
 * edit.
 */
export const renameRoleIdentity = (id: string, displayName: string) =>
  request<{
    identity: { id: string; displayName: string }
    published: boolean
    eventId: string | null
    publishError?: string | null
  }>(`/admin/role-identities/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify({ displayName }),
  })

/** The secret comes back once and is stored only as a hash. */
export const issueServiceCredential = (
  id: string,
  input: {
    clientId: string
    name: string
    allowedKinds: number[]
    /** Omitted or empty means every destination this deployment allows. */
    nip98UrlPrefixes?: string[]
  },
) =>
  request<{ clientId: string; clientSecret: string; pubkey: string | null }>(
    `/admin/role-identities/${encodeURIComponent(id)}/credential`,
    { method: 'POST', body: JSON.stringify(input) },
  )

// --- Your own bots (PEEK-164) -----------------------------------------------

export interface OwnBot {
  id: string
  displayName: string | null
  /** Half of what configures a tool, and not a secret — so it is shown. */
  clientId?: string | null
}

export interface ServiceCredentialView {
  clientId: string
  name: string
  allowedKinds: number[]
  nip98UrlPrefixes: string[]
  updatedAt: string
}

/**
 * The bots you made, and how many more you may make.
 *
 * Yours specifically — the server reads the owner from your session rather than
 * taking an id, so there is no shape of this request that asks about somebody
 * else's.
 */
export const listOwnBots = () => request<{ bots: OwnBot[]; limit: number }>('/me/bots')

/**
 * Make one, with no admin involved.
 *
 * `clientSecret` comes back **once** and is stored only as a hash. The label is
 * yours; the display name is not — the server composes it so every bot says
 * whose it is, because in a Peek conversation a bot renders exactly like a
 * colleague (PEEK-171).
 *
 * `admitted` reports whether its key reached the relay's member list. False is
 * not a failed creation: the credential is real and works everywhere except the
 * relay, and the alternative — throwing — would destroy a secret nobody can see
 * again.
 */
export const createOwnBot = (label: string) =>
  request<{
    bot: { userId: string; displayName: string; pubkey: string | null }
    clientId: string
    clientSecret: string
    admitted: boolean
    admissionError?: string | null
  }>('/me/bots', { method: 'POST', body: JSON.stringify({ label }) })

/**
 * Stop one of your bots, permanently.
 *
 * **Retire, not delete**, and the wording is deliberate after PEEK-170: it can
 * never mint another token and its key stops being admitted to the relay, and
 * everything it already wrote stays attributed to it — the same way a person's
 * messages outlast their account. Naming it "delete" would promise a removal
 * that does not happen.
 */
/**
 * A new secret for a bot you own, keeping everything else.
 *
 * The alternative was "make another and stop this one", which costs the
 * identity: new pubkey, new relay admission, new name, and every message the
 * old one wrote stranded under a bot that no longer exists. The secret comes
 * back **once**, exactly like minting.
 */
export const rotateBotSecret = (botUserId: string) =>
  request<{ clientId: string; clientSecret: string }>(
    `/me/bots/${encodeURIComponent(botUserId)}/secret`,
    { method: 'POST' },
  )

export const retireOwnBot = (botUserId: string) =>
  request<{
    retired: { userId: string; displayName: string | null }
    relayAdmission: unknown
  }>(`/me/bots/${encodeURIComponent(botUserId)}`, { method: 'DELETE' })

// --- The audit trail (PEEK-69) ----------------------------------------------

export interface AuditEntry {
  id: string
  occurredAt: string
  actorType: 'user' | 'app' | 'system'
  actorUserId: string | null
  actorEmail: string | null
  actorDisplayName: string | null
  actorClientId: string | null
  action: string
  outcome: 'success' | 'refused' | 'error'
  subjectPubkey: string | null
  subjectUserId: string | null
  subjectEmail: string | null
  subjectDisplayName: string | null
  detail: Record<string, unknown>
}

export interface AuditPage {
  entries: AuditEntry[]
  /** Pass as `before` for the next page; null at the end. */
  nextBefore: string | null
  /** Distinct actions present, so the filter offers real values. */
  actions: string[]
}

export const listAudit = (filter: { person?: string; action?: string; before?: string } = {}) => {
  const params = new URLSearchParams()
  if (filter.person) params.set('person', filter.person)
  if (filter.action) params.set('action', filter.action)
  if (filter.before) params.set('before', filter.before)
  const query = params.toString()
  return request<AuditPage>(`/admin/audit${query ? `?${query}` : ''}`)
}

// --- Profile ----------------------------------------------------------------

export interface Profile {
  displayName: string | null
  picture: string | null
  handle: string | null
  communityHost: string | null
  nip05: string | null
  pubkey: string | null
}

export interface SaveProfileResult {
  profile: Profile
  /** False when the save committed but the relay did not take it. */
  published: boolean
  eventId: string | null
  publishError?: string | null
}

export const getProfile = () => request<Profile>('/me/profile')

/**
 * An omitted field is left alone; an explicit `null` clears it.
 *
 * That distinction is the API's, not a convenience here — collapsing them would
 * make saving an avatar silently revoke the person's handle.
 */
export const saveProfile = (update: {
  displayName?: string | null
  picture?: string | null
  handle?: string | null
}) => request<SaveProfileResult>('/me/profile', { method: 'PUT', body: JSON.stringify(update) })

export interface UploadAvatarResult extends SaveProfileResult {
  avatar: { url: string; sha256: string; size: number }
}

/**
 * Upload an avatar to the workspace's media store (PEEK-32).
 *
 * Raw bytes with the file's own `Content-Type`, not multipart — there is one
 * file and no other fields, so `body: file` is the whole request. The service
 * signs the Blossom authorization with the custodied key, which is why this
 * cannot be a direct browser-to-relay upload.
 */
// A `Blob` rather than a `File`: what reaches here has been re-encoded to strip
// metadata (PEEK-96), so it is no longer the object the person picked.
export const uploadAvatar = (file: Blob) =>
  request<UploadAvatarResult>('/me/avatar', {
    method: 'PUT',
    // `File` is a `Blob`, so the browser sets Content-Length itself.
    body: file,
    headers: { 'content-type': file.type },
  })

// --- Getting in ---------------------------------------------------------------

/** `deviceKeys`: whose key opens on the device yet (7c249c6b). */
export type TapOptions = PublicKeyCredentialRequestOptionsJSON & { deviceKeys?: string }

export const loginOptions = () => request<TapOptions>('/auth/login/options', { method: 'POST' })

export const loginVerify = (assertion: unknown) =>
  request<{ verified: boolean; pubkey: string; deviceKey?: DeviceKeyAnswer }>(
    '/auth/login/verify',
    {
      method: 'POST',
      body: JSON.stringify(assertion),
    },
  )

const copyReports: CopyReports = {
  save: (credential: string, copy: LockedCopy, proof: KeyProof) =>
    request<{ outcome: 'saved' | 'kept' }>('/me/locked-key', {
      method: 'POST',
      body: JSON.stringify({ credential, copy, proof }),
    }),
  // `keepalive`: a sign-in leaves this page for the app at once.
  opened: (credential: string, proof: KeyProof) => {
    openedSaid = request<{ ok: true }>('/me/key-opened', {
      method: 'POST',
      keepalive: true,
      body: JSON.stringify({ credential, proof }),
    }).catch(reportKeyFailure)
  },
  didNotOpen: (credential: string, challenge: string) =>
    request<{ ok: true }>('/me/locked-key/did-not-open', {
      method: 'POST',
      body: JSON.stringify({ credential, challenge }),
    }),
}

/** The last tap's word that it opened the key: waited for before the passkeys are listed again. */
let openedSaid: Promise<unknown> = Promise.resolve()

/** Whether this browser can pass on a passkey's lock at all; when it can't, a passkey is not blamed for it. */
async function passesLocksOn(): Promise<boolean> {
  try {
    const can = (
      PublicKeyCredential as unknown as {
        getClientCapabilities?: () => Promise<Record<string, boolean>>
      }
    ).getClientCapabilities
    return !can || (await can.call(PublicKeyCredential))['extension:prf'] !== false
  } catch {
    return true
  }
}

/**
 * One passkey tap that also opens the key on this browser (7c249c6b): asks the
 * passkey for its lock when `withLock`, sends the server the tap without the
 * lock, and opens or locks the key with what it answers. A key that fails to
 * open never fails the tap: the person is signed in either way, and the signer
 * sends them to the Continue card when an app needs the key. On Safari and on an
 * iPhone it also lets the apps open with this one tap (PEEKS-24).
 *
 * `canLock`: whether the passkey gave its lock. False when it was not asked.
 * `passkey`: which one answered. `person`: whose key may already be open here;
 * then nothing is handed over, and the passkey locks that one (ESTI-1).
 */
export async function tapAndOpenKey<R extends { deviceKey?: DeviceKeyAnswer }>(
  options: TapOptions,
  withLock: boolean,
  verify: (body: unknown) => Promise<R>,
  signedIn: (result: R) => string | Promise<string>,
  person?: string,
): Promise<{ result: R; opened: boolean; canLock: boolean; passkey: string }> {
  const { deviceKeys: _mode, ...optionsJSON } = options
  const assertion = await startAuthentication({
    optionsJSON: withLock
      ? ({
          ...optionsJSON,
          extensions: { ...optionsJSON.extensions, ...prfRequest() },
        } as unknown as PublicKeyCredentialRequestOptionsJSON)
      : optionsJSON,
  })
  const secret = withLock ? prfSecret(assertion.clientExtensionResults) : undefined
  const canLock = secret !== undefined
  const passkey = assertion.id
  const holdsKey = person !== undefined && (await holdsKeyOf(person))
  const gaveNoLock = withLock && !canLock && (await passesLocksOn())
  const result = await verify({
    ...withoutLock(assertion),
    canLock,
    ...(holdsKey ? { holdsKey } : {}),
    ...(gaveNoLock ? { gaveNoLock } : {}),
  })
  if (!secret || !result.deviceKey) return { result, opened: false, canLock, passkey }
  try {
    const opened = await receiveKey(result.deviceKey, secret, await signedIn(result), copyReports)
    if (opened && !holdsKey) await rememberPhone()
    return { result, opened, canLock, passkey }
  } catch (error) {
    reportKeyFailure(error)
    return { result, opened: false, canLock, passkey }
  } finally {
    secret.fill(0)
  }
}

/**
 * `openKey`: for a tap that opens the key, so passkeys that can't lock are left
 * out (PEEKS-16). `credential`: for one passkey, by its id on their list.
 */
export const reauthOptions = (openKey = false, credential?: string) =>
  request<TapOptions>('/auth/reauth/options', {
    method: 'POST',
    ...(openKey || credential ? { body: JSON.stringify({ openKey, credential }) } : {}),
  })

export const reauthVerify = (assertion: unknown) =>
  request<{ verified: boolean; deviceKey?: DeviceKeyAnswer }>('/auth/reauth/verify', {
    method: 'POST',
    body: JSON.stringify(assertion),
  })

// --- A bot acting as you (PER-22) ---------------------------------------------

/** What is asking, for the approval screen. */
export interface DeviceRequest {
  userCode: string
  botName: string
  clientId: string
  label: string | null
  ownerDisplayName: string | null
  expiresAt: string
  sessionHours: number
}

const devicePath = (code: string) => `/device/requests/${encodeURIComponent(code)}`

export const getDeviceRequest = (code: string) => request<DeviceRequest>(devicePath(code))

export const deviceApprovalOptions = (code: string) =>
  request<PublicKeyCredentialRequestOptionsJSON>(`${devicePath(code)}/options`, {
    method: 'POST',
  })

export const approveDeviceRequest = (code: string, assertion: unknown) =>
  request<{ approved: boolean; botName: string }>(`${devicePath(code)}/approve`, {
    method: 'POST',
    body: JSON.stringify(assertion),
  })

export const denyDeviceRequest = (code: string) =>
  request<{ denied: boolean }>(`${devicePath(code)}/deny`, { method: 'POST' })

/** A live session one of your bots holds as you. */
export interface Delegation {
  id: string
  clientId: string
  botName: string
  tag: string
  createdAt: string
  expiresAt: string
  lastSeenAt: string | null
}

export const listDelegations = () =>
  request<{ delegations: Delegation[] }>('/me/delegations').then((body) => body.delegations)

export const revokeDelegation = (id: string) =>
  request<{ revoked: boolean }>(`/me/delegations/${encodeURIComponent(id)}/revoke`, {
    method: 'POST',
  })

export interface InvitePreview {
  email: string
  displayName: string | null
  handle: string | null
}

/**
 * What an invite says, for somebody who has no session yet.
 *
 * `404` for unknown, expired and consumed alike — the reason is in the body,
 * so the screen can say which without the endpoint letting anyone probe.
 */
export async function getInvite(
  token: string,
): Promise<{ valid: true; invite: InvitePreview } | { valid: false; reason: string }> {
  const response = await fetch(`/invites/${encodeURIComponent(token)}`, {
    credentials: 'same-origin',
  })
  const body = (await response.json()) as
    | { valid: true; email: string; displayName: string | null; handle: string | null }
    | { valid: false; reason: string }

  if (!body.valid) return { valid: false, reason: body.reason }
  return {
    valid: true,
    invite: { email: body.email, displayName: body.displayName, handle: body.handle },
  }
}

/** Enrolment takes the invite, not an email — the invite carries the address. */
export const registerOptions = (inviteToken: string) =>
  request<PublicKeyCredentialCreationOptionsJSON>('/auth/register/options', {
    method: 'POST',
    body: JSON.stringify({ inviteToken }),
  })

// --- Recovery (PEEK-67) -----------------------------------------------------

export interface RecoveryPreview {
  email: string | null
  displayName: string | null
  expiresAt: string
}

/**
 * Whose account this link opens, before anybody touches an authenticator.
 *
 * Same unauthenticated shape as `getInvite`: the caller has no session by
 * definition — being unable to get one is why they are here.
 */
export async function getRecovery(
  token: string,
): Promise<{ valid: true; recovery: RecoveryPreview } | { valid: false; reason: string }> {
  const response = await fetch(`/recovery/${encodeURIComponent(token)}`, {
    credentials: 'same-origin',
  })
  const body = (await response.json().catch(() => ({ ok: false, reason: 'unknown' }))) as
    | { ok: true; recovery: RecoveryPreview }
    | { ok: false; reason: string }

  return body.ok ? { valid: true, recovery: body.recovery } : { valid: false, reason: body.reason }
}

export const recoverOptions = (recoveryToken: string) =>
  request<PublicKeyCredentialCreationOptionsJSON>('/auth/recover/options', {
    method: 'POST',
    body: JSON.stringify({ recoveryToken }),
  })

/**
 * Its own route, not `verifyCredential`.
 *
 * Only this one retires the passkeys that were lost and burns the link; the
 * ordinary registration route does neither, and the server refuses a recovery
 * challenge there for exactly that reason.
 */
export const recoverVerify = (attestation: unknown) =>
  request<{ verified: boolean; pubkey: string; passkeysRetired: number }>('/auth/recover/verify', {
    method: 'POST',
    body: JSON.stringify(attestation),
  })

export const issueRecovery = (id: string) =>
  request<{ url: string; expiresAt: string }>(`/admin/people/${encodeURIComponent(id)}/recovery`, {
    method: 'POST',
  })

export interface SecurityEvent {
  id: string
  occurredAt: string
  action: string
  outcome: 'success' | 'refused' | 'error'
  actorEmail: string | null
  actorDisplayName: string | null
  bySomeoneElse: boolean
}

export const listSecurityEvents = () =>
  request<{ events: SecurityEvent[] }>('/me/security-events').then((r) => r.events)

// --- Passkeys ---------------------------------------------------------------

export interface Credential {
  id: string
  nickname: string | null
  /** The password manager it is kept in, when its maker is known. On your own list only. */
  store?: string | null
  /** What it does for your key (`whatPasskeysOpen` on the server), on your own list only. */
  opens?: 'opened' | 'ready' | 'once' | 'never'
  deviceType: string | null
  backedUp: boolean
  transports: string[]
  createdAt: string
  lastUsedAt: string | null
  /** Known not to lock a key (Windows Hello), on your own list only (PEEKS-16). */
  cannotLock?: boolean
  /** The one this sign-in was made with, on your own list only. */
  signedInWith?: boolean
}

export const listCredentials = async () => {
  await openedSaid
  return (await request<{ credentials: Credential[] }>('/me/credentials')).credentials
}

export const enrolCredentialOptions = () =>
  request<PublicKeyCredentialCreationOptionsJSON>('/auth/credentials/options', { method: 'POST' })

/** `credential`: the new passkey's id in {@link listCredentials}. */
export const verifyCredential = (attestation: unknown) =>
  request<{ verified: boolean; credential: string; proof?: string }>('/auth/register/verify', {
    method: 'POST',
    body: JSON.stringify(attestation),
  })

/**
 * Registers a passkey just made and, when it gave its lock as it was saved,
 * locks the key open on this browser to it there and then (ESTI-1): no second
 * tap, and nothing asked of Estiva ID's copy. The lock never leaves the page.
 */
export async function saveNewPasskey(
  made: RegistrationResponseJSON,
  person: string | null,
): Promise<{ credential: string; ready: boolean }> {
  const secret = prfSecret(made.clientExtensionResults)
  const { prf } = made.clientExtensionResults as { prf?: { enabled?: boolean } }
  try {
    const gaveNoLock = !secret && prf?.enabled === false && (await passesLocksOn())
    const { credential, proof } = await verifyCredential({
      ...withoutLock(made),
      ...(gaveNoLock ? { gaveNoLock } : {}),
    })
    if (!secret || !proof || !person) return { credential, ready: false }
    const ready = await lockHeldKey(secret, { credential, proof }, person, copyReports.save).catch(
      (error) => {
        reportKeyFailure(error)
        return false
      },
    )
    return { credential, ready }
  } finally {
    secret?.fill(0)
  }
}

/**
 * Opens the person's key on this browser with a passkey that can, before one is
 * made ready here. The page says why the prompt appeared, as for any other
 * confirmation. True once the key is open here.
 */
export async function openKeyHere(person: string): Promise<boolean> {
  if (await holdsKeyOf(person)) return true
  const options = await reauthOptions(true)
  for (const listener of confirmListeners) listener(true)
  try {
    return (await tapAndOpenKey(options, true, reauthVerify, () => person)).opened
  } finally {
    for (const listener of confirmListeners) listener(false)
  }
}

export const revokeCredential = (id: string) =>
  request<{ ok: true }>(`/me/credentials/${encodeURIComponent(id)}`, { method: 'DELETE' })

// --- Sessions ---------------------------------------------------------------

export const revokeOtherSessions = () =>
  request<{ revoked: number }>('/me/sessions/revoke-others', { method: 'POST' })

/** Re-exported so callers do not each import from the WebAuthn package. */
export type { PublicKeyCredentialCreationOptionsJSON, PublicKeyCredentialRequestOptionsJSON }
