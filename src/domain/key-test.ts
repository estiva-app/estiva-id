/**
 * The key test's results (PEEKS-1): what one run on one device found, rebuilt
 * from an allowed list and sent to Sentry named by the person, as page timings
 * are, so the agent reads them back and nobody pastes anything.
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/page-open-timings-go-to-sentry-named-by-the-person-built-from-an-allowed-list.md
 *
 * Nothing here is secret: the key it locks is a throwaway, a lock's
 * fingerprint is eight hex characters of a hash, and a passkey is named by a
 * short hash of its id. Removed with the page when the signer ships.
 */
import { createHash } from 'node:crypto'
import { queryOne } from '../db/pool.js'
import type { Software } from './error-reports.js'

export const KEY_TEST_APPS = ['id', 'peek', 'ship', 'leaf'] as const
type App = (typeof KEY_TEST_APPS)[number]

const HOW = ['this-device', 'other-device', 'unknown'] as const
const TAP = ['works', 'no-lock', 'blocked', 'failed'] as const
const STAGES = [
  'first-tap',
  'without-lock',
  'second-tap',
  'test-passkey',
  'test-passkey-tap',
  'timing',
] as const
const MAX_MS = 600_000
const MAX_DAYS = 3650
const CREDENTIAL_ID = /^[A-Za-z0-9_-]{16,1400}$/
const FINGERPRINT = /^[0-9a-f]{8}$/
const AAGUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

/**
 * Who stores a passkey, by its maker's id, as Sentry shows it. Ids from the
 * makers' published lists (passkey-authenticator-aaguids); one not listed
 * here is sent as its id alone.
 *
 * Never "password" in a name: Sentry's data scrubber, on for the whole
 * organisation, turns any value containing it (or "auth", "secret", "token"
 * and a few more) into [Filtered], so "Google Password Manager" reached
 * Sentry as nothing (PEEKS-13). Each password manager is named by its maker
 * and where its passkeys live instead.
 */
export const STORES: Record<string, string> = {
  '08987058-cadc-4b81-b6e1-30de50dcbe96': 'Windows Hello',
  '9ddd1817-af5a-4672-a2b9-3e3dd95000a9': 'Windows Hello',
  '6028b017-b1d4-4c02-b4b3-afcdafc96bb2': 'Windows Hello',
  'd3452668-01fd-4c12-926c-83a4204853aa': 'Microsoft (Edge)',
  'fbfc3007-154e-4ecc-8c0b-6e020557d7bd': 'Apple (iCloud Keychain)',
  'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4': 'Google (Chrome and Android)',
  'bada5566-a7aa-401f-bd96-45619a55120d': 'AgileBits 1P',
  'd548826e-79b4-db40-a3d8-11116f7e8349': 'Bitwarden',
}

export function storeOf(aaguid: string | null | undefined): string | undefined {
  return aaguid ? STORES[aaguid] : undefined
}
const ERROR_NAME = /^[A-Za-z][A-Za-z0-9 .:'_-]{0,79}$/

export interface Kept {
  localStorage: boolean
  indexedDb: boolean
  daysAgo?: number
  /** What was kept is the app's own copy, stored by a tap inside it (Safari). */
  own?: boolean
  /** Estiva ID's cookie note was there when the check ran (PEEKS-6: does it outlive a Safari quit?). */
  cookie?: boolean
  /** The note was not there, was written just now, and could be read back. */
  cookieWrites?: boolean
  /** How long ago the note was written, when it was there: a reload is minutes, a quit can be hours. */
  cookieMinutesAgo?: number
}

export type KeyTestResult =
  | {
      step: 'device'
      passkey: {
        credentialId: string
        how: (typeof HOW)[number]
        canLock: boolean
        /** The prompt failed when asked to lock, and answered when asked again without (Windows Hello). */
        lockRefused?: boolean
        reopened?: boolean
        fingerprint?: string
      }
      testPasskey?: {
        credentialId: string
        prfEnabled: boolean
        canLock: boolean
        fingerprint?: string
        removed: boolean
        aaguid?: string
        lockRefused?: boolean
      }
      timings: { frameReadyMs: number; sign100Ms: number; decrypt55Ms: number }
    }
  | { step: 'app-check'; app: App; kept: Kept; signedIn: true }
  | {
      step: 'app-tap'
      app: App
      tap: {
        outcome: (typeof TAP)[number]
        error?: string
        fingerprint?: string
        /** The app's own copy was stored after the tap, where nothing was kept. */
        stored?: boolean
      }
    }
  | { step: 'hop'; checks: { app: App; kept?: Kept; tap?: { outcome: (typeof TAP)[number] } }[] }
  | { step: 'error'; stage: (typeof STAGES)[number]; error: string }

type Raw = Record<string, unknown>

const isObject = (v: unknown): v is Raw => typeof v === 'object' && v !== null && !Array.isArray(v)
const oneOf = <T extends string>(list: readonly T[], v: unknown): T | undefined =>
  list.includes(v as T) ? (v as T) : undefined
const ms = (v: unknown): number | undefined =>
  typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= MAX_MS ? Math.round(v) : undefined
const bool = (v: unknown): boolean | undefined => (typeof v === 'boolean' ? v : undefined)
const match = (pattern: RegExp, v: unknown): string | undefined =>
  typeof v === 'string' && pattern.test(v) ? v : undefined

function kept(v: unknown): Kept | undefined {
  if (!isObject(v)) return undefined
  const localStorage = bool(v.localStorage)
  const indexedDb = bool(v.indexedDb)
  if (localStorage === undefined || indexedDb === undefined) return undefined
  const days = v.daysAgo
  const daysAgo =
    typeof days === 'number' && Number.isInteger(days) && days >= 0 && days <= MAX_DAYS
      ? days
      : undefined
  const own = bool(v.own)
  const cookie = bool(v.cookie)
  const cookieWrites = bool(v.cookieWrites)
  const minutes = v.cookieMinutesAgo
  const cookieMinutesAgo =
    typeof minutes === 'number' &&
    Number.isInteger(minutes) &&
    minutes >= 0 &&
    minutes <= MAX_DAYS * 24 * 60
      ? minutes
      : undefined
  return {
    localStorage,
    indexedDb,
    ...(daysAgo !== undefined ? { daysAgo } : {}),
    ...(own !== undefined ? { own } : {}),
    ...(cookie !== undefined ? { cookie } : {}),
    ...(cookieWrites !== undefined ? { cookieWrites } : {}),
    ...(cookieMinutesAgo !== undefined ? { cookieMinutesAgo } : {}),
  }
}

function tap(v: unknown) {
  if (!isObject(v)) return undefined
  const outcome = oneOf(TAP, v.outcome)
  if (!outcome) return undefined
  const error = match(ERROR_NAME, v.error)
  const fingerprint = match(FINGERPRINT, v.fingerprint)
  const stored = bool(v.stored)
  return {
    outcome,
    ...(error ? { error } : {}),
    ...(fingerprint ? { fingerprint } : {}),
    ...(stored !== undefined ? { stored } : {}),
  }
}

/** The result as the page sent it, keeping only what this list allows; anything else is refused. */
export function rebuildKeyTest(body: unknown): KeyTestResult | undefined {
  if (!isObject(body)) return undefined
  switch (body.step) {
    case 'device': {
      const p = body.passkey
      const t = body.timings
      if (!isObject(p) || !isObject(t)) return undefined
      const credentialId = match(CREDENTIAL_ID, p.credentialId)
      const how = oneOf(HOW, p.how)
      const canLock = bool(p.canLock)
      const frameReadyMs = ms(t.frameReadyMs)
      const sign100Ms = ms(t.sign100Ms)
      const decrypt55Ms = ms(t.decrypt55Ms)
      if (!credentialId || !how || canLock === undefined) return undefined
      if (frameReadyMs === undefined || sign100Ms === undefined || decrypt55Ms === undefined)
        return undefined
      const reopened = bool(p.reopened)
      const lockRefused = bool(p.lockRefused)
      const fingerprint = match(FINGERPRINT, p.fingerprint)
      let testPasskey: Extract<KeyTestResult, { step: 'device' }>['testPasskey']
      if (isObject(body.testPasskey)) {
        const tp = body.testPasskey
        const id = match(CREDENTIAL_ID, tp.credentialId)
        const prfEnabled = bool(tp.prfEnabled)
        const tpCanLock = bool(tp.canLock)
        const removed = bool(tp.removed)
        if (!id || prfEnabled === undefined || tpCanLock === undefined || removed === undefined)
          return undefined
        const tpPrint = match(FINGERPRINT, tp.fingerprint)
        const aaguid = match(AAGUID, tp.aaguid)
        const tpRefused = bool(tp.lockRefused)
        testPasskey = {
          credentialId: id,
          prfEnabled,
          canLock: tpCanLock,
          removed,
          ...(tpPrint ? { fingerprint: tpPrint } : {}),
          ...(aaguid ? { aaguid } : {}),
          ...(tpRefused ? { lockRefused: true } : {}),
        }
      }
      return {
        step: 'device',
        passkey: {
          credentialId,
          how,
          canLock,
          ...(lockRefused ? { lockRefused } : {}),
          ...(reopened !== undefined ? { reopened } : {}),
          ...(fingerprint ? { fingerprint } : {}),
        },
        ...(testPasskey ? { testPasskey } : {}),
        timings: { frameReadyMs, sign100Ms, decrypt55Ms },
      }
    }
    case 'app-check': {
      const app = oneOf(KEY_TEST_APPS, body.app)
      const k = kept(body.kept)
      return app && k ? { step: 'app-check', app, kept: k, signedIn: true } : undefined
    }
    case 'app-tap': {
      const app = oneOf(KEY_TEST_APPS, body.app)
      const t = tap(body.tap)
      return app && t ? { step: 'app-tap', app, tap: t } : undefined
    }
    case 'hop': {
      if (!Array.isArray(body.checks) || body.checks.length > KEY_TEST_APPS.length) return undefined
      const checks = []
      for (const raw of body.checks) {
        if (!isObject(raw)) return undefined
        const app = oneOf(KEY_TEST_APPS, raw.app)
        if (!app) return undefined
        const k = kept(raw.kept)
        const t = tap(raw.tap)
        checks.push({
          app,
          ...(k ? { kept: k } : {}),
          ...(t ? { tap: { outcome: t.outcome } } : {}),
        })
      }
      return { step: 'hop', checks }
    }
    case 'error': {
      const stage = oneOf(STAGES, body.stage)
      const error = match(ERROR_NAME, body.error)
      return stage && error ? { step: 'error', stage, error } : undefined
    }
    default:
      return undefined
  }
}

/** Eight hex characters naming a passkey, so runs on two devices can be matched. */
export function passkeyRef(credentialId: string): string {
  return createHash('sha256').update(credentialId).digest('hex').slice(0, 8)
}

/** No nickname: it is free text the person typed, and a report never carries one. */
export interface PasskeyRecord {
  deviceType: string | null
  backedUp: boolean
  transports: string[]
  aaguid: string | null
}

/** The person's own passkey with this id, as Estiva ID registered it; none for a test passkey. */
export async function findOwnPasskey(
  userId: string,
  credentialId: string,
): Promise<PasskeyRecord | undefined> {
  const row = await queryOne<{
    device_type: string | null
    backed_up: boolean
    transports: string[]
    aaguid: string | null
  }>(
    `select device_type, backed_up, transports, aaguid
       from webauthn_credentials
      where user_id = $1 and credential_id = $2 and revoked_at is null`,
    [userId, Buffer.from(credentialId, 'base64url')],
  )
  return row
    ? {
        deviceType: row.device_type,
        backedUp: row.backed_up,
        transports: row.transports,
        aaguid: row.aaguid,
      }
    : undefined
}

/**
 * How the passkey answered, in the words the results table uses: the browser
 * says whether it was this device, and the passkey's registered transports say
 * whether another device was a phone reached by a code or a security key.
 */
export function howAnswered(
  how: (typeof HOW)[number],
  transports: string[] | undefined,
): 'this device' | 'a phone by code' | 'a security key' | 'another device' | 'unknown' {
  if (how === 'this-device') return 'this device'
  if (how === 'unknown') return 'unknown'
  if (!transports) return 'another device'
  if (transports.includes('hybrid') || transports.includes('internal')) return 'a phone by code'
  if (transports.some((t) => t === 'usb' || t === 'nfc' || t === 'ble')) return 'a security key'
  return 'another device'
}

/** The system a browser runs on, from its user agent: the table's "device" column. */
export function readSystem(userAgent: string | undefined): string {
  const ua = userAgent ?? ''
  if (/iPhone/.test(ua)) return 'iPhone'
  if (/iPad/.test(ua)) return 'iPad'
  if (/Android/.test(ua)) return 'Android'
  if (/Macintosh|Mac OS X/.test(ua)) return 'Mac'
  if (/Windows/.test(ua)) return 'Windows'
  if (/CrOS/.test(ua)) return 'ChromeOS'
  if (/Linux/.test(ua)) return 'Linux'
  return 'unknown'
}

export interface KeyTestSender {
  pubkey: string
  browser: Software
  system: string
}

/** The Sentry event for one result. Every run is its own event in one issue per step. */
export function keyTestEvent(
  result: KeyTestResult,
  sender: KeyTestSender,
  passkeys: { passkey?: PasskeyRecord },
  eventId: string,
  now: number,
) {
  let detail: Record<string, unknown> = { ...result }
  if (result.step === 'device') {
    const { credentialId, ...passkey } = result.passkey
    detail = {
      ...detail,
      passkey: {
        ...passkey,
        ref: passkeyRef(credentialId),
        answeredBy: howAnswered(result.passkey.how, passkeys.passkey?.transports),
        registered: passkeys.passkey ?? null,
        storedIn: storeOf(passkeys.passkey?.aaguid) ?? null,
      },
      ...(result.testPasskey
        ? {
            testPasskey: (({ credentialId: id, ...rest }) => ({
              ...rest,
              ref: passkeyRef(id),
              storedIn: storeOf(rest.aaguid) ?? null,
            }))(result.testPasskey),
          }
        : {}),
    }
  }
  return {
    event_id: eventId,
    timestamp: now / 1000,
    platform: 'javascript',
    level: 'info',
    environment: 'production',
    message: `key test: ${result.step}`,
    fingerprint: ['key-test', result.step],
    transaction: 'key-test',
    // By public key only, as the error-report and page-timing records allow.
    user: { id: sender.pubkey },
    tags: {
      app: 'estiva-id-web',
      screen: 'key-test',
      step: result.step,
      system: sender.system,
      ...('app' in result ? { checked_from: result.app } : {}),
    },
    contexts: {
      browser: {
        name: sender.browser.name,
        ...(sender.browser.version ? { version: sender.browser.version } : {}),
      },
      key_test: detail,
    },
  }
}
