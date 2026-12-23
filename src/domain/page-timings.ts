/**
 * Page-open timings: how long a person waited for a page of an app to open,
 * rebuilt here from a fixed list and passed on to Sentry as a transaction
 * (stored there as a span, the wait its duration).
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/page-open-timings-go-to-sentry-named-by-the-person-built-from-an-allowed-list.md
 *
 * A timing holds the app and its version, the kind of screen (the same names
 * error reports use), how the page was opened, the wait and how its end was
 * found, when, the browser, the person's public key and what kind of account
 * it is. Never an address, a title, which file was opened, any text, or the
 * person's IP address: Sentry sees this server, and the event names none.
 */
import { randomBytes } from 'node:crypto'
import { config } from '../config.js'
import {
  type AccountKind,
  RELEASE,
  type Software,
  dsnFor,
  parseDsn,
  readBrowser,
  readScreen,
} from './error-reports.js'

export type OpenHow = 'new-tab' | 'reload' | 'in-app'
export type OpenReady = 'placeholder-gone' | 'no-placeholder' | 'gave-up' | 'left'

const HOWS: ReadonlySet<string> = new Set<OpenHow>(['new-tab', 'reload', 'in-app'])
const READIES: ReadonlySet<string> = new Set<OpenReady>([
  'placeholder-gone',
  'no-placeholder',
  'gave-up',
  // The person left a page still loading: counted apart (Miky, 19 Nov).
  'left',
])

/** The browser gives up at a minute; anything longer is not one of ours. */
export const MAX_WAIT_MS = 60_000

/**
 * The steps of a page load a timing may carry, and the Sentry measurement each becomes. Sentry keeps at most ten
 * custom measurements on a transaction and drops the rest unseen: anything more goes on the span (`spentOf`).
 */
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-page-open-timing-also-carries-the-relays-last-answer-before-the-screen-was-current.md
const STEP_FIELDS = ['copyMs', 'askMs', 'answerMs', 'lastMs'] as const
type StepField = (typeof STEP_FIELDS)[number]
const MEASUREMENTS: Record<'pictureMs' | StepField, string> = {
  pictureMs: 'picture',
  copyMs: 'copy',
  askMs: 'ask',
  answerMs: 'answer',
  lastMs: 'last',
}

/**
 * Where the wait went: six steps that add up to the wait, sent together or not
 * at all, on page loads and moves inside the app alike; and the Sentry
 * measurement each becomes.
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-page-open-timing-also-carries-where-its-wait-went-and-a-move-inside-the-app-sends-it-too.md
 */
const SPENT_FIELDS = {
  spentSignInMs: 'spent.sign_in',
  spentCodeMs: 'spent.code',
  spentCopyMs: 'spent.copy',
  spentIdMs: 'spent.estiva_id',
  spentRelayMs: 'spent.relay',
  spentWorkMs: 'spent.work',
} as const
type SpentField = keyof typeof SPENT_FIELDS
/** How many requests the open started to Estiva ID and to the relay. */
const ASK_FIELDS = { idAsks: 'asks.estiva_id', relayAsks: 'asks.relay' } as const
type AskField = keyof typeof ASK_FIELDS
/** More requests than any open makes: a count past it is not one of ours. */
export const MAX_ASKS = 100_000

/**
 * The open's slowest relay request: how long it waited, what kind of request it was, whether it was asked before
 * the live connection was open, and the kinds of event it asked for — numbers only, never ids, people, teams or text.
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-page-open-timing-also-carries-its-slowest-relay-request.md
 */
export type RelayLane = 'web' | 'live' | 'catch-up' | 'info'
const LANES: ReadonlySet<string> = new Set<RelayLane>(['web', 'live', 'catch-up', 'info'])
/** At most this many kinds are sent for the slowest request; a longer list is not one of ours. */
export const MAX_SLOWEST_KINDS = 12
const MAX_KIND = 65_535

export interface SlowestRelay {
  ms: number
  lane?: RelayLane
  beforeLive?: boolean
  kinds?: number[]
}

/**
 * How long the page could not respond inside the open: the longest stretch, when it began from the open's start
 * (none when there was no stretch), and all of them together. Durations only, never what the page was doing.
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-page-open-timing-also-carries-its-longest-freeze.md
 */
export interface Freezes {
  longestMs: number
  longestAtMs?: number
  allMs: number
}

/** How much of what a page asked for its copy had: every word there is. */
const COPY_HAD = ['all', 'some', 'none'] as const
type CopyHad = (typeof COPY_HAD)[number]

export interface PageTiming {
  app: string
  release: string
  screen: string
  how: OpenHow
  waitMs: number
  ready: OpenReady
  /** Peek: when the page load's saved picture showed, from the same start as the wait. A second number, never the wait (Miky, 19 Nov). */
  pictureMs?: number
  /** A page load: when it had read its copy on the device. */
  copyMs?: number
  /** A page load: when it first asked the relay. */
  askMs?: number
  /** A page load: when the relay first answered. */
  answerMs?: number
  /** A page load: when the relay's last answer before the page was ready arrived. */
  lastMs?: number
  spentSignInMs?: number
  spentCodeMs?: number
  spentCopyMs?: number
  spentIdMs?: number
  spentRelayMs?: number
  spentWorkMs?: number
  idAsks?: number
  relayAsks?: number
  /** A page load in an app that keeps a copy: whether it held anything before the open. */
  kept?: boolean
  /**
   * A page load in an app that keeps a copy: how much of what the page asked for it had, and whether it has let data
   * go to make room since it was started empty.
   * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-page-load-timing-also-says-how-much-of-the-page-the-saved-copy-had-and-whether-the-copy-ever-let-data-go.md
   */
  copyHad?: CopyHad
  copyLetGo?: boolean
  /** The open's slowest relay request, when the browser sent its wait. */
  slowestRelay?: SlowestRelay
  /** The open's freezes, when its browser reports them: missing is not "none". */
  freezes?: Freezes
  browser: Software
  pubkey: string
  account: AccountKind
}

/**
 * Builds the timing from the list. `body` is whatever the browser sent; the
 * rest is what this server knows for itself. A timing whose how, ready or wait
 * is not one of ours is no timing: `undefined`.
 */
export function rebuildTiming(
  body: unknown,
  known: { app: string; pubkey: string; account: AccountKind; userAgent: string | undefined },
): PageTiming | undefined {
  const input = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>
  const { how, ready, waitMs } = input
  if (typeof how !== 'string' || !HOWS.has(how)) return undefined
  if (typeof ready !== 'string' || !READIES.has(ready)) return undefined
  if (typeof waitMs !== 'number' || !Number.isInteger(waitMs) || waitMs < 0 || waitMs > MAX_WAIT_MS)
    return undefined
  // Optional: a picture number that is not one of ours is left out, and the wait still counts.
  // The saved picture shows before the live page, so never after the wait.
  const { pictureMs } = input
  const picture =
    typeof pictureMs === 'number' &&
    Number.isInteger(pictureMs) &&
    pictureMs >= 0 &&
    pictureMs <= waitMs
      ? { pictureMs }
      : {}
  // A page load's steps, each optional and built the same way: a whole number within the wait, or left out.
  // why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-page-open-timing-also-carries-when-the-copy-was-read-and-the-relay-asked-and-answered.md
  const steps: Partial<Record<StepField, number>> = {}
  // Only the open the page loaded with has steps: a click inside the app sends none.
  for (const field of how === 'in-app' ? [] : STEP_FIELDS) {
    const value = input[field]
    if (typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= waitMs)
      steps[field] = value
  }
  // Where the wait went: all six steps, each a whole number, adding up to the wait — or none of them.
  const spent: Partial<Record<SpentField, number>> = {}
  const fields = Object.keys(SPENT_FIELDS) as SpentField[]
  const values = fields.map((field) => input[field])
  if (
    values.every((v): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0) &&
    values.reduce((sum, v) => sum + v, 0) === waitMs
  )
    for (const [i, field] of fields.entries()) spent[field] = values[i] as number
  const asks: Partial<Record<AskField, number>> = {}
  for (const field of Object.keys(ASK_FIELDS) as AskField[]) {
    const value = input[field]
    if (typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= MAX_ASKS)
      asks[field] = value
  }
  // Whether anything was kept belongs to a page load: a move inside the app keeps what the page already has.
  const kept = how !== 'in-app' && typeof input.kept === 'boolean' ? { kept: input.kept } : {}
  const copyHad = COPY_HAD.find((word) => how !== 'in-app' && word === input.copyHad)
  const copyLetGo =
    how !== 'in-app' && typeof input.copyLetGo === 'boolean' ? { copyLetGo: input.copyLetGo } : {}
  const slowest = readSlowestRelay(input, waitMs)
  const freezes = readFreezes(input, waitMs)
  return {
    ...picture,
    ...steps,
    ...spent,
    ...asks,
    ...kept,
    ...(copyHad ? { copyHad } : {}),
    ...copyLetGo,
    ...(slowest ? { slowestRelay: slowest } : {}),
    ...(freezes ? { freezes } : {}),
    app: known.app,
    release:
      typeof input.release === 'string' && RELEASE.test(input.release) ? input.release : 'unknown',
    screen: readScreen(known.app, input.screen) ?? '<unknown>',
    how: how as OpenHow,
    waitMs,
    ready: ready as OpenReady,
    browser: readBrowser(known.userAgent),
    pubkey: known.pubkey,
    account: known.account,
  }
}

/**
 * The open's freezes, built from the list: whole numbers that fit together and fit the open, or none of them, so a
 * half-read group never passes for a short freeze.
 */
function readFreezes(input: Record<string, unknown>, waitMs: number): Freezes | undefined {
  const { longestFreezeMs: longestMs, longestFreezeAtMs: longestAtMs, frozenMs: allMs } = input
  const whole = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0
  if (!whole(longestMs) || !whole(allMs) || longestMs > allMs || allMs > waitMs) return undefined
  if (longestMs === 0) return longestAtMs === undefined ? { longestMs, allMs } : undefined
  if (!whole(longestAtMs) || longestAtMs + longestMs > waitMs) return undefined
  return { longestMs, longestAtMs, allMs }
}

/**
 * The slowest relay request, built from the list: its wait a whole number within the open's, or nothing at all;
 * then each of the rest only when it is one of ours. Kinds are whole numbers of a Nostr kind's range, sorted and
 * each once; one that is not drops the whole list, so nothing the browser slipped in among them is passed on.
 */
function readSlowestRelay(
  input: Record<string, unknown>,
  waitMs: number,
): SlowestRelay | undefined {
  const {
    slowestRelayMs: ms,
    slowestRelayLane: lane,
    slowestRelayBeforeLive: beforeLive,
    slowestRelayKinds: kinds,
  } = input
  if (typeof ms !== 'number' || !Number.isInteger(ms) || ms < 0 || ms > waitMs) return undefined
  const out: SlowestRelay = { ms }
  if (typeof lane === 'string' && LANES.has(lane)) out.lane = lane as RelayLane
  if (typeof beforeLive === 'boolean') out.beforeLive = beforeLive
  if (
    Array.isArray(kinds) &&
    kinds.length > 0 &&
    kinds.length <= MAX_SLOWEST_KINDS &&
    kinds.every(
      (k): k is number => typeof k === 'number' && Number.isInteger(k) && k >= 0 && k <= MAX_KIND,
    )
  )
    out.kinds = [...new Set(kinds)].sort((a, b) => a - b)
  return out
}

/**
 * `client_id=dsn` pairs from `TIMINGS_DSNS`, apart from `SENTRY_DSNS`: a
 * deployment that sends its errors somewhere sends no timings until it names a
 * place for them too.
 */
export function timingDsnFor(clientId: string): string | undefined {
  return dsnFor(config().TIMINGS_DSNS, clientId)
}

/** The Sentry transaction: exactly the timing's fields, and no request, IP address or extra. */
export function sentryTransaction(timing: PageTiming, eventId: string, now: number) {
  return {
    event_id: eventId,
    type: 'transaction',
    // Not `javascript`: Sentry fills a javascript event's missing IP address
    // from whoever sent it, and this server's address is not one to keep either.
    platform: 'other',
    transaction: `open ${timing.screen}`,
    transaction_info: { source: 'custom' },
    start_timestamp: (now - timing.waitMs) / 1000,
    timestamp: now / 1000,
    release: timing.release,
    environment: 'production',
    user: { id: timing.pubkey },
    tags: {
      app: timing.app,
      account: timing.account,
      screen: timing.screen,
      how: timing.how,
      ...openKind(timing),
      ...(timing.copyHad ? { copy_had: timing.copyHad } : {}),
      ...(timing.copyLetGo !== undefined ? { copy_let_go: timing.copyLetGo ? 'yes' : 'no' } : {}),
      ready: timing.ready,
      browser: timing.browser.name,
    },
    contexts: {
      trace: {
        trace_id: randomBytes(16).toString('hex'),
        span_id: randomBytes(8).toString('hex'),
        op: 'page.open',
        status: 'ok',
        ...spentOf(timing),
      },
      browser: {
        name: timing.browser.name,
        ...(timing.browser.version ? { version: timing.browser.version } : {}),
      },
    },
    spans: [],
    ...measurementsOf(timing),
  }
}

/**
 * The kind of open, only when it is known: a move inside the app; on a page
 * load, nothing kept in this browser or a new tab or reload, from `kept`. Every
 * app says it, Leaf included since it is getting a copy ("Leaf opens
 * instantly"): until then Leaf says nothing was kept, so its first opens and
 * its reopens can be told apart from the day it keeps one. A page load that
 * did not say whether it held anything (an old bundle) carries no kind, so
 * first opens and new tabs are never mixed under one.
 */
function openKind(timing: PageTiming): { open?: 'in-app' | 'nothing-kept' | 'new-tab-or-reload' } {
  if (timing.how === 'in-app') return { open: 'in-app' }
  if (timing.kept === false) return { open: 'nothing-kept' }
  if (timing.kept === true) return { open: 'new-tab-or-reload' }
  return {}
}

function measurementsOf(timing: PageTiming) {
  const measurements: Record<string, { value: number; unit: 'millisecond' }> = {}
  for (const [field, name] of Object.entries(MEASUREMENTS) as [
    keyof typeof MEASUREMENTS,
    string,
  ][]) {
    const value = timing[field]
    if (value !== undefined) measurements[name] = { value, unit: 'millisecond' }
  }
  return Object.keys(measurements).length ? { measurements } : {}
}

/**
 * Where the wait went and the two counts, as numbers on the open's own span
 * (`contexts.trace.data`), not measurements: Sentry keeps at most ten custom
 * measurements on a transaction and drops the rest without a word, and a page
 * load already has five. On production on 8 Dec, sign-in and work, the last
 * two in name order, never arrived. Sentry reads each as a number attribute,
 * `spent.work` and the rest, the same way it reads a measurement.
 */
function spentOf(timing: PageTiming) {
  const data: Record<string, number | string | boolean> = {}
  for (const [field, name] of Object.entries({ ...SPENT_FIELDS, ...ASK_FIELDS }) as [
    SpentField | AskField,
    string,
  ][]) {
    const value = timing[field]
    if (value !== undefined) data[name] = value
  }
  // The slowest relay request goes on the same span: its wait a number, the rest words Sentry can group by.
  const slowest = timing.slowestRelay
  if (slowest) {
    data['slowest_relay.ms'] = slowest.ms
    if (slowest.lane) data['slowest_relay.lane'] = slowest.lane
    if (slowest.beforeLive !== undefined) data['slowest_relay.before_live'] = slowest.beforeLive
    if (slowest.kinds) data['slowest_relay.kinds'] = slowest.kinds.join(',')
  }
  const freezes = timing.freezes
  if (freezes) {
    data['freeze.longest'] = freezes.longestMs
    if (freezes.longestAtMs !== undefined) data['freeze.longest_at'] = freezes.longestAtMs
    data['freeze.all'] = freezes.allMs
  }
  return Object.keys(data).length ? { data } : {}
}

/** Sends the timing to Sentry's envelope endpoint. Returns whether Sentry took it. */
export async function sendTimingToSentry(
  timing: PageTiming,
  dsn: string,
  now = Date.now(),
): Promise<{ sent: boolean; status?: number }> {
  const target = parseDsn(dsn)
  if (!target) return { sent: false }
  const eventId = randomBytes(16).toString('hex')
  const body = [
    JSON.stringify({ event_id: eventId, sent_at: new Date(now).toISOString(), dsn: target.dsn }),
    JSON.stringify({ type: 'transaction' }),
    JSON.stringify(sentryTransaction(timing, eventId, now)),
  ].join('\n')
  const response = await fetch(target.envelopeUrl, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-sentry-envelope',
      'x-sentry-auth': `Sentry sentry_version=7, sentry_key=${target.publicKey}, sentry_client=estiva-id/1`,
    },
    body,
    signal: AbortSignal.timeout(5_000),
  })
  return { sent: response.ok, status: response.status }
}
