/**
 * An error's own wording, as each browser words the errors that quote what a
 * person wrote, with the planted text gone and our code's own words kept.
 */
import { describe, expect, it } from 'vitest'
import {
  type ErrorReport,
  readBrowser,
  readScreen,
  scrubMessage,
  sentryEvent,
} from './error-reports.js'

describe('scrubMessage', () => {
  it.each([
    // Chrome, a decrypted message that is not JSON
    [
      `Unexpected token 'p', "planted secret" is not valid JSON`,
      'Unexpected token … is not valid JSON',
    ],
    // Chrome, JSON with quotes inside the quoted input
    [
      `Unexpected token 'x', "{"planted":x}" is not valid JSON`,
      'Unexpected token … is not valid JSON',
    ],
    // Safari
    [
      `JSON Parse error: Unexpected identifier "planted"`,
      'JSON Parse error: Unexpected identifier …',
    ],
    // Firefox's URL error names its input without quotes
    [
      'URL constructor: planted secret is not a valid URL.',
      'URL constructor: … is not a valid URL.',
    ],
    // An unpaired quote: everything after it goes
    [
      `Cannot read properties of undefined (reading 'planted`,
      'Cannot read properties of undefined (reading …',
    ],
    // Addresses and ids, unquoted
    ['failed at https://peek.estiva.app/t/planted-thing now', 'failed at <url>'],
    // Wordings that name their input without quotes (security review, estiva-id#97)
    [
      'Window.fetch: /api/planted for Anna is not a valid URL.',
      'Window.fetch: … is not a valid URL.',
    ],
    ['planted words: Anna is not a valid URL.', '… is not a valid URL.'],
    [
      'Invalid regular expression: /planted (draft/: Unterminated group',
      'Invalid regular expression: …',
    ],
    [
      `Failed to execute 'fetch' on 'Window': Failed to parse URL from https://exa mple.com/planted Anna`,
      'Failed to execute …: Failed to parse URL from …',
    ],
    ['Cannot convert planted words to a BigInt', 'Cannot convert … to a BigInt'],
    ['mail planted@example.com bounced', 'mail <address> bounced'],
    ['no event npub1plantedq9z8x7c6v5b4n3m2', 'no event <id>'],
    [`missing ${'a1'.repeat(32)}`, 'missing <id>'],
  ])('%s', (raw, expected) => {
    expect(scrubMessage(raw)).toBe(expected)
    expect(scrubMessage(raw)).not.toContain('planted')
  })

  it("keeps Firefox's own apostrophe and drops the quoted property", () => {
    expect(scrubMessage(`can't access property "planted", e is undefined`)).toBe(
      "can't access property …, e is undefined",
    )
  })

  it("keeps our code's own words, long names included", () => {
    expect(scrubMessage('useLiveTopicSubscription is not a function')).toBe(
      'useLiveTopicSubscription is not a function',
    )
  })

  it.each([
    ['one long word', 'a'],
    ['a word with an @ in every two letters', 'a@'],
    ['a word with a dot in every two letters', 'a.'],
  ])('cleans a 100 KB message of %s without holding the server', (_name, unit) => {
    // Quadratic before: 449 ms at 30 KB and seconds at 100 KB. The bound leaves a wide margin for a loaded runner.
    const started = performance.now()
    scrubMessage(unit.repeat(100_000 / unit.length))
    expect(performance.now() - started).toBeLessThan(200)
  })

  // A message far past the 200 kept is still cleaned whole: these rules read its end (review of #98).
  const long = 'planted words a person wrote '.repeat(40)
  it.each([
    [`URL constructor: ${long} is not a valid URL.`, 'URL constructor: … is not a valid URL.'],
    [`Cannot convert ${long} to a number`, 'Cannot convert … to a number'],
    [`Topic "general" missing in "${long}"`, 'Topic …'],
    [`Cannot read "${long.slice(0, 500)} 5' tall ${long}"`, 'Cannot read …'],
  ])('cleans a long message by its end: %#', (raw, expected) => {
    expect(scrubMessage(raw)).toBe(expected)
  })

  // Shapes the faster patterns must still catch, as the old ones did (second review of #98).
  it.each([
    ['Load failed -https://peek.estiva.app/t/planted-visit', 'Load failed <url>'],
    ['see .http://planted.example/x y', 'see <url>'],
    ['+ftp://planted/notes', '<url>'],
    ['mail planted@@example.com now', 'mail <address> now'],
    ['to planted@corp@example.com now', 'to <address> now'],
    ['Expected @ at line 3.', 'Expected @ at line 3.'],
  ])('cleans %s', (raw, expected) => {
    expect(scrubMessage(raw)).toBe(expected)
  })

  it('caps a long message at 200 characters', () => {
    expect(scrubMessage('word '.repeat(100)).length).toBe(200)
  })

  it('is empty for anything that is not text', () => {
    expect(scrubMessage({ toString: () => 'planted' })).toBe('')
  })
})

describe('readScreen', () => {
  it.each(['/', '/app/desk', '/app/teams/:id/chat', '/:word/:ref'])(
    "keeps Peek's route %s",
    (pattern) => {
      expect(readScreen('estiva-peek', pattern)).toBe(pattern)
    },
  )

  it.each([
    '/t/quality-catch-it-5a1c',
    '/app/teams/6f1b5cce',
    '/app/desk?q=planted',
    '/search/planted/anna',
    'app/desk',
  ])('refuses %s, which is not one of its routes', (raw) => {
    expect(readScreen('estiva-peek', raw)).toBeUndefined()
  })

  it("refuses another app's screens until that app's routes are listed", () => {
    expect(readScreen('estiva-ship', '/app/desk')).toBeUndefined()
  })
})

describe('readBrowser', () => {
  it.each([
    [
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0',
      { name: 'Edge', version: '131' },
    ],
    [
      'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0',
      { name: 'Firefox', version: '133' },
    ],
    [
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
      { name: 'Safari', version: '18' },
    ],
    [
      'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1',
      { name: 'Safari', version: '18' },
    ],
    [
      'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1',
      { name: 'Chrome', version: '131' },
    ],
    ['curl/8.5.0', { name: 'Other' }],
  ])('%s', (ua, expected) => {
    expect(readBrowser(ua)).toEqual(expected)
  })
})

describe('what an app tells about the key on the device (PEE-107)', () => {
  const event = (message: string, over: Partial<ErrorReport> = {}) =>
    sentryEvent(
      {
        app: 'estiva-peek',
        release: 'abc',
        how: 'error',
        type: 'Error',
        message,
        frames: [],
        screen: '/app/desk',
        trail: [],
        ...over,
      },
      'e1',
      0,
    )
  const mechanism = (e: ReturnType<typeof event>) => e.exception.values[0]?.mechanism

  it('marks a lost key handled, and groups it by its reason whatever the time since', () => {
    const day = event('device key lost (gone-store), within a day')
    const week = event('device key lost (gone-store), within a week')
    expect(mechanism(day)).toEqual({ type: 'told-by-app', handled: true })
    expect(day.fingerprint).toEqual(['device-key-lost', 'gone-store'])
    expect(week.fingerprint).toEqual(day.fingerprint)
    expect(event('device key lost (gone), within a day').fingerprint).not.toEqual(day.fingerprint)
  })

  it('marks a silent signer handled, grouped as before', () => {
    const silent = event('device signer did not answer', { type: 'DeviceSignerSilent' })
    expect(mechanism(silent)).toEqual({ type: 'told-by-app', handled: true })
    expect(silent).not.toHaveProperty('fingerprint')
  })

  it('leaves a crash unhandled, even one that quotes those words', () => {
    expect(mechanism(event('x is not a function'))).toEqual({ type: 'onerror', handled: false })
    expect(mechanism(event('Error: device key lost (gone), within a day'))?.handled).toBe(false)
    const rejected = event('device key lost (gone), within a day', { how: 'unhandled-rejection' })
    expect(mechanism(rejected)?.handled).toBe(false)
  })
})
