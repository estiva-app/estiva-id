/**
 * The store a key-test passkey lives in reaches Sentry in words Sentry keeps
 * (PEEKS-13): its data scrubber blanks any value matching the password rule,
 * so a name like "Google Password Manager" arrived as [Filtered].
 */
import { describe, expect, it } from 'vitest'
import { STORES, keyTestEvent, rebuildKeyTest } from './key-test.js'

// Sentry's `@password` rule, which it applies to values as well as keys (`kv`):
// https://github.com/getsentry/relay/blob/master/relay-pii/src/regexes.rs (PASSWORD_KEY_REGEX)
const SENTRY_PASSWORD_RULE =
  /(password|secret|passwd|api[-_]key|apikey|auth|credentials|mysql_pwd|privatekey|private[-_]key|token[^\s]*[:=]|^otp$|^two[-_]factor$)/i

const sender = { pubkey: 'a'.repeat(64), browser: { name: 'Chrome' }, system: 'Windows' }

function sentStore(aaguid: string) {
  const result = rebuildKeyTest({
    step: 'device',
    passkey: { credentialId: 'cGhvbmUtcGFzc2tleS1pZC0wMDAx', how: 'this-device', canLock: true },
    timings: { frameReadyMs: 1, sign100Ms: 1, decrypt55Ms: 1 },
    testPasskey: {
      credentialId: 'dGVzdC1wYXNza2V5LWlkLTAwMDE',
      prfEnabled: true,
      canLock: true,
      removed: true,
      aaguid,
    },
  })
  if (!result) throw new Error('the test result was refused')
  const event = keyTestEvent(result, sender, {}, 'e'.repeat(32), 0)
  return (event.contexts.key_test as { testPasskey: { storedIn: string | null } }).testPasskey
    .storedIn
}

describe('the store name in a key-test event', () => {
  it.each(Object.keys(STORES))('is one Sentry does not filter, for maker %s', (aaguid) => {
    const storedIn = sentStore(aaguid)
    expect(storedIn).toBeTruthy()
    expect(storedIn).not.toMatch(SENTRY_PASSWORD_RULE)
  })

  it('names Google’s password manager by its maker', () => {
    expect(sentStore('ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4')).toBe('Google (Chrome and Android)')
  })
})
