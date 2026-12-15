/**
 * The store a key-test passkey lives in reaches Sentry in words Sentry keeps
 * (PEEKS-13): its data scrubber blanks any value matching the password rule,
 * so a name like "Google Password Manager" arrived as [Filtered].
 */
import { describe, expect, it } from 'vitest'
import * as keyTest from './key-test.js'

// Sentry's `@password` rule, which it applies to values as well as keys (`kv`):
// https://github.com/getsentry/relay/blob/master/relay-pii/src/regexes.rs (PASSWORD_KEY_REGEX)
const SENTRY_PASSWORD_RULE =
  /(password|secret|passwd|api[-_]key|apikey|auth|credentials|mysql_pwd|privatekey|private[-_]key|token[^\s]*[:=]|^otp$|^two[-_]factor$)/i

// The password managers whose names Sentry hid, by maker id: Microsoft's,
// Apple's, Google's, and 1Password. Every other store the code lists is
// checked the same way, so one added later cannot bring the bug back.
const PASSWORD_MANAGERS = [
  'd3452668-01fd-4c12-926c-83a4204853aa',
  'fbfc3007-154e-4ecc-8c0b-6e020557d7bd',
  'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4',
  'bada5566-a7aa-401f-bd96-45619a55120d',
]
const listed: Record<string, string> | undefined = (keyTest as { STORES?: Record<string, string> })
  .STORES
const makers = [...new Set([...PASSWORD_MANAGERS, ...Object.keys(listed ?? {})])]

const sender = { pubkey: 'a'.repeat(64), browser: { name: 'Chrome' }, system: 'Windows' }

function sentStore(aaguid: string) {
  const result = keyTest.rebuildKeyTest({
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
  const event = keyTest.keyTestEvent(result, sender, {}, 'e'.repeat(32), 0)
  return (event.contexts.key_test as { testPasskey: { storedIn: string | null } }).testPasskey
    .storedIn
}

describe('the store name in a key-test event', () => {
  it.each(makers)('is named in words Sentry does not filter, for maker %s', (aaguid) => {
    const storedIn = sentStore(aaguid)
    expect(storedIn).toBeTruthy()
    expect(storedIn).not.toMatch(SENTRY_PASSWORD_RULE)
  })
})
