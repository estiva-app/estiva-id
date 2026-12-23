/**
 * The signer page in an app's frame (deabcb2d): it wipes the key only when the
 * sign-in has definitely ended or is another person's, answers a request held
 * as "locked" once the key opens, and never answers an address that is not a
 * registered app.
 */
import { schnorr } from '@noble/curves/secp256k1'
import { bytesToHex } from '@noble/hashes/utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { SignerApp } from '../../../src/domain/signer-apps'
import {
  CHECK_EVERY_MS,
  type FrameDeps,
  KEEP_UNTOLD_MS,
  type LimitsAnswer,
  READ_AGAIN_MS,
  RECHECK_SIGNED_OUT_MS,
  type SignedInNotice,
  type SignedOutNotice,
  SignerFrame,
} from './frame'
import type { Limits, OpenKey, Reply } from './signer'

const secretKey = schnorr.utils.randomPrivateKey()
const pubkey = bytesToHex(schnorr.getPublicKey(secretKey))
const PEEK = 'https://peek.estiva.app'

const peek: SignerApp = {
  origin: PEEK,
  clientId: 'estiva-peek',
  name: 'Estiva Peek',
  allowedKinds: [1],
  nip98UrlPrefixes: [],
  relayAuthUrls: [],
  status: 'active',
}
const limits: Limits = {
  pubkey,
  deviceKeys: true,
  delegated: false,
  deployment: { nip98UrlPrefixes: [], relayAuthUrls: [] },
  apps: [peek],
}

function setup(first: LimitsAnswer, open: OpenKey | 'no-answer' | undefined) {
  let answerNext = first
  let key = open
  let clock = 1_000_000
  let checks = 0
  let duringCheck: (() => void) | undefined
  const posts: { reply: Reply | SignedOutNotice | SignedInNotice; origin: string }[] = []
  const wipe = vi.fn(async () => {
    key = undefined
  })
  const deps: FrameDeps = {
    fetchLimits: async () => {
      checks++
      const happens = duringCheck
      duringCheck = undefined
      happens?.()
      return answerNext
    },
    openKey: async () => key,
    wipe,
    unlockUrl: (app) => `https://id.estiva.app/unlock?app=${app}`,
    post: (reply, origin) => posts.push({ reply, origin }),
    now: () => clock,
  }
  return {
    frame: new SignerFrame(deps),
    checks: () => checks,
    duringNextCheck: (happens: () => void) => {
      duringCheck = happens
    },
    posts,
    wipe,
    next: (a: LimitsAnswer) => {
      answerNext = a
    },
    open: (k: OpenKey | 'no-answer' | undefined) => {
      key = k
    },
    advance: (ms: number) => {
      clock += ms
    },
  }
}

const signIn: LimitsAnswer = { kind: 'signed-in', limits }
const signRequest = (id = 'r1') => ({
  id,
  method: 'sign_event',
  params: [JSON.stringify({ kind: 1, content: 'hi' })],
})

describe('checking the sign-in', () => {
  it('wipes the key when Estiva ID says the sign-in has ended', async () => {
    const t = setup({ kind: 'signed-out' }, { pubkey, secretKey })
    await t.frame.check()
    expect(t.wipe).toHaveBeenCalled()
    await t.frame.handle(signRequest(), PEEK)
    expect(t.posts).toEqual([{ reply: { id: 'r1', error: 'not_signed_in' }, origin: PEEK }])
  })

  it('says signed out, and asks for no tap, when a sign-out took the key before this page heard of it', async () => {
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.check()
    t.open(undefined)
    t.next({ kind: 'signed-out' })
    await t.frame.handle(signRequest(), PEEK)
    expect(t.posts.map(({ reply }) => reply)).toContainEqual({ id: 'r1', error: 'not_signed_in' })
    expect(JSON.stringify(t.posts)).not.toContain('/unlock')
  })

  it('signs, and asks for no tap, when the key opens in another tab during that check', async () => {
    const t = setup(signIn, undefined)
    await t.frame.check()
    t.duringNextCheck(() => t.open({ pubkey, secretKey }))
    await t.frame.handle(signRequest(), PEEK)
    expect(t.posts).toHaveLength(1)
    expect(t.posts[0]?.reply).toHaveProperty('result', expect.stringContaining(pubkey))
    expect(JSON.stringify(t.posts)).not.toContain('/unlock')
  })

  it('answers requests that keep coming, with one check between them, when the key is locked', async () => {
    const t = setup(signIn, undefined)
    await t.frame.check()
    let more = 0
    const asked: Promise<void>[] = []
    // Each check is met by one more request, as an app that opens with many reads sends them.
    const another = () => {
      if (++more > 20) return
      asked.push(t.frame.handle(signRequest(`more-${more}`), PEEK))
      t.duringNextCheck(another)
    }
    t.duringNextCheck(another)
    await t.frame.handle(signRequest('first'), PEEK)
    await Promise.all(asked)
    expect(t.checks()).toBe(2)
    expect(t.posts.map(({ reply }) => (reply as Reply).id).sort()).toEqual(['first', 'more-1'])
  })

  it('signs by the rules the check just brought, not by those from before it', async () => {
    const t = setup(signIn, undefined)
    await t.frame.check()
    t.next({ kind: 'signed-in', limits: { ...limits, apps: [{ ...peek, allowedKinds: [7] }] } })
    t.duringNextCheck(() => t.open({ pubkey, secretKey }))
    await t.frame.handle(signRequest(), PEEK)
    expect(t.posts).toHaveLength(1)
    expect(t.posts[0]?.reply).toHaveProperty('error')
    expect(t.posts[0]?.reply).not.toHaveProperty('result')
  })

  it('asks the server nothing more while the app already waits for a tap', async () => {
    const t = setup(signIn, undefined)
    await t.frame.check()
    await t.frame.handle(signRequest('r1'), PEEK)
    const before = t.checks()
    await t.frame.handle(signRequest('r2'), PEEK)
    expect(t.checks()).toBe(before)
    expect(t.posts.map(({ reply }) => (reply as Reply).id)).toEqual(['r1', 'r2'])
  })

  it('still asks for the tap, once, when the key is gone and the person is signed in, or Estiva ID cannot be reached', async () => {
    for (const found of [signIn, { kind: 'unknown' } as const]) {
      const t = setup(signIn, { pubkey, secretKey })
      await t.frame.check()
      t.open(undefined)
      t.next(found)
      await t.frame.handle(signRequest(), PEEK)
      expect(t.posts).toHaveLength(1)
      expect(JSON.stringify(t.posts)).toContain('/unlock')
    }
  })

  it('keeps the key when Estiva ID cannot be reached, offline or failing', async () => {
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.check()
    t.next({ kind: 'unknown' })
    await t.frame.check()
    expect(t.wipe).not.toHaveBeenCalled()
    await t.frame.handle(signRequest(), PEEK)
    expect('result' in (t.posts[0]?.reply ?? {})).toBe(true)
  })

  it('wipes a key that is another person’s', async () => {
    const other = schnorr.utils.randomPrivateKey()
    const t = setup(signIn, { pubkey: bytesToHex(schnorr.getPublicKey(other)), secretKey: other })
    await t.frame.check()
    expect(t.wipe).toHaveBeenCalled()
  })

  it('signs for a new person without asking for a tap first, when their request lands while the last person’s key is still being dropped', async () => {
    const other = schnorr.utils.randomPrivateKey()
    let key: OpenKey | undefined = {
      pubkey: bytesToHex(schnorr.getPublicKey(other)),
      secretKey: other,
    }
    const posts: (Reply | SignedOutNotice | SignedInNotice)[] = []
    let dropped = () => {}
    let dropping: Promise<void> = Promise.resolve()
    const reached = new Promise<void>((started) => {
      dropping = new Promise((resolve) => {
        dropped = resolve
      })
      const frame = new SignerFrame({
        fetchLimits: async () => signIn,
        openKey: async () => key,
        wipe: async () => {
          void frame.handle(signRequest(), PEEK) // the app asks just now
          started()
          await dropping
          key = { pubkey, secretKey } // the phone's half brings theirs back
        },
        unlockUrl: (app) => `https://id.estiva.app/unlock?app=${app}`,
        post: (reply) => posts.push(reply),
      })
      void frame.check()
    })
    await reached
    dropped()
    await vi.waitFor(() => expect(posts.length).toBeGreaterThan(0))
    const results = posts.map((reply) => ('result' in reply ? reply.result : reply.error))
    expect(results).not.toContain('auth_url')
    expect(JSON.parse(results[0] ?? '{}').pubkey).toBe(pubkey)
  })

  it('stops signing in a tab left open once a later check finds the sign-in ended', async () => {
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.handle(signRequest('before'), PEEK)
    t.next({ kind: 'signed-out' })
    await t.frame.check()
    await t.frame.handle(signRequest('after'), PEEK)
    expect(t.posts.map((p) => p.reply)).toEqual([
      expect.objectContaining({ id: 'before', result: expect.any(String) }),
      { error: 'not_signed_in' },
      { id: 'after', error: 'not_signed_in' },
    ])
  })

  it('checks again before signing for a background tab whose last check is minutes old', async () => {
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.handle(signRequest('before'), PEEK)
    t.next({ kind: 'signed-out' }) // "Sign out other devices", elsewhere
    t.advance(CHECK_EVERY_MS - 1)
    await t.frame.handle(signRequest('still fresh'), PEEK)
    t.advance(1)
    await t.frame.handle(signRequest('stale'), PEEK)
    expect(t.posts.map((p) => p.reply)).toEqual([
      expect.objectContaining({ id: 'before', result: expect.any(String) }),
      expect.objectContaining({ id: 'still fresh', result: expect.any(String) }),
      { error: 'not_signed_in' },
      { id: 'stale', error: 'not_signed_in' },
    ])
    expect(t.wipe).toHaveBeenCalled()
  })

  it('signs again once the person has signed back in, after a short wait', async () => {
    const t = setup({ kind: 'signed-out' }, undefined)
    await t.frame.check()
    t.next(signIn)
    t.open({ pubkey, secretKey })
    await t.frame.handle(signRequest('at once'), PEEK)
    t.advance(RECHECK_SIGNED_OUT_MS)
    await t.frame.handle(signRequest('later'), PEEK)
    expect(t.posts.map((p) => p.reply)).toEqual([
      { id: 'at once', error: 'not_signed_in' },
      { result: 'signed_in' },
      expect.objectContaining({ id: 'later', result: expect.any(String) }),
    ])
  })
})

describe('telling the app the sign-in ended, unasked (8f51dd07)', () => {
  it('tells the app it answered, with no id, when a check finds the sign-in ended while it asks nothing', async () => {
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.handle(signRequest('before'), PEEK)
    t.next({ kind: 'signed-out' }) // the tab comes back into view, and Estiva ID's cookie is gone
    await t.frame.check()
    expect(t.posts.slice(1)).toEqual([{ reply: { error: 'not_signed_in' }, origin: PEEK }])
  })

  it('tells it once, however many later checks find the sign-in still ended', async () => {
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.handle(signRequest('before'), PEEK)
    t.next({ kind: 'signed-out' })
    await t.frame.check()
    t.advance(CHECK_EVERY_MS)
    await t.frame.check()
    await t.frame.check()
    expect(t.posts.filter((p) => !('id' in p.reply))).toHaveLength(1)
  })

  it('tells again after the person signed back in and that sign-in ended too', async () => {
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.handle(signRequest('before'), PEEK)
    t.next({ kind: 'signed-out' })
    await t.frame.check()
    t.next(signIn)
    await t.frame.check()
    t.next({ kind: 'signed-out' })
    await t.frame.check()
    expect(t.posts.filter((p) => !('id' in p.reply))).toHaveLength(2)
  })

  it('tells nothing to an app that has asked nothing on this page', async () => {
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.check() // signed in, but the app has asked nothing yet
    t.next({ kind: 'signed-out' })
    await t.frame.check()
    expect(t.posts).toEqual([])
  })

  it('tells nothing to an address that is not a registered app, though it asked', async () => {
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.handle(signRequest('stranger'), 'https://evil.example')
    t.next({ kind: 'signed-out' })
    await t.frame.check()
    expect(t.posts).toEqual([])
  })

  it('tells nothing when Estiva ID cannot be reached: offline is not signed out', async () => {
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.handle(signRequest('before'), PEEK)
    t.next({ kind: 'unknown' })
    await t.frame.check()
    expect(t.posts).toHaveLength(1)
  })
})

describe('telling an app on its sign-in screen that somebody signed in, unasked (PEEKS-32)', () => {
  const connect = { id: 'c', method: 'connect' }
  const who = { id: 'who', method: 'get_public_key' }
  const other = schnorr.utils.randomPrivateKey()
  const otherPubkey = bytesToHex(schnorr.getPublicKey(other))
  const otherSignIn: LimitsAnswer = {
    kind: 'signed-in',
    limits: { ...limits, pubkey: otherPubkey },
  }
  const news = (t: ReturnType<typeof setup>) => t.posts.filter((p) => !('id' in p.reply))
  const TOLD = { reply: { result: 'signed_in' }, origin: PEEK }

  /** The app shows its sign-in screen: nobody is signed in, and it said which app it is. */
  async function onSignInScreen() {
    const t = setup({ kind: 'signed-out' }, undefined)
    await t.frame.handle(connect, PEEK)
    return t
  }

  it('tells it once, with no id and naming nobody, however many checks follow', async () => {
    const t = await onSignInScreen()
    t.next(signIn)
    t.open({ pubkey, secretKey })
    await t.frame.check()
    await t.frame.check()
    expect(news(t)).toEqual([TOLD])
  })

  it('waits until the key is open, so a tab nobody looks at is not sent to the Continue card', async () => {
    const t = await onSignInScreen()
    t.next(signIn)
    await t.frame.check()
    expect(news(t)).toEqual([])
    t.open({ pubkey, secretKey })
    await t.frame.check()
    expect(news(t)).toEqual([TOLD])
  })

  it('tells it at once when the person’s key does not open on devices', async () => {
    const t = await onSignInScreen()
    t.next({ kind: 'signed-in', limits: { ...limits, deviceKeys: false } })
    await t.frame.check()
    expect(news(t)).toEqual([TOLD])
  })

  it('says nothing to an address that is not a registered app, though it asked', async () => {
    const t = setup({ kind: 'signed-out' }, undefined)
    await t.frame.handle(connect, 'https://evil.estiva.app')
    t.next(signIn)
    t.open({ pubkey, secretKey })
    await t.frame.check()
    expect(news(t)).toEqual([])
  })

  it('says nothing when the person was signed in all along, offline moments included', async () => {
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.handle(connect, PEEK)
    t.next({ kind: 'unknown' })
    await t.frame.check()
    t.next(signIn)
    await t.frame.check()
    expect(news(t)).toEqual([])
  })

  it('tells a page that answered as one person of that person only', async () => {
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.handle(who, PEEK)
    t.next({ kind: 'signed-out' })
    await t.frame.check()
    t.next(otherSignIn)
    t.open({ pubkey: otherPubkey, secretKey: other })
    await t.frame.check()
    expect(news(t)).not.toContainEqual(TOLD)
    t.next(signIn)
    t.open({ pubkey, secretKey })
    await t.frame.check()
    expect(news(t).at(-1)).toEqual(TOLD)
  })

  it('tells a page that answered as nobody when another person signs in in the first one’s place', async () => {
    const t = setup(otherSignIn, { pubkey: otherPubkey, secretKey: other })
    await t.frame.handle(connect, PEEK)
    t.next(signIn)
    t.open({ pubkey, secretKey })
    await t.frame.check()
    expect(news(t)).toEqual([TOLD])
  })
})

describe('a request held while the key is locked', () => {
  it('is answered at once when the key opens while a check is running, not at the next interval', async () => {
    const posts: (Reply | SignedOutNotice | SignedInNotice)[] = []
    let key: OpenKey | undefined
    let tapMeanwhile = false
    let reads = 0
    const frame: SignerFrame = new SignerFrame({
      fetchLimits: async () => signIn,
      openKey: async () => {
        const seen = key
        // The tap frame opens the key and says so while this check is retrying the held request.
        if (tapMeanwhile && ++reads === 2) {
          key = { pubkey, secretKey }
          void frame.check()
        }
        return seen
      },
      wipe: async () => {},
      unlockUrl: (app) => `https://id.estiva.app/unlock?app=${app}`,
      post: (reply) => posts.push(reply),
      now: () => 1_000_000,
    })
    await frame.handle(signRequest('held'), PEEK)
    expect(posts[0]).toMatchObject({ id: 'held', result: 'auth_url' })
    tapMeanwhile = true
    await frame.check()
    expect(posts).toHaveLength(2)
    expect(posts[1]).toMatchObject({ id: 'held', result: expect.any(String) })
    expect(JSON.parse((posts[1] as { result: string }).result).pubkey).toBe(pubkey)
  })

  it('is answered with its own id once the key opens, after one challenge', async () => {
    const t = setup(signIn, undefined)
    await t.frame.handle(signRequest('held'), PEEK)
    expect(t.posts[0]?.reply).toMatchObject({ id: 'held', result: 'auth_url' })

    // A check before the key opens says nothing more.
    await t.frame.check()
    expect(t.posts).toHaveLength(1)

    t.open({ pubkey, secretKey })
    await t.frame.check()
    expect(t.posts).toHaveLength(2)
    const signed = JSON.parse((t.posts[1]?.reply as { result: string }).result)
    expect(t.posts[1]?.reply).toMatchObject({ id: 'held' })
    expect(signed.pubkey).toBe(pubkey)
  })

  it('is refused as signed out if the sign-in ends while it waits', async () => {
    const t = setup(signIn, undefined)
    await t.frame.handle(signRequest('held'), PEEK)
    t.next({ kind: 'signed-out' })
    await t.frame.check()
    expect(t.posts[1]).toEqual({ reply: { id: 'held', error: 'not_signed_in' }, origin: PEEK })
  })

  it('is never signed as another person who signed in and opened their key while it waited', async () => {
    const t = setup(signIn, undefined)
    await t.frame.handle(signRequest('held'), PEEK)
    const other = schnorr.utils.randomPrivateKey()
    const otherPubkey = bytesToHex(schnorr.getPublicKey(other))
    t.next({ kind: 'signed-in', limits: { ...limits, pubkey: otherPubkey } })
    t.open({ pubkey: otherPubkey, secretKey: other })
    await t.frame.check()
    expect(t.posts).toContainEqual({ reply: { id: 'held', error: 'not_signed_in' }, origin: PEEK })
    // Its only result is the first "locked" challenge, never a signature.
    expect(
      t.posts
        .filter((p) => 'id' in p.reply && 'result' in p.reply && p.reply.id === 'held')
        .map((p) => p.reply),
    ).toEqual([expect.objectContaining({ result: 'auth_url' })])
  })
})

describe('another person signs in while the app is open (PEEKS-20)', () => {
  const other = schnorr.utils.randomPrivateKey()
  const otherPubkey = bytesToHex(schnorr.getPublicKey(other))
  const otherSignIn: LimitsAnswer = {
    kind: 'signed-in',
    limits: { ...limits, pubkey: otherPubkey },
  }

  /** The app was answered as the first person; then the second signed in on this browser and opened their key. */
  async function switched() {
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.handle({ id: 'who', method: 'get_public_key' }, PEEK)
    await t.frame.handle(signRequest('before'), PEEK)
    t.next(otherSignIn)
    t.open({ pubkey: otherPubkey, secretKey: other })
    return t
  }

  it('tells the app, unasked and with no id, when a check finds another person signed in', async () => {
    const t = await switched()
    await t.frame.check()
    expect(t.posts.slice(2)).toEqual([{ reply: { error: 'not_signed_in' }, origin: PEEK }])
  })

  it('tells it once per switch, however many checks follow', async () => {
    const t = await switched()
    await t.frame.check()
    t.advance(CHECK_EVERY_MS)
    await t.frame.check()
    expect(t.posts.filter((p) => !('id' in p.reply))).toHaveLength(1)
  })

  it('tells again when the first person signed back in and then the second signed in once more', async () => {
    const t = await switched()
    await t.frame.check() // to the second person: told
    t.next(signIn)
    t.open({ pubkey, secretKey })
    await t.frame.check() // the first person is back
    t.next(otherSignIn)
    t.open({ pubkey: otherPubkey, secretKey: other })
    await t.frame.check() // and away again
    expect(t.posts.filter((p) => !('id' in p.reply) && 'error' in p.reply)).toHaveLength(2)
  })

  it('refuses a signature, an encryption and a decryption as signed out, and signs nothing as the new person', async () => {
    const t = await switched()
    await t.frame.check()
    await t.frame.handle(signRequest('sign'), PEEK)
    await t.frame.handle({ id: 'enc', method: 'nip44_encrypt', params: [pubkey, 'hi'] }, PEEK)
    await t.frame.handle({ id: 'dec', method: 'nip44_decrypt', params: [pubkey, 'x'] }, PEEK)
    // A request naming the new person is refused the same way: the app was never told it is them.
    await t.frame.handle({ id: 'enc2', method: 'nip44_encrypt', params: [otherPubkey, 'hi'] }, PEEK)
    const answers = t.posts.slice(3).map((p) => p.reply)
    expect(answers).toEqual([
      { id: 'sign', error: 'not_signed_in' },
      { id: 'enc', error: 'not_signed_in' },
      { id: 'dec', error: 'not_signed_in' },
      { id: 'enc2', error: 'not_signed_in' },
    ])
  })

  it('refuses even who is signed in, so asking it does not re-open the page as the new person', async () => {
    // @estiva-app/identity asks get_public_key before every encryption: that must not undo the refusal.
    const t = await switched()
    await t.frame.check()
    await t.frame.handle({ id: 'who2', method: 'get_public_key' }, PEEK)
    await t.frame.handle(signRequest('after'), PEEK)
    const reply = (id: string) => t.posts.find((p) => 'id' in p.reply && p.reply.id === id)?.reply
    expect(reply('who2')).toEqual({ id: 'who2', error: 'not_signed_in' })
    expect(reply('after')).toEqual({ id: 'after', error: 'not_signed_in' })
  })

  it('answers the new person on a page that starts over with a new signer', async () => {
    const t = setup(otherSignIn, { pubkey: otherPubkey, secretKey: other })
    await t.frame.handle({ id: 'who', method: 'get_public_key' }, PEEK)
    await t.frame.handle(signRequest('after'), PEEK)
    const [who, signed] = t.posts.map((p) => p.reply)
    expect(who).toEqual({ id: 'who', result: otherPubkey })
    expect(signed && 'result' in signed && JSON.parse(signed.result).pubkey).toBe(otherPubkey)
  })

  it('binds a page whose first request was held to the person it was held for, not to who signed in meanwhile', async () => {
    const t = setup(signIn, undefined)
    await t.frame.handle(signRequest('held'), PEEK) // locked: held for the first person
    t.next(otherSignIn)
    t.open({ pubkey: otherPubkey, secretKey: other })
    await t.frame.check() // the retry finds the second person and refuses it
    await t.frame.handle(signRequest('next'), PEEK)
    expect(t.posts.map((p) => p.reply)).toContainEqual({ id: 'next', error: 'not_signed_in' })
  })

  it('still answers ping after the switch, so the app does not take it for a silent signer', async () => {
    const t = await switched()
    await t.frame.check()
    await t.frame.handle({ id: 'p', method: 'ping' }, PEEK)
    expect(t.posts.at(-1)?.reply).toEqual({ id: 'p', result: 'pong' })
  })

  it('refuses at once, before any check, a request made after the switch was already known', async () => {
    // An app that never asked get_public_key is answered as the person of its first signature.
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.handle(signRequest('first'), PEEK)
    t.next(otherSignIn)
    t.open({ pubkey: otherPubkey, secretKey: other })
    t.advance(CHECK_EVERY_MS) // the next request checks first, and finds the second person
    await t.frame.handle(signRequest('second'), PEEK)
    expect(t.posts.map((p) => p.reply)).toContainEqual({ id: 'second', error: 'not_signed_in' })
    expect(
      t.posts.some((p) => 'id' in p.reply && 'result' in p.reply && p.reply.id === 'second'),
    ).toBe(false)
  })
})

describe('the key’s store does not answer (PEE-107)', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('asks for no tap, and signs once the store answers with the key', async () => {
    const t = setup(signIn, 'no-answer')
    await t.frame.check()
    await t.frame.handle(signRequest(), PEEK)
    await vi.advanceTimersByTimeAsync(3 * READ_AGAIN_MS)
    expect(t.posts).toEqual([])
    t.open({ pubkey, secretKey })
    await vi.advanceTimersByTimeAsync(READ_AGAIN_MS)
    expect(t.posts).toHaveLength(1)
    expect(t.posts[0]?.reply).toMatchObject({ id: 'r1', result: expect.any(String) })
    expect(t.posts[0]?.reply).not.toMatchObject({ result: 'auth_url' })
  })

  it('asks for the tap, once, when the store answers that there is no key', async () => {
    const t = setup(signIn, 'no-answer')
    await t.frame.check()
    await t.frame.handle(signRequest(), PEEK)
    t.open(undefined)
    await vi.advanceTimersByTimeAsync(5 * READ_AGAIN_MS)
    await t.frame.check()
    expect(t.posts.map((p) => p.reply)).toEqual([
      { id: 'r1', result: 'auth_url', error: 'https://id.estiva.app/unlock?app=Peek' },
    ])
  })

  it('answers every held request, in order, after the store was silent for the first', async () => {
    const t = setup(signIn, 'no-answer')
    await t.frame.check()
    for (const id of ['a', 'b', 'c']) await t.frame.handle(signRequest(id), PEEK)
    await vi.advanceTimersByTimeAsync(READ_AGAIN_MS)
    t.open({ pubkey, secretKey })
    await vi.advanceTimersByTimeAsync(READ_AGAIN_MS)
    expect(t.posts.map((p) => p.reply)).toEqual(
      ['a', 'b', 'c'].map((id) => ({ id, result: expect.stringContaining('"sig"') })),
    )
  })

  it('answers a request already waiting on the card, though the store was silent when the card opened the key', async () => {
    const t = setup(signIn, undefined)
    await t.frame.check()
    await t.frame.handle(signRequest(), PEEK)
    t.open('no-answer')
    await t.frame.check()
    t.open({ pubkey, secretKey })
    await vi.advanceTimersByTimeAsync(READ_AGAIN_MS)
    expect(t.posts).toHaveLength(2)
    expect(t.posts[0]?.reply).toMatchObject({ result: 'auth_url' })
    expect(t.posts[1]?.reply).not.toMatchObject({ result: 'auth_url' })
  })

  it('says not even who is signed in until the store answers, so the app counts it as silent', async () => {
    const t = setup(signIn, 'no-answer')
    await t.frame.handle({ id: 'who', method: 'get_public_key' }, PEEK)
    await vi.advanceTimersByTimeAsync(5 * READ_AGAIN_MS)
    expect(t.posts).toEqual([])
    t.open({ pubkey, secretKey })
    await vi.advanceTimersByTimeAsync(READ_AGAIN_MS)
    expect(t.posts.map((p) => p.reply)).toEqual([{ id: 'who', result: pubkey }])
  })

  it('still says at once that a key does not open on devices, and refuses what the app may not sign', async () => {
    const t = setup({ kind: 'signed-in', limits: { ...limits, deviceKeys: false } }, 'no-answer')
    await t.frame.handle({ id: 'who', method: 'get_public_key' }, PEEK)
    await t.frame.handle(signRequest(), PEEK)
    expect(t.posts.map((p) => p.reply)).toMatchObject([
      { id: 'who', result: pubkey },
      { id: 'r1', error: 'not_on_device' },
    ])
  })

  it('drops another person’s key once the store answers, and opens the new person’s with no tap', async () => {
    const other = schnorr.utils.randomPrivateKey()
    const otherPubkey = bytesToHex(schnorr.getPublicKey(other))
    const t = setup({ kind: 'signed-in', limits: { ...limits, pubkey: otherPubkey } }, 'no-answer')
    // With the first person's key gone, the phone's half brings the new person's.
    t.wipe.mockImplementation(async () => t.open({ pubkey: otherPubkey, secretKey: other }))
    await t.frame.check()
    await t.frame.handle(signRequest(), PEEK)
    t.open({ pubkey, secretKey })
    await vi.advanceTimersByTimeAsync(READ_AGAIN_MS)
    expect(t.posts.map((p) => p.reply)).toEqual([
      { id: 'r1', result: expect.stringContaining(`"pubkey":"${otherPubkey}"`) },
    ])
  })

  it.each([
    ['the person signed out', { kind: 'signed-out' } as LimitsAnswer],
    [
      'another person signed in',
      { kind: 'signed-in', limits: { ...limits, pubkey: 'ab'.repeat(32) } } as LimitsAnswer,
    ],
  ])('signs nothing with a key that was still being read when %s', async (_, after) => {
    let give: (key: OpenKey) => void = () => {}
    let slow = false
    let answerNext: LimitsAnswer = signIn
    const replies: (Reply | SignedOutNotice | SignedInNotice)[] = []
    const frame = new SignerFrame({
      fetchLimits: async () => answerNext,
      openKey: async () =>
        slow
          ? new Promise<OpenKey>((resolve) => {
              slow = false
              give = resolve
            })
          : { pubkey, secretKey },
      wipe: async () => {},
      unlockUrl: () => 'https://id.estiva.app/unlock',
      post: (reply) => replies.push(reply),
    })
    await frame.check()
    slow = true
    const asked = frame.handle(signRequest(), PEEK)
    await vi.advanceTimersByTimeAsync(0)
    answerNext = after
    await frame.check()
    give({ pubkey, secretKey })
    await asked
    expect(replies.filter((reply) => 'id' in reply)).toEqual([{ id: 'r1', error: 'not_signed_in' }])
  })

  it('signs once the store answers, though Estiva ID cannot be reached just then', async () => {
    const t = setup(signIn, 'no-answer')
    await t.frame.check()
    await t.frame.handle(signRequest(), PEEK)
    t.next({ kind: 'unknown' })
    t.open({ pubkey, secretKey })
    await vi.advanceTimersByTimeAsync(READ_AGAIN_MS)
    expect(t.posts.map((p) => p.reply)).toEqual([
      { id: 'r1', result: expect.stringContaining('"sig"') },
    ])
  })

  it('still tells the app when the sign-in ends meanwhile', async () => {
    const t = setup(signIn, 'no-answer')
    await t.frame.check()
    await t.frame.handle(signRequest(), PEEK)
    t.next({ kind: 'signed-out' })
    await t.frame.check()
    expect(t.posts.map((p) => p.reply)).toContainEqual({ id: 'r1', error: 'not_signed_in' })
  })

  it('stops reading for a request the app has long given up on', async () => {
    const t = setup(signIn, 'no-answer')
    await t.frame.check()
    await t.frame.handle(signRequest(), PEEK)
    t.advance(KEEP_UNTOLD_MS)
    await vi.advanceTimersByTimeAsync(READ_AGAIN_MS)
    expect(vi.getTimerCount()).toBe(0)
    t.open({ pubkey, secretKey })
    await t.frame.check()
    expect(t.posts).toEqual([])
  })
})

describe('who gets an answer', () => {
  it('answers nothing to an address that is not a registered app', async () => {
    const t = setup(signIn, { pubkey, secretKey })
    await t.frame.handle(signRequest(), 'https://evil.example')
    await t.frame.handle({ id: 'p', method: 'get_public_key' }, 'https://preview.peek.pages.dev')
    expect(t.posts).toEqual([])
  })
})
