/**
 * A `/sign` that cannot finish answers 503 `unavailable` at its deadline
 * (EST-7), instead of holding the caller open for minutes as the tunnel saw on
 * 20 Nov. The stall is simulated where a real one would sit: the first await of
 * the route, which reads Postgres in production, never resolves.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const stall = vi.hoisted(() => vi.fn(() => new Promise<never>(() => {})))

vi.mock('../../domain/jwt.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../domain/jwt.js')>()),
  verifyToken: stall,
}))

const { createApp } = await import('../app.js')

/** Under the apps' own 15 s wait, so they hear the 503 rather than give up first. */
const SIGN_DEADLINE_MS = 10_000

describe('POST /sign that cannot finish', () => {
  beforeEach(() => vi.useFakeTimers())
  afterEach(() => vi.useRealTimers())

  it('answers 503 unavailable at its deadline, and not before', async () => {
    const app = createApp()
    let answered: Response | undefined
    void Promise.resolve(
      app.request('/sign', {
        method: 'POST',
        headers: { authorization: 'Bearer anything', 'content-type': 'application/json' },
        body: JSON.stringify({ event: { kind: 1, created_at: 1, tags: [], content: '' } }),
      }),
    ).then((response: Response) => {
      answered = response
    })

    await vi.advanceTimersByTimeAsync(SIGN_DEADLINE_MS - 1)
    expect(answered).toBeUndefined()

    await vi.advanceTimersByTimeAsync(1)
    expect(answered?.status).toBe(503)
    const body = (await answered?.json()) as { error: { code: string } }
    expect(body.error.code).toBe('unavailable')
  })
})

describe('POST /sign when the database pool gives up', () => {
  it.each([
    ['no free client in time', Object.assign(new Error('timeout exceeded when trying to connect'))],
    [
      'a statement past its timeout',
      Object.assign(new Error('canceling statement due to statement timeout'), { code: '57014' }),
    ],
    [
      'a lock past its timeout',
      Object.assign(new Error('canceling statement due to lock timeout'), { code: '55P03' }),
    ],
  ])('answers 503 unavailable, which the apps retry, for %s', async (_, failure) => {
    stall.mockRejectedValueOnce(failure)
    const response = await createApp().request('/sign', {
      method: 'POST',
      headers: { authorization: 'Bearer anything', 'content-type': 'application/json' },
      body: JSON.stringify({ event: { kind: 1, created_at: 1, tags: [], content: '' } }),
    })
    expect(response.status).toBe(503)
    const body = (await response.json()) as { error: { code: string } }
    expect(body.error.code).toBe('unavailable')
  })
})
