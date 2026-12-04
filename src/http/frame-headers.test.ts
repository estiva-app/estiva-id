/**
 * No other site may frame this origin (EST-6). Every response carries
 * `frame-ancestors 'none'` and `X-Frame-Options: DENY` — a JSON refusal and an
 * unknown path included, since the header is set once for all of them.
 */
import { describe, expect, it } from 'vitest'
import { createApp } from './app.js'
import { uiIsBuilt } from './ui.js'

const app = createApp()

function expectNoFraming(response: Response) {
  expect(response.headers.get('content-security-policy')).toBe("frame-ancestors 'none'")
  expect(response.headers.get('x-frame-options')).toBe('DENY')
}

describe('framing headers', () => {
  it('are on a plain route', async () => {
    expectNoFraming(await app.request('/healthz'))
  })

  it('are on a refusal', async () => {
    const response = await app.request('/me')
    expect(response.status).toBe(401)
    expectNoFraming(response)
  })

  it('are on a 404', async () => {
    const response = await app.request('/me/does-not-exist')
    expect(response.status).toBe(404)
    expectNoFraming(response)
  })

  it.runIf(uiIsBuilt())('are on the sign-in page', async () => {
    const response = await app.request('/', { headers: { accept: 'text/html' } })
    expect(response.headers.get('content-type')).toContain('text/html')
    expectNoFraming(response)
  })
})
