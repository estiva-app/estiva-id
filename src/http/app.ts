/**
 * The Hono application: middleware, error handling, and route mounting.
 *
 * Routes are added by later checkpoints; what is fixed here is the envelope
 * every route shares — a request id, a bound logger, and one error shape.
 */
import { randomUUID } from 'node:crypto'
import { Hono } from 'hono'
import { query } from '../db/pool.js'
import { type ServerErrorContext, reportServerError, signedInAs } from '../domain/server-errors.js'
import type { Session } from '../domain/sessions.js'
import { AppError, toErrorBody, unavailable } from '../errors.js'
import { type Logger, logger } from '../logger.js'
import { dropDeviceHalf } from './middleware/device-half.js'
import { sameOriginWrites } from './middleware/same-origin.js'
import { finishSignOut } from './middleware/sign-out-note.js'
import { adminRoutes } from './routes/admin.js'
import { authRoutes } from './routes/auth.js'
import { authorizeRoutes } from './routes/authorize.js'
import { avatarRoutes } from './routes/avatar.js'
import { deviceRoutes } from './routes/device.js'
import { directoryRoutes } from './routes/directory.js'
import { handleRoutes } from './routes/handles.js'
import { inviteRoutes } from './routes/invites.js'
import { logoutRoutes } from './routes/logout.js'
import { nip44Routes } from './routes/nip44.js'
import { profileRoutes } from './routes/profile.js'
import { reportRoutes } from './routes/report.js'
import { signRoutes } from './routes/sign.js'
import { signerRoutes } from './routes/signer.js'
import { testLoginRoutes } from './routes/test-login.js'
import { timingRoutes } from './routes/timing.js'
import { tokenRoutes } from './routes/tokens.js'
import { mountUi, uiIsBuilt } from './ui.js'

export interface AppEnv {
  Variables: {
    requestId: string
    log: Logger
    /** Set by `requireSession`. Absent on unauthenticated routes. */
    session: Session
    /** Who a server error's report names, set by a route that has proven it (PROD-6). */
    reportAs: ServerErrorContext['as']
    /** Set only by the signer page: the origins that may show it in a frame. */
    frameAncestors: string[]
  }
}

/**
 * A wait the pool's limits cut short (EST-7): no free client in time (pg-pool's
 * own message), a statement past `statement_timeout` (SQLSTATE 57014) or a lock
 * past `lock_timeout` (55P03).
 */
export function isDatabaseTimeout(error: unknown): boolean {
  if (!(error instanceof Error)) return false
  const code = (error as { code?: unknown }).code
  return (
    code === '57014' ||
    code === '55P03' ||
    error.message === 'timeout exceeded when trying to connect'
  )
}

export function createApp(): Hono<AppEnv> {
  const app = new Hono<AppEnv>()

  // First: the phone's half of its key copy never reaches anything below.
  app.use('*', dropDeviceHalf)

  app.use('*', async (c, next) => {
    const requestId = c.req.header('x-request-id') ?? randomUUID()
    const log = logger.child({ requestId })
    c.set('requestId', requestId)
    c.set('log', log)
    c.header('x-request-id', requestId)

    const startedAt = performance.now()
    /*
      A request that never ends used to leave no line at all, because the one
      below is written after `next()` (EST-7). So a write says when it starts,
      and any request still open after 10 s says so, with its request id.
    */
    if (c.req.method !== 'GET' && c.req.method !== 'HEAD' && c.req.method !== 'OPTIONS') {
      log.info({ method: c.req.method, path: c.req.path }, 'request started')
    }
    const stillOpen = setTimeout(() => {
      log.warn({ method: c.req.method, path: c.req.path }, 'request still open after 10 s')
    }, 10_000)
    try {
      await next()
    } finally {
      clearTimeout(stillOpen)
    }
    // No other site may show these pages inside a frame (EST-6): sign-in, the
    // account page and the admin pages would otherwise be clickjackable. Apps
    // reach this origin only by top-level navigation (SPEC §4.4), so nothing
    // legitimate frames it. Set after `next()` so error and static responses
    // carry it too; X-Frame-Options for browsers that ignore frame-ancestors.
    // The one exception is the signer page (deabcb2d), which the registered
    // apps on this domain show inside theirs. It draws one button in Safari
    // (`?tap=1`, PEEKS-6): a click on it asks the person's own passkey, so only
    // the registered apps may frame it.
    const ancestors = c.var.frameAncestors as string[] | undefined
    if (ancestors) {
      c.res.headers.set(
        'Content-Security-Policy',
        `frame-ancestors 'self' ${ancestors.join(' ')}`.trim(),
      )
      c.res.headers.delete('X-Frame-Options')
    } else {
      c.res.headers.set('Content-Security-Policy', "frame-ancestors 'none'")
      c.res.headers.set('X-Frame-Options', 'DENY')
    }
    log.info(
      {
        method: c.req.method,
        path: c.req.path,
        status: c.res.status,
        durationMs: Math.round(performance.now() - startedAt),
      },
      'request',
    )
  })

  // Liveness: the process is up. Never touches the database, so a Postgres
  // outage does not get the container restarted.
  // After the request id, so a refused write is logged like any other answer.
  app.use('*', sameOriginWrites)
  // Before the sign-out note is read: this one is asked at the company's address
  // too, where no sign-out can finish, so the note stays for Estiva ID's own pages.
  app.route('/', handleRoutes())
  app.use('*', finishSignOut)

  app.get('/healthz', (c) => c.json({ status: 'ok' }))

  // Readiness: the process can actually serve. A DB round-trip, because every
  // meaningful route needs one.
  app.get('/readyz', async (c) => {
    try {
      await query('select 1')
      return c.json({ status: 'ok', database: 'ok' })
    } catch (error) {
      c.get('log').error({ err: error }, 'readiness check failed')
      return c.json({ status: 'degraded', database: 'unreachable' }, 503)
    }
  })

  // The commit this server and its account UI are built from (the image's
  // RELEASE), so a check after a deploy (`/land`, the smoke test) knows the
  // new build is serving. Never cached, Cloudflare included.
  app.get('/version.json', (c) => {
    c.header('Cache-Control', 'no-store')
    return c.json({ app: 'estiva-id', commit: process.env.RELEASE || 'unknown' })
  })

  app.route('/', authRoutes())
  app.route('/', authorizeRoutes())
  app.route('/', logoutRoutes())
  app.route('/', inviteRoutes())
  app.route('/', tokenRoutes())
  app.route('/', deviceRoutes())
  app.route('/', testLoginRoutes())
  app.route('/', signRoutes())
  app.route('/', reportRoutes())
  app.route('/', timingRoutes())
  app.route('/', signerRoutes())
  app.route('/', nip44Routes())
  app.route('/', profileRoutes())
  app.route('/', avatarRoutes())
  app.route('/', adminRoutes())
  app.route('/', directoryRoutes())

  // After the API routes, so the UI's catch-all can never shadow one, and only
  // when a build is present — see ui.ts.
  if (uiIsBuilt()) mountUi(app)

  app.notFound((c) =>
    c.json(
      toErrorBody(new AppError('not_found', `No route for ${c.req.method} ${c.req.path}`)),
      404,
    ),
  )

  app.onError((error, c) => {
    // The pool's own limits (EST-7) say "busy, try again", not "broken": a 503
    // the apps' signer retries quietly, rather than a 500 it reads as a refusal.
    if (isDatabaseTimeout(error)) {
      c.get('log')?.warn({ err: error }, 'database timeout')
      return c.json(toErrorBody(unavailable('Estiva ID is busy; try again')), 503)
    }
    if (error instanceof AppError) {
      // Expected refusals are information, not incidents — log at warn so the
      // signal from a real fault is not buried by policy denials.
      c.get('log')?.warn({ code: error.code, detail: error.detail }, error.message)
      return c.json(toErrorBody(error), error.status as 400)
    }
    c.get('log')?.error({ err: error }, 'unhandled error')
    // Not awaited: the caller's answer never waits on Sentry.
    const session = c.get('session')
    void reportServerError(
      error,
      {
        how: 'error',
        route: `${c.req.method} ${c.req.routePath}`,
        as:
          c.get('reportAs') ??
          (session ? () => signedInAs(session.userId, session.delegate !== undefined) : undefined),
      },
      c.get('log') ?? logger,
    )
    return c.json(toErrorBody(new AppError('internal', 'Internal server error')), 500)
  })

  return app
}
