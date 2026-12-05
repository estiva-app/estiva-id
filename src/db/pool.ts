/**
 * Postgres access.
 *
 * Deliberately a thin wrapper over `pg` rather than an ORM: the schema is small,
 * the queries are explicit, and this service has to be readable by someone
 * auditing what happens to key material.
 */
import pg from 'pg'
import { config } from '../config.js'

const { Pool } = pg

let pool: pg.Pool | undefined

export function getPool(): pg.Pool {
  pool ??= new Pool({
    connectionString: config().DATABASE_URL,
    max: 10,
    idleTimeoutMillis: 30_000,
    /*
      Nothing waits forever (EST-7). Without these, a pool with every client
      busy, or a statement stuck behind a lock, held a person's /sign open for
      minutes with no error anywhere. A normal request takes well under 200 ms;
      the admin audit reads over ~4M rows take ~2 s (5 Dec 2026), so the
      statement limit is generous: it frees a stuck client, while /sign's own
      10 s deadline is what a person waits on. It bounds lock waits too, so no
      separate lock_timeout cuts an offboarding short halfway.
      Migrations lift the limit for their own transaction.
    */
    connectionTimeoutMillis: 5_000,
    statement_timeout: 30_000,
  })
  return pool
}

export async function query<Row extends pg.QueryResultRow = pg.QueryResultRow>(
  text: string,
  params: readonly unknown[] = [],
): Promise<pg.QueryResult<Row>> {
  return getPool().query<Row>(text, params as unknown[])
}

/** First row, or undefined. Reads better than `result.rows[0]` at call sites. */
export async function queryOne<Row extends pg.QueryResultRow = pg.QueryResultRow>(
  text: string,
  params: readonly unknown[] = [],
): Promise<Row | undefined> {
  const result = await query<Row>(text, params)
  return result.rows[0]
}

export async function withTransaction<T>(fn: (client: pg.PoolClient) => Promise<T>): Promise<T> {
  const client = await getPool().connect()
  try {
    await client.query('BEGIN')
    const result = await fn(client)
    await client.query('COMMIT')
    return result
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }
}

export async function closePool(): Promise<void> {
  await pool?.end()
  pool = undefined
}
