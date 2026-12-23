/**
 * The apps a sign-out goes through, and who may start one without being asked (LEAFO-12; SPEC §4.4).
 *
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/signing-out-clears-what-every-app-keeps-on-that-computer-what-you-read-and-what-you-typed.md
 */
import { config } from '../config.js'
import { query } from '../db/pool.js'

export interface SignedOutPageRow {
  client_id: string
  redirect_uris: string[]
  signed_out_uri: string | null
}

const parsed = (address: string): URL | undefined => {
  try {
    return new URL(address)
  } catch {
    return undefined
  }
}

/** A developer's app, taken only by a service that runs on the same machine. */
const isLocal = (url: URL) => url.hostname === 'localhost' && config().RP_ID === 'localhost'

/**
 * An app's signed-out page, if the tab may be sent there: https, and on the origin of one of the app's own redirect
 * addresses, so an app names only a page of its own.
 */
export function signedOutPageOf(row: SignedOutPageRow): string | undefined {
  const page = parsed(row.signed_out_uri ?? '')
  if (!page || !(page.protocol === 'https:' || isLocal(page))) return undefined
  return row.redirect_uris.some((uri) => parsed(uri)?.origin === page.origin)
    ? page.toString()
    : undefined
}

/**
 * The pages to go through. `startedBy` is the origin the tab came from: the app there cleared before it left, and
 * keeps the note its own sign-in screen reads on the way back.
 */
export function pagesToClear(rows: SignedOutPageRow[], startedBy?: string): string[] {
  const pages = rows.map(signedOutPageOf).filter((page) => page !== undefined)
  return [...new Set(pages)].filter((page) => new URL(page).origin !== startedBy)
}

export async function loadPagesToClear(startedBy?: string): Promise<string[]> {
  const result = await query<SignedOutPageRow>(
    `select client_id, redirect_uris, signed_out_uri from app_credentials
      where status = 'active' and signed_out_uri is not null
      order by client_id`,
  )
  return pagesToClear(result.rows, startedBy)
}
