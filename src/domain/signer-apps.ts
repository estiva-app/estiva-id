/**
 * Which app is asking the signer on the person's device, and what it may sign
 * (deabcb2d).
 *
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-persons-key-lives-only-on-their-devices-and-a-lost-key-is-replaced-not-restored.md
 *
 * The signer page names an app by the address the browser reports for the page
 * that framed it, never by anything the app says about itself. So an address
 * must lead to one app only: two credentials that registered the same address
 * would leave the signer choosing between two sets of limits, and the wider one
 * could win. Such an address is answered for nobody until one of them drops it.
 *
 * Only a credential with an https address on this service's own domain counts
 * (plain http on a local machine), the same set that may frame the page
 * (`framingOrigins`): a command-line sign-in's loopback address, or a bot that
 * has no web page at all, is never an app the signer answers.
 */
import { config } from '../config.js'
import { query } from '../db/pool.js'
import type { AppPolicy } from './policy.js'

/** One app as the signer page sees it. */
export interface SignerApp extends AppPolicy {
  origin: string
}

export interface SignerApps {
  apps: SignerApp[]
  /** Addresses two or more apps registered: answered for nobody. */
  ambiguous: string[]
}

export interface CredentialRow {
  client_id: string
  name: string
  allowed_kinds: number[]
  nip98_url_prefixes: string[]
  relay_auth_urls: string[]
  status: 'active' | 'disabled'
  redirect_uris: string[]
}

/** The address a redirect URI belongs to, if it is one of this domain's apps. */
export function appOrigin(uri: string, domain: string): string | undefined {
  const local = domain === 'localhost' || domain === '127.0.0.1'
  try {
    const url = new URL(uri)
    const ours = url.hostname === domain || url.hostname.endsWith(`.${domain}`)
    if (ours && (url.protocol === 'https:' || local)) return url.origin
  } catch {
    // Not a URL: not an app.
  }
  return undefined
}

/**
 * Who may show the signer page inside theirs: the active apps' addresses. Read
 * from the redirect allowlist, the one place that says which apps exist, so a
 * loopback address a command-line sign-in registered never qualifies.
 */
export async function framingOrigins(): Promise<string[]> {
  const domain = config().RP_ID
  const result = await query<{ uri: string }>(
    `select distinct uri from app_credentials, unnest(redirect_uris) as uri where status = 'active'`,
  )
  const origins = new Set<string>()
  for (const { uri } of result.rows) {
    const origin = appOrigin(uri, domain)
    if (origin) origins.add(origin)
  }
  return [...origins].sort()
}

/** Pure: the rows a deployment registered, turned into one app per address. */
export function signerAppsFrom(rows: CredentialRow[], domain: string): SignerApps {
  const byOrigin = new Map<string, CredentialRow[]>()
  for (const row of rows) {
    const origins = new Set(
      row.redirect_uris.map((uri) => appOrigin(uri, domain)).filter((o): o is string => !!o),
    )
    for (const origin of origins) byOrigin.set(origin, [...(byOrigin.get(origin) ?? []), row])
  }
  const apps: SignerApp[] = []
  const ambiguous: string[] = []
  for (const [origin, owners] of [...byOrigin].sort(([a], [b]) => a.localeCompare(b))) {
    if (owners.length > 1) {
      ambiguous.push(origin)
      continue
    }
    const row = owners[0] as CredentialRow
    apps.push({
      origin,
      clientId: row.client_id,
      name: row.name,
      allowedKinds: row.allowed_kinds,
      nip98UrlPrefixes: row.nip98_url_prefixes,
      relayAuthUrls: row.relay_auth_urls,
      status: row.status,
    })
  }
  return { apps, ambiguous }
}

/**
 * Every app the signer may answer. Disabled apps are included, so the signer
 * refuses them with `app_disabled` as `/sign` does, rather than staying silent.
 */
export async function loadSignerApps(): Promise<SignerApps> {
  const result = await query<CredentialRow>(
    `select client_id, name, allowed_kinds, nip98_url_prefixes, relay_auth_urls, status, redirect_uris
       from app_credentials`,
  )
  return signerAppsFrom(result.rows, config().RP_ID)
}
