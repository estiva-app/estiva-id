/**
 * Where to send someone after they authenticate.
 *
 * `/authorize` bounces an unauthenticated person here with `?next=`, so this is
 * what completes the OAuth flow (PEEK-90) rather than dumping them on their
 * account page mid-redirect.
 *
 * **Only same-origin paths.** `next` is attacker-influenced, and honouring an
 * absolute URL would make this an open redirect on the origin that holds every
 * custodied key — undoing the redirect-URI allowlisting `/authorize` does. A
 * leading `//` is rejected too: `//evil.test` is protocol-relative and a
 * browser reads it as another host. The address is judged as the browser reads
 * it, not as it is spelled, and handed back whole, so what was judged is what is
 * opened.
 */
export function nextAfterSignIn(search: string, origin: string): string | undefined {
  const next = new URLSearchParams(search).get('next')
  if (!next?.startsWith('/') || next.startsWith('//')) return undefined
  try {
    const url = new URL(next, origin)
    return url.origin === origin ? url.href : undefined
  } catch {
    return undefined
  }
}

/**
 * The query left in the address bar once someone has signed in. `?invite=…` and
 * `?recover=…` go: both are spent, and leaving a bearer token in history and in
 * every screenshot afterwards is careless. The recovery one matters more: it
 * opens an existing account rather than an empty new one. A `?next=` that was
 * not followed goes too. Everything else stays, the Continue card's app and way
 * back among it: a browser whose sign-in has ended signs in at that address
 * first (f3bc9f7b).
 */
export function afterSignIn(search: string): string {
  const kept = new URLSearchParams(search)
  for (const spent of ['invite', 'recover', 'next']) kept.delete(spent)
  const query = kept.toString()
  return query && `?${query}`
}

/**
 * Where the Continue card sends the person once the key is open (PEEKS-6): the
 * app's own page, named by the app in `?return=`. Only an https address on our
 * own domain counts, so the card cannot be used to send anyone elsewhere; any
 * other value (or none) leaves the card's old way out.
 */
export function returnTo(search: string, hostname: string): string | undefined {
  const asked = new URLSearchParams(search).get('return')
  if (!asked) return undefined
  // id.estiva.app -> estiva.app: the apps are its siblings.
  const domain = hostname.split('.').slice(1).join('.')
  if (!domain.includes('.')) return undefined
  try {
    const url = new URL(asked)
    const ours = url.hostname.endsWith(`.${domain}`)
    return url.protocol === 'https:' && ours && !url.username && !url.password
      ? url.href
      : undefined
  } catch {
    return undefined
  }
}
