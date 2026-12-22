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
