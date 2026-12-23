/**
 * A browser tab, as far as a sign-out needs one: it runs our pages' script, follows where it goes, and records the
 * addresses it showed. Time is the test's fake clock. The real browsers' part (whose storage a page reaches, what
 * they send as the referrer) is checked against production.
 */
import { signOutNextPage } from '../http/sign-out-pages.js'

/** What an address does: how long it takes to answer when asked first and when opened; `null` never answers. */
export interface FakePage {
  body: string
  status?: number
  askMs?: number | null
  openMs?: number | null
}

export const appPage = (over: Partial<FakePage> = {}): FakePage => ({
  body: '<!doctype html><meta name="signed-out-page" content="1">',
  ...over,
})

const after = <T>(ms: number | null | undefined, value: () => T, signal?: AbortSignal) =>
  new Promise<T>((resolve, reject) => {
    signal?.addEventListener('abort', () => reject(new Error('aborted')))
    if (ms !== null) setTimeout(() => resolve(value()), ms ?? 100)
  })

export class FakeTab {
  readonly shown: string[] = []
  readonly told: string[] = []
  endedAt: number | undefined
  private readonly storage = new Map<string, string>()
  private page = 0
  private going = 0

  constructor(private readonly web: Record<string, FakePage>) {}

  /** Show one of our pages and run its script. */
  open(html: string): void {
    const page = ++this.page
    const script = html.slice(html.indexOf('<script>') + 8, html.lastIndexOf('</script>'))
    const scope = {
      sessionStorage: {
        getItem: (key: string) => this.storage.get(key) ?? null,
        setItem: (key: string, value: string) => void this.storage.set(key, value),
        removeItem: (key: string) => void this.storage.delete(key),
      },
      location: { replace: (to: string) => this.go(to) },
      document: { body: { textContent: '' } },
      // A page that is gone runs nothing.
      setTimeout: (run: () => void, ms: number) =>
        setTimeout(() => {
          if (this.page === page) run()
        }, ms),
      BroadcastChannel: class {
        constructor(readonly name: string) {}
        postMessage = (message: string) => void told.push(`${this.name}: ${message}`)
        close() {}
      },
      DOMParser: class {
        parseFromString = (text: string) => ({
          querySelector: () => (text.includes('<meta name="signed-out-page"') ? {} : null),
        })
      },
      fetch: (to: string, { signal }: { signal: AbortSignal }) => {
        const found = this.web[to]
        if (!found) return Promise.reject(new Error('no such address'))
        const status = found.status ?? 200
        return after(
          found.askMs,
          () => ({ ok: status < 400, text: async () => found.body }),
          signal,
        )
      },
    }
    const told = this.told
    new Function(...Object.keys(scope), script)(...Object.values(scope))
  }

  /** The newest navigation wins, and the page before stays until the next one answers. */
  private go(to: string): void {
    const going = ++this.going
    const app = this.web[to]
    void after(app ? app.openMs : 0, () => {
      if (going !== this.going) return
      this.page++
      this.shown.push(to)
      if (!app) this.endedAt = Date.now()
      // An app's page clears, then sends the tab back.
      else setTimeout(() => this.open(signOutNextPage()), 100)
    })
  }
}
