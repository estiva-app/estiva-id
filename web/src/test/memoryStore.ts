/** A page's IndexedDB for tests: a store that keeps what it is given, until the quit replaces it. */
export function memoryStore() {
  const data = new Map<string, unknown>()
  const request = (result: () => unknown) => {
    const r: { result?: unknown; onsuccess?: () => void } = {}
    queueMicrotask(() => {
      r.result = result()
      r.onsuccess?.()
    })
    return r
  }
  return {
    data,
    open: () => {
      const opening: { result?: unknown; onsuccess?: () => void } = {}
      queueMicrotask(() => {
        opening.result = {
          transaction: () => {
            const tx: { objectStore: () => unknown; oncomplete?: () => void } = {
              objectStore: () => ({
                get: (key: string) => request(() => data.get(key)),
                put: (value: unknown, key: string) => request(() => data.set(key, value)),
                delete: (key: string) => request(() => data.delete(key)),
              }),
            }
            queueMicrotask(() => queueMicrotask(() => queueMicrotask(() => tx.oncomplete?.())))
            return tx
          },
          close: () => {},
        }
        opening.onsuccess?.()
      })
      return opening
    },
  }
}
