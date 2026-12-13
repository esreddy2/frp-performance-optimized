import { describe, expect, it, vi } from 'vitest'

describe('frpc useResponsive', () => {
  it('returns reactive isMobile boolean driven by matchMedia breakpoint (< 768px)', async () => {
    const listeners = new Map<string, Array<(e: { matches: boolean }) => void>>()
    const queries: string[] = []
    let matches = true

    vi.stubGlobal('matchMedia', (query: string) => {
      queries.push(query)
      return {
        get matches() {
          return matches
        },
        media: query,
        addEventListener: (ev: string, fn: (e: { matches: boolean }) => void) => {
          const list = listeners.get(ev) || []
          list.push(fn)
          listeners.set(ev, list)
        },
        removeEventListener: vi.fn(),
        addListener: vi.fn(),
        removeListener: vi.fn(),
        dispatchEvent: vi.fn(),
      }
    })

    vi.resetModules()
    const mod = await import('../src/composables/useResponsive')
    const { isMobile } = mod.useResponsive()
    expect(queries.some((q) => q.includes('max-width'))).toBe(true)
    expect(isMobile.value).toBe(true)

    matches = false
    for (const fn of listeners.get('change') || []) {
      fn({ matches: false })
    }
    expect(isMobile.value).toBe(false)
  })
})
