import { describe, expect, it, vi } from 'vitest'
import router from '../src/router'

describe('frps router and useResponsive', () => {
  it('defines expected hash routes and scrollBehavior', async () => {
    const routes = router.getRoutes()
    const paths = routes.map((r) => r.path)
    expect(paths).toContain('/')
    expect(paths).toContain('/clients')
    expect(paths).toContain('/clients/:key')
    expect(paths).toContain('/proxies/:type?')
    expect(paths).toContain('/proxy/:name')

    expect(router.resolve('/').name).toBe('ServerOverview')
    expect(router.resolve('/clients/c1').name).toBe('ClientDetail')
    expect(router.resolve('/proxies/tcp').name).toBe('Proxies')
    expect(router.resolve('/proxy/web').name).toBe('ProxyDetail')

    const scroll = router.options.scrollBehavior?.(
      router.resolve('/'),
      router.resolve('/clients'),
      null,
    )
    expect(scroll).toEqual({ top: 0 })
  })

  it('useResponsive computes isMobile from matchMedia breakpoint (< 768px)', async () => {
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
