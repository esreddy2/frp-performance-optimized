import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'

const apiMocks = vi.hoisted(() => ({
  getStatus: vi.fn(),
  listStoreProxies: vi.fn(),
  getStoreProxy: vi.fn(),
  createStoreProxy: vi.fn(),
  updateStoreProxy: vi.fn(),
  deleteStoreProxy: vi.fn(),
  listStoreVisitors: vi.fn(),
  createStoreVisitor: vi.fn(),
  updateStoreVisitor: vi.fn(),
  deleteStoreVisitor: vi.fn(),
  getConfig: vi.fn(),
  putConfig: vi.fn(),
  reloadConfig: vi.fn(),
  warning: vi.fn(),
}))

vi.mock('../src/api/frpc', () => ({
  getStatus: apiMocks.getStatus,
  listStoreProxies: apiMocks.listStoreProxies,
  getStoreProxy: apiMocks.getStoreProxy,
  createStoreProxy: apiMocks.createStoreProxy,
  updateStoreProxy: apiMocks.updateStoreProxy,
  deleteStoreProxy: apiMocks.deleteStoreProxy,
  listStoreVisitors: apiMocks.listStoreVisitors,
  createStoreVisitor: apiMocks.createStoreVisitor,
  updateStoreVisitor: apiMocks.updateStoreVisitor,
  deleteStoreVisitor: apiMocks.deleteStoreVisitor,
  getConfig: apiMocks.getConfig,
  putConfig: apiMocks.putConfig,
  reloadConfig: apiMocks.reloadConfig,
}))

vi.mock('element-plus', () => ({
  ElMessage: {
    warning: apiMocks.warning,
  },
}))

import { useProxyStore } from '../src/stores/proxy'
import { useVisitorStore } from '../src/stores/visitor'
import { useClientStore } from '../src/stores/client'
import router from '../src/router'

describe('frpc Pinia stores', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    Object.values(apiMocks).forEach((fn) => fn.mockReset())
  })

  it('useProxyStore flattens status response and tracks error/loading state', async () => {
    const store = useProxyStore()
    apiMocks.getStatus.mockResolvedValueOnce({
      tcp: [
        {
          name: 'ssh',
          type: 'tcp',
          status: 'running',
          err: '',
          local_addr: '127.0.0.1:22',
          remote_addr: ':6000',
          plugin: '',
        },
      ],
      http: [
        {
          name: 'web',
          type: 'http',
          status: 'waiting',
          err: '',
          local_addr: '127.0.0.1:80',
          remote_addr: 'example.com:80',
          plugin: '',
        },
      ],
    })

    await store.fetchStatus()
    expect(store.proxies).toHaveLength(2)
    expect(store.proxies.map((p) => p.name)).toEqual(['ssh', 'web'])
    expect(store.loading).toBe(false)
    expect(store.error).toBeNull()

    apiMocks.getStatus.mockRejectedValueOnce(new Error('HTTP 500'))
    await expect(store.fetchStatus()).rejects.toThrow('HTTP 500')
    expect(store.error).toBe('HTTP 500')
    expect(store.loading).toBe(false)
  })

  it('useProxyStore checks store enablement, caches check, and handles 404 vs non-404 errors', async () => {
    const store = useProxyStore()

    apiMocks.listStoreProxies.mockRejectedValueOnce({ status: 404 })
    await expect(store.checkStoreEnabled()).resolves.toBe(false)
    expect(store.storeChecked).toBe(true)
    expect(store.storeEnabled).toBe(false)

    // Subsequent checkStoreEnabled uses cached value without API call
    await expect(store.checkStoreEnabled()).resolves.toBe(false)
    expect(apiMocks.listStoreProxies).toHaveBeenCalledTimes(1)

    // Non-404 error keeps storeEnabled at its prior value and marks storeChecked=true
    const store2 = useProxyStore()
    store2.storeEnabled = true
    apiMocks.listStoreProxies.mockRejectedValueOnce({ status: 500 })
    await store2.fetchStoreProxies()
    expect(store2.storeEnabled).toBe(true)
    expect(store2.storeChecked).toBe(true)
  })

  it('useProxyStore CRUD and toggleProxy update definitions and refresh state', async () => {
    const store = useProxyStore()
    const def = { name: 'ssh', type: 'tcp' as const, tcp: { localPort: 22 } }

    apiMocks.createStoreProxy.mockResolvedValueOnce(def)
    apiMocks.listStoreProxies.mockResolvedValueOnce({ proxies: [def] })
    await store.createProxy(def)
    expect(apiMocks.createStoreProxy).toHaveBeenCalledWith(def)
    expect(store.storeProxies).toEqual([def])

    apiMocks.updateStoreProxy.mockResolvedValueOnce(def)
    apiMocks.listStoreProxies.mockResolvedValueOnce({ proxies: [def] })
    await store.updateProxy('ssh', def)
    expect(apiMocks.updateStoreProxy).toHaveBeenCalledWith('ssh', def)

    apiMocks.getStoreProxy.mockResolvedValueOnce({
      name: 'ssh',
      type: 'tcp',
      tcp: { localPort: 22, enabled: true },
    })
    apiMocks.updateStoreProxy.mockResolvedValueOnce({})
    apiMocks.getStatus.mockResolvedValueOnce({ tcp: [] })
    apiMocks.listStoreProxies.mockResolvedValueOnce({ proxies: [] })
    await store.toggleProxy('ssh', false)
    expect(apiMocks.updateStoreProxy).toHaveBeenLastCalledWith('ssh', {
      name: 'ssh',
      type: 'tcp',
      tcp: { localPort: 22, enabled: false },
    })

    apiMocks.deleteStoreProxy.mockResolvedValueOnce({})
    apiMocks.listStoreProxies.mockResolvedValueOnce({ proxies: [] })
    await store.deleteProxy('ssh')
    expect(apiMocks.deleteStoreProxy).toHaveBeenCalledWith('ssh')
  })

  it('storeProxyWithStatus merges runtime status, handles disabled, port 0, and plugin fallback', () => {
    const store = useProxyStore()
    store.proxies = [
      {
        name: 'disabled-with-runtime',
        type: 'tcp',
        status: 'running',
        err: '',
        local_addr: '10.0.0.1:22',
        remote_addr: ':6022',
        plugin: '',
      },
      {
        name: 'active-plugin',
        type: 'http',
        status: 'running',
        err: 'warn',
        local_addr: '',
        remote_addr: 'app.example.com:80',
        plugin: 'static_file',
      },
    ]

    expect(
      store.storeProxyWithStatus({
        name: 'disabled-with-runtime',
        type: 'tcp',
        tcp: { enabled: false, localPort: 22, remotePort: 6022 },
      }),
    ).toMatchObject({
      status: 'disabled',
      local_addr: '10.0.0.1:22',
      remote_addr: ':6022',
      source: 'store',
    })

    expect(
      store.storeProxyWithStatus({
        name: 'zero-port',
        type: 'tcp',
        tcp: { localPort: 0, remotePort: 0 },
      }),
    ).toEqual({
      name: 'zero-port',
      type: 'tcp',
      status: 'waiting',
      err: '',
      local_addr: '127.0.0.1:0',
      remote_addr: ':0',
      plugin: '',
      source: 'store',
    })

    expect(
      store.storeProxyWithStatus({
        name: 'active-plugin',
        type: 'http',
        http: { plugin: { type: 'http2https' } },
      }),
    ).toMatchObject({
      status: 'running',
      err: 'warn',
      plugin: 'static_file',
      source: 'store',
    })
  })

  it('useVisitorStore and useClientStore manage fetch, save, reload, and 404 store detection', async () => {
    const visitorStore = useVisitorStore()
    const vDef = {
      name: 'v1',
      type: 'stcp' as const,
      stcp: { bindPort: 6000 },
    }

    apiMocks.listStoreVisitors.mockRejectedValueOnce({ status: 404 })
    await expect(visitorStore.checkStoreEnabled()).resolves.toBe(false)
    expect(visitorStore.storeChecked).toBe(true)

    apiMocks.createStoreVisitor.mockResolvedValueOnce(vDef)
    apiMocks.listStoreVisitors.mockResolvedValueOnce({ visitors: [vDef] })
    await visitorStore.createVisitor(vDef)
    expect(visitorStore.storeEnabled).toBe(true)
    expect(visitorStore.storeVisitors).toEqual([vDef])

    apiMocks.updateStoreVisitor.mockResolvedValueOnce(vDef)
    apiMocks.listStoreVisitors.mockResolvedValueOnce({ visitors: [vDef] })
    await visitorStore.updateVisitor('v1', vDef)
    expect(apiMocks.updateStoreVisitor).toHaveBeenCalledWith('v1', vDef)

    apiMocks.deleteStoreVisitor.mockResolvedValueOnce({})
    apiMocks.listStoreVisitors.mockResolvedValueOnce({ visitors: [] })
    await visitorStore.deleteVisitor('v1')
    expect(visitorStore.storeVisitors).toEqual([])

    const clientStore = useClientStore()
    apiMocks.getConfig.mockResolvedValueOnce('serverPort = 7000')
    await clientStore.fetchConfig()
    expect(clientStore.config).toBe('serverPort = 7000')
    expect(clientStore.loading).toBe(false)

    apiMocks.putConfig.mockResolvedValueOnce(undefined)
    await clientStore.saveConfig('serverPort = 7001')
    expect(clientStore.config).toBe('serverPort = 7001')

    apiMocks.reloadConfig.mockResolvedValueOnce(undefined)
    await clientStore.reload()
    expect(apiMocks.reloadConfig).toHaveBeenCalledTimes(1)
  })
})

describe('frpc router requiresStore guard', () => {
  beforeEach(async () => {
    setActivePinia(createPinia())
    Object.values(apiMocks).forEach((fn) => fn.mockReset())
    await router.push('/proxies')
  })

  it('skips store check for non-store routes', async () => {
    await router.push('/config')
    expect(router.currentRoute.value.name).toBe('ClientConfigure')
    expect(apiMocks.listStoreProxies).not.toHaveBeenCalled()
  })

  it('allows requiresStore routes when store is enabled', async () => {
    apiMocks.listStoreProxies.mockResolvedValueOnce({ proxies: [] })
    await router.push('/proxies/create')
    expect(router.currentRoute.value.name).toBe('ProxyCreate')
    expect(apiMocks.warning).not.toHaveBeenCalled()
  })

  it('redirects to ProxyList and warns when store is disabled', async () => {
    apiMocks.listStoreProxies.mockRejectedValueOnce({ status: 404 })
    await router.push('/visitors/create')
    expect(router.currentRoute.value.name).toBe('ProxyList')
    expect(apiMocks.warning).toHaveBeenCalledWith(
      'Store is disabled. Enable Store in frpc config to create or edit store entries.',
    )
  })
})
