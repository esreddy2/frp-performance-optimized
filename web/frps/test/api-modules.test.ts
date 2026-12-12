import { describe, expect, it, vi } from 'vitest'
import { getClientV2, getClientsV2 } from '../src/api/client'
import {
  clearOfflineProxies,
  getProxiesV2,
  getProxyByNameV2,
  getProxyTraffic,
  toLegacyProxyStats,
} from '../src/api/proxy'
import { getServerInfo } from '../src/api/server'
import type { ProxyV2Info, ProxyV2Spec } from '../src/types/proxy'

const mockV2Fetch = (data: unknown) => {
  const fetchMock = vi.fn().mockResolvedValue({
    ok: true,
    status: 200,
    statusText: 'OK',
    json: async () => ({ code: 200, msg: 'ok', data }),
  })
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

describe('frps client and server api modules', () => {
  it('getClientsV2 omits status=all and empty optional search params while keeping user', async () => {
    const fetchMock = mockV2Fetch({ total: 0, page: 1, pageSize: 10, items: [] })

    await getClientsV2()
    expect(fetchMock).toHaveBeenLastCalledWith(
      '../api/v2/clients',
      expect.objectContaining({ method: 'GET' }),
    )

    await getClientsV2({
      page: 2,
      pageSize: 20,
      status: 'all',
      q: '',
      user: 'alice',
      clientID: '',
      runID: '',
    })
    expect(fetchMock).toHaveBeenLastCalledWith(
      '../api/v2/clients?page=2&pageSize=20&user=alice',
      expect.objectContaining({ method: 'GET' }),
    )

    await getClientsV2({
      status: 'online',
      q: 'edge',
      clientID: 'c1',
      runID: 'r1',
    })
    expect(fetchMock).toHaveBeenLastCalledWith(
      '../api/v2/clients?status=online&q=edge&clientID=c1&runID=r1',
      expect.objectContaining({ method: 'GET' }),
    )
  })

  it('getClientV2 URL-encodes client keys and getServerInfo calls system info endpoint', async () => {
    const fetchMock = mockV2Fetch({ key: 'user/a@b' })

    await getClientV2('user/a@b')
    expect(fetchMock).toHaveBeenLastCalledWith(
      '../api/v2/clients/user%2Fa%40b',
      expect.objectContaining({ method: 'GET' }),
    )

    await getServerInfo()
    expect(fetchMock).toHaveBeenLastCalledWith(
      '../api/v2/system/info',
      expect.objectContaining({ method: 'GET' }),
    )
  })
})

describe('frps proxy api module', () => {
  const specs: Array<{ type: ProxyV2Spec['type']; spec: ProxyV2Spec }> = [
    { type: 'tcp', spec: { type: 'tcp', tcp: { remotePort: 6000 } } },
    { type: 'udp', spec: { type: 'udp', udp: { remotePort: 6001 } } },
    {
      type: 'http',
      spec: {
        type: 'http',
        http: { customDomains: ['example.com'], locations: ['/api'] },
      },
    },
    {
      type: 'https',
      spec: { type: 'https', https: { customDomains: ['tls.example.com'] } },
    },
    {
      type: 'tcpmux',
      spec: {
        type: 'tcpmux',
        tcpmux: { multiplexer: 'httpconnect', routeByHTTPUser: 'u1' },
      },
    },
    { type: 'stcp', spec: { type: 'stcp', stcp: {} } },
    { type: 'sudp', spec: { type: 'sudp', sudp: {} } },
    { type: 'xtcp', spec: { type: 'xtcp', xtcp: {} } },
  ]

  it.each(specs)(
    'toLegacyProxyStats converts $type online and offline specs',
    ({ type, spec }) => {
      const online: ProxyV2Info = {
        name: `p-${type}`,
        user: 'u1',
        clientID: 'c1',
        spec,
        status: {
          phase: 'online',
          todayTrafficIn: 100,
          todayTrafficOut: 200,
          curConns: 3,
          lastStartAt: 1700000000,
          lastCloseAt: 1700000100,
        },
      }
      const converted = toLegacyProxyStats(online)
      expect(converted).toMatchObject({
        name: `p-${type}`,
        type,
        user: 'u1',
        clientID: 'c1',
        todayTrafficIn: 100,
        todayTrafficOut: 200,
        curConns: 3,
        status: 'online',
      })
      expect(converted.conf).not.toBeNull()
      expect(converted.lastStartTime).not.toBe('')
      expect(converted.lastCloseTime).not.toBe('')

      const offline: ProxyV2Info = {
        ...online,
        status: {
          phase: 'offline',
          todayTrafficIn: 0,
          todayTrafficOut: 0,
          curConns: 0,
        },
      }
      expect(toLegacyProxyStats(offline).conf).toBeNull()
    },
  )

  it('toLegacyProxyStats throws on unsupported proxy spec type', () => {
    const invalid = {
      name: 'bad',
      user: '',
      clientID: '',
      spec: { type: 'unknown' },
      status: {
        phase: 'online',
        todayTrafficIn: 0,
        todayTrafficOut: 0,
        curConns: 0,
      },
    } as unknown as ProxyV2Info

    expect(() => toLegacyProxyStats(invalid)).toThrow('Unsupported proxy spec')
  })

  it('getProxiesV2, getProxyByNameV2, getProxyTraffic, and clearOfflineProxies serialize endpoints cleanly', async () => {
    const v2Proxy: ProxyV2Info = {
      name: 'web/1',
      user: 'u',
      clientID: 'c',
      spec: { type: 'tcp', tcp: { remotePort: 8080 } },
      status: {
        phase: 'online',
        todayTrafficIn: 10,
        todayTrafficOut: 20,
        curConns: 1,
      },
    }

    const fetchMock = mockV2Fetch({
      total: 1,
      page: 1,
      pageSize: 10,
      items: [v2Proxy],
    })

    const page = await getProxiesV2({
      status: 'all',
      type: 'tcp',
      q: 'web',
      user: 'u',
      clientID: 'c',
    })
    expect(fetchMock).toHaveBeenLastCalledWith(
      '../api/v2/proxies?q=web&type=tcp&user=u&clientID=c',
      expect.objectContaining({ method: 'GET' }),
    )
    expect(page.items[0].conf).toEqual({ remotePort: 8080 })

    fetchMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ code: 200, msg: 'ok', data: v2Proxy }),
    })
    const single = await getProxyByNameV2('web/1')
    expect(fetchMock).toHaveBeenLastCalledWith(
      '../api/v2/proxies/web%2F1',
      expect.objectContaining({ method: 'GET' }),
    )
    expect(single.name).toBe('web/1')

    fetchMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        code: 200,
        msg: 'ok',
        data: { name: 'web/1', unit: 'bytes', granularity: 'day', history: [] },
      }),
    })
    await getProxyTraffic('web/1')
    expect(fetchMock).toHaveBeenLastCalledWith(
      '../api/v2/proxies/web%2F1/traffic',
      expect.objectContaining({ method: 'GET' }),
    )

    fetchMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        code: 200,
        msg: 'ok',
        data: { type: 'offline_proxies', cleared: 2, total: 2 },
      }),
    })
    await clearOfflineProxies()
    expect(fetchMock).toHaveBeenLastCalledWith(
      '../api/v2/system/prune?type=offline_proxies',
      expect.objectContaining({ method: 'POST' }),
    )
  })
})
