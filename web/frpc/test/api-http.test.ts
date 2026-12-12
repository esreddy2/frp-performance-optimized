import { describe, expect, it, vi } from 'vitest'
import { http } from '../src/api/http'
import {
  createStoreProxy,
  createStoreVisitor,
  deleteStoreProxy,
  deleteStoreVisitor,
  getConfig,
  getProxyConfig,
  getStatus,
  getStoreProxy,
  getStoreVisitor,
  getVisitorConfig,
  listStoreProxies,
  listStoreVisitors,
  putConfig,
  reloadConfig,
  updateStoreProxy,
  updateStoreVisitor,
} from '../src/api/frpc'

const makeResponse = ({
  ok = true,
  status = 200,
  statusText = 'OK',
  contentType = 'application/json',
  json = async () => ({}),
  text = async () => '',
}: {
  ok?: boolean
  status?: number
  statusText?: string
  contentType?: string | null
  json?: () => Promise<unknown>
  text?: () => Promise<string>
} = {}) => ({
  ok,
  status,
  statusText,
  headers: {
    get: (name: string) =>
      name.toLowerCase() === 'content-type' ? contentType : null,
  },
  json,
  text,
})

describe('frpc http client', () => {
  it('sends GET with credentials include and parses JSON responses', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      makeResponse({
        json: async () => ({ tcp: [] }),
      }),
    )
    vi.stubGlobal('fetch', fetchMock)

    const result = await http.get<{ tcp: unknown[] }>('/api/status')

    expect(result).toEqual({ tcp: [] })
    expect(fetchMock).toHaveBeenCalledWith('/api/status', {
      credentials: 'include',
      method: 'GET',
    })
  })

  it('returns text when content-type is not application/json', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      makeResponse({
        contentType: 'text/plain; charset=utf-8',
        text: async () => 'serverAddr = "127.0.0.1"',
      }),
    )
    vi.stubGlobal('fetch', fetchMock)

    const result = await http.get<string>('/api/config')

    expect(result).toBe('serverAddr = "127.0.0.1"')
  })

  it('returns empty object on 204 No Content without parsing body', async () => {
    const json = vi.fn()
    const text = vi.fn()
    const fetchMock = vi.fn().mockResolvedValue(
      makeResponse({
        status: 204,
        statusText: 'No Content',
        json,
        text,
      }),
    )
    vi.stubGlobal('fetch', fetchMock)

    const result = await http.delete('/api/store/proxies/demo')

    expect(result).toEqual({})
    expect(json).not.toHaveBeenCalled()
    expect(text).not.toHaveBeenCalled()
  })

  it('throws HTTPError with status and statusText on non-ok response', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      makeResponse({
        ok: false,
        status: 404,
        statusText: 'Not Found',
      }),
    )
    vi.stubGlobal('fetch', fetchMock)

    await expect(http.get('/api/missing')).rejects.toMatchObject({
      message: 'HTTP 404',
      status: 404,
      statusText: 'Not Found',
    })
  })

  it('serializes JSON objects for post and put while preserving custom Content-Type', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse({ status: 204 }))
    vi.stubGlobal('fetch', fetchMock)

    await http.post('/api/items', { name: 'ssh' })
    expect(fetchMock).toHaveBeenLastCalledWith('/api/items', {
      credentials: 'include',
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'ssh' }),
    })

    await http.put(
      '/api/items/ssh',
      { name: 'ssh', port: 22 },
      { headers: { 'Content-Type': 'application/merge-patch+json' } },
    )
    expect(fetchMock).toHaveBeenLastCalledWith('/api/items/ssh', {
      credentials: 'include',
      method: 'PUT',
      headers: { 'Content-Type': 'application/merge-patch+json' },
      body: JSON.stringify({ name: 'ssh', port: 22 }),
    })
  })

  it('preserves raw string, FormData, and Blob bodies without JSON stringification', async () => {
    const fetchMock = vi.fn().mockResolvedValue(makeResponse({ status: 204 }))
    vi.stubGlobal('fetch', fetchMock)

    await http.put('/api/config', 'serverPort = 7000')
    expect(fetchMock).toHaveBeenLastCalledWith('/api/config', {
      credentials: 'include',
      method: 'PUT',
      headers: {},
      body: 'serverPort = 7000',
    })

    const formData = new FormData()
    formData.append('file', 'data')
    await http.post('/api/upload', formData)
    expect(fetchMock).toHaveBeenLastCalledWith('/api/upload', {
      credentials: 'include',
      method: 'POST',
      headers: {},
      body: formData,
    })

    const blob = new Blob(['raw'], { type: 'text/plain' })
    await http.put('/api/blob', blob)
    expect(fetchMock).toHaveBeenLastCalledWith('/api/blob', {
      credentials: 'include',
      method: 'PUT',
      headers: {},
      body: blob,
    })
  })

  it('propagates network rejections and invalid JSON errors', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new TypeError('network down')),
    )
    await expect(http.get('/api/status')).rejects.toThrow('network down')

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        makeResponse({
          json: async () => {
            throw new SyntaxError('Unexpected token')
          },
        }),
      ),
    )
    await expect(http.get('/api/status')).rejects.toThrow('Unexpected token')
  })
})

describe('frpc api endpoints', () => {
  it('calls config, reload, status, and encoded store endpoints', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(makeResponse({ json: async () => ({}) }))
    vi.stubGlobal('fetch', fetchMock)

    await getStatus()
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/api/status',
      expect.objectContaining({ method: 'GET' }),
    )

    fetchMock.mockResolvedValueOnce(
      makeResponse({ contentType: 'text/plain', text: async () => 'toml' }),
    )
    await expect(getConfig()).resolves.toBe('toml')

    await putConfig('serverPort = 7000')
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/api/config',
      expect.objectContaining({ method: 'PUT', body: 'serverPort = 7000' }),
    )

    await reloadConfig()
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/api/reload',
      expect.objectContaining({ method: 'POST' }),
    )

    const specialName = 'svc/a?b#c d'
    const encoded = encodeURIComponent(specialName)

    await getProxyConfig(specialName)
    expect(fetchMock).toHaveBeenLastCalledWith(
      `/api/proxy/${encoded}/config`,
      expect.objectContaining({ method: 'GET' }),
    )

    await getVisitorConfig(specialName)
    expect(fetchMock).toHaveBeenLastCalledWith(
      `/api/visitor/${encoded}/config`,
      expect.objectContaining({ method: 'GET' }),
    )

    await listStoreProxies()
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/api/store/proxies',
      expect.objectContaining({ method: 'GET' }),
    )

    await getStoreProxy(specialName)
    expect(fetchMock).toHaveBeenLastCalledWith(
      `/api/store/proxies/${encoded}`,
      expect.objectContaining({ method: 'GET' }),
    )

    const proxyDef = { name: specialName, type: 'tcp' as const, tcp: { localPort: 22 } }
    await createStoreProxy(proxyDef)
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/api/store/proxies',
      expect.objectContaining({ method: 'POST', body: JSON.stringify(proxyDef) }),
    )

    await updateStoreProxy(specialName, proxyDef)
    expect(fetchMock).toHaveBeenLastCalledWith(
      `/api/store/proxies/${encoded}`,
      expect.objectContaining({ method: 'PUT', body: JSON.stringify(proxyDef) }),
    )

    await deleteStoreProxy(specialName)
    expect(fetchMock).toHaveBeenLastCalledWith(
      `/api/store/proxies/${encoded}`,
      expect.objectContaining({ method: 'DELETE' }),
    )

    await listStoreVisitors()
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/api/store/visitors',
      expect.objectContaining({ method: 'GET' }),
    )

    await getStoreVisitor(specialName)
    expect(fetchMock).toHaveBeenLastCalledWith(
      `/api/store/visitors/${encoded}`,
      expect.objectContaining({ method: 'GET' }),
    )

    const visitorDef = {
      name: specialName,
      type: 'stcp' as const,
      stcp: { bindPort: 6000 },
    }
    await createStoreVisitor(visitorDef)
    expect(fetchMock).toHaveBeenLastCalledWith(
      '/api/store/visitors',
      expect.objectContaining({ method: 'POST', body: JSON.stringify(visitorDef) }),
    )

    await updateStoreVisitor(specialName, visitorDef)
    expect(fetchMock).toHaveBeenLastCalledWith(
      `/api/store/visitors/${encoded}`,
      expect.objectContaining({ method: 'PUT', body: JSON.stringify(visitorDef) }),
    )

    await deleteStoreVisitor(specialName)
    expect(fetchMock).toHaveBeenLastCalledWith(
      `/api/store/visitors/${encoded}`,
      expect.objectContaining({ method: 'DELETE' }),
    )
  })
})
