import { describe, expect, it, vi } from 'vitest'
import { buildQueryString, http } from '../src/api/http'

const makeResponse = ({
  ok = true,
  status = 200,
  statusText = 'OK',
  json = async () => ({}),
}: {
  ok?: boolean
  status?: number
  statusText?: string
  json?: () => Promise<unknown>
} = {}) => ({
  ok,
  status,
  statusText,
  json,
})

describe('frps http client', () => {
  it('builds query strings skipping null/undefined while preserving 0, false, and empty string', () => {
    expect(buildQueryString({})).toBe('')
    expect(
      buildQueryString({
        skipNull: null,
        skipUndef: undefined,
      }),
    ).toBe('')

    expect(
      buildQueryString({
        page: 0,
        active: false,
        empty: '',
        q: 'a b',
        user: 'user/1',
        ignored: undefined,
      }),
    ).toBe('?page=0&active=false&empty=&q=a+b&user=user%2F1')
  })

  it('executes get, post, put, and delete with credentials include and handles 204', async () => {
    const jsonMock = vi.fn().mockResolvedValue({ ok: true })
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(makeResponse({ json: jsonMock }))
      .mockResolvedValueOnce(makeResponse({ status: 204, statusText: 'No Content' }))
      .mockResolvedValueOnce(makeResponse({ json: async () => ({ updated: true }) }))
      .mockResolvedValueOnce(makeResponse({ status: 204 }))

    vi.stubGlobal('fetch', fetchMock)

    await expect(http.get('/api/v1/test')).resolves.toEqual({ ok: true })
    expect(fetchMock).toHaveBeenNthCalledWith(1, '/api/v1/test', {
      credentials: 'include',
      method: 'GET',
    })

    await expect(
      http.post('/api/v1/test', { name: 'a' }, { headers: { 'X-Custom': '1' } }),
    ).resolves.toEqual({})
    expect(fetchMock).toHaveBeenNthCalledWith(2, '/api/v1/test', {
      credentials: 'include',
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Custom': '1' },
      body: JSON.stringify({ name: 'a' }),
    })

    await expect(http.put('/api/v1/test', { name: 'b' })).resolves.toEqual({
      updated: true,
    })
    expect(fetchMock).toHaveBeenNthCalledWith(3, '/api/v1/test', {
      credentials: 'include',
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'b' }),
    })

    await expect(http.delete('/api/v1/test')).resolves.toEqual({})
  })

  it('throws HTTPError on non-ok legacy responses', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        makeResponse({ ok: false, status: 502, statusText: 'Bad Gateway' }),
      ),
    )

    await expect(http.get('/api/v1/fail')).rejects.toMatchObject({
      message: 'HTTP 502',
      status: 502,
      statusText: 'Bad Gateway',
    })
  })

  it('unwraps valid v2 envelopes on getV2 and postV2', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        makeResponse({
          json: async () => ({ code: 200, msg: 'ok', data: { items: [1] } }),
        }),
      )
      .mockResolvedValueOnce(
        makeResponse({
          json: async () => ({ code: 200, msg: 'ok', data: { cleared: 3 } }),
        }),
      )
    vi.stubGlobal('fetch', fetchMock)

    await expect(http.getV2('/api/v2/items')).resolves.toEqual({ items: [1] })
    await expect(http.postV2('/api/v2/prune', { dryRun: false })).resolves.toEqual({
      cleared: 3,
    })
    expect(fetchMock).toHaveBeenNthCalledWith(2, '/api/v2/prune', {
      credentials: 'include',
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ dryRun: false }),
    })
  })

  it('handles v2 HTTP errors, invalid envelopes, and application-level error codes', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        makeResponse({
          ok: false,
          status: 400,
          statusText: 'Bad Request',
          json: async () => ({ code: 400, msg: 'bad request', data: null }),
        }),
      )
      .mockResolvedValueOnce(
        makeResponse({
          ok: false,
          status: 500,
          statusText: 'Internal Server Error',
          json: async () => {
            throw new SyntaxError('not json')
          },
        }),
      )
      .mockResolvedValueOnce(
        makeResponse({
          ok: true,
          status: 200,
          json: async () => ({ msg: 'missing code' }),
        }),
      )
      .mockResolvedValueOnce(
        makeResponse({
          ok: true,
          status: 200,
          json: async () => ({ code: 404, msg: 'proxy missing', data: null }),
        }),
      )
    vi.stubGlobal('fetch', fetchMock)

    await expect(http.getV2('/api/v2/bad')).rejects.toMatchObject({
      message: 'bad request',
      status: 400,
    })
    await expect(http.getV2('/api/v2/err')).rejects.toMatchObject({
      message: 'HTTP 500',
      status: 500,
    })
    await expect(http.getV2('/api/v2/malformed')).rejects.toThrow(
      'Invalid API v2 response',
    )
    await expect(http.getV2('/api/v2/notfound')).rejects.toMatchObject({
      message: 'proxy missing',
      status: 404,
    })
  })
})
