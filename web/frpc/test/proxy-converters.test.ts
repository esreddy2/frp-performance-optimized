import { describe, expect, it } from 'vitest'
import {
  createDefaultProxyForm,
  createDefaultVisitorForm,
} from '../src/types/proxy-form'
import {
  formToStoreProxy,
  formToStoreVisitor,
  storeProxyToForm,
  storeVisitorToForm,
} from '../src/types/proxy-converters'

describe('proxy converters', () => {
  it('serializes only configured proxy fields into the typed store block', () => {
    const form = createDefaultProxyForm()
    Object.assign(form, {
      name: 'web',
      type: 'http',
      enabled: false,
      localIP: '10.0.0.8',
      localPort: 8080,
      useEncryption: true,
      customDomains: ['example.com', ''],
      locations: ['/api', ''],
      metadatas: [{ key: 'team', value: 'edge' }],
    })

    expect(formToStoreProxy(form)).toEqual({
      name: 'web',
      type: 'http',
      http: {
        enabled: false,
        localIP: '10.0.0.8',
        localPort: 8080,
        transport: { useEncryption: true },
        metadatas: { team: 'edge' },
        customDomains: ['example.com'],
        locations: ['/api'],
      },
    })
  })

  it('round-trips store values while applying form defaults', () => {
    const form = storeProxyToForm({
      name: 'tcp-proxy',
      type: 'tcp',
      tcp: {
        localPort: 9000,
        customDomains: 'unused-for-tcp',
        enabled: false,
        metadatas: { owner: 'platform' },
      },
    })

    expect(form).toMatchObject({
      name: 'tcp-proxy',
      type: 'tcp',
      enabled: false,
      localIP: '127.0.0.1',
      localPort: 9000,
      metadatas: [{ key: 'owner', value: 'platform' }],
      multiplexer: 'httpconnect',
    })
  })

  it.each(['stcp', 'xtcp'] as const)(
    'serializes virtual_net for %s visitors',
    (type) => {
      const form = createDefaultVisitorForm()
      Object.assign(form, {
        name: 'visitor',
        type,
        pluginType: 'virtual_net',
        pluginDestinationIP: ' 192.0.2.10 ',
        bindPort: 6000,
      })

      expect(formToStoreVisitor(form)[type]).toMatchObject({
        plugin: { type: 'virtual_net', destinationIP: '192.0.2.10' },
        bindPort: 6000,
      })
    },
  )

  it('does not serialize virtual_net for SUDP visitors', () => {
    const form = createDefaultVisitorForm()
    Object.assign(form, {
      name: 'visitor',
      type: 'sudp',
      pluginType: 'virtual_net',
      pluginDestinationIP: '192.0.2.10',
      bindPort: 6000,
    })

    expect(formToStoreVisitor(form).sudp).toEqual({ bindPort: 6000 })
  })

  it.each([
    ['udp', 'v1'],
    ['udp', 'v2'],
    ['sudp', 'v1'],
    ['sudp', 'v2'],
  ] as const)(
    'serializes proxyProtocolMode for %s proxies with %s proxyProtocol',
    (type, proxyProtocolVersion) => {
      const form = createDefaultProxyForm()
      Object.assign(form, {
        name: `${type}-proxy`,
        type,
        localPort: 5353,
        proxyProtocolVersion,
        proxyProtocolMode: 'per-packet',
      })

      expect(formToStoreProxy(form)[type]).toMatchObject({
        transport: {
          proxyProtocol: proxyProtocolVersion,
          proxyProtocolMode: 'per-packet',
        },
      })
    },
  )

  it.each(['tcp', 'http', 'https', 'tcpmux', 'stcp', 'xtcp'] as const)(
    'does not serialize proxyProtocolMode for %s proxies',
    (type) => {
      const form = createDefaultProxyForm()
      Object.assign(form, {
        name: `${type}-proxy`,
        type,
        localPort: 8080,
        proxyProtocolVersion: 'v2',
        proxyProtocolMode: 'per-packet',
      })

      expect(formToStoreProxy(form)[type]).toMatchObject({
        transport: {
          proxyProtocol: 'v2',
        },
      })
      expect(formToStoreProxy(form)[type]?.transport).not.toHaveProperty(
        'proxyProtocolMode',
      )
    },
  )

  it('does not serialize proxyProtocolMode when proxyProtocolVersion is tproxy or empty', () => {
    const tproxyForm = createDefaultProxyForm()
    Object.assign(tproxyForm, {
      name: 'udp-tproxy',
      type: 'udp',
      localPort: 5353,
      proxyProtocolVersion: 'tproxy',
      proxyProtocolMode: 'per-packet',
      socketMark: 2,
    })

    expect(formToStoreProxy(tproxyForm).udp).toMatchObject({
      transport: {
        proxyProtocol: 'tproxy',
        socketMark: 2,
      },
    })
    expect(formToStoreProxy(tproxyForm).udp?.transport).not.toHaveProperty(
      'proxyProtocolMode',
    )

    const emptyForm = createDefaultProxyForm()
    Object.assign(emptyForm, {
      name: 'udp-empty-pp',
      type: 'udp',
      localPort: 5353,
      proxyProtocolVersion: '',
      proxyProtocolMode: 'per-packet',
    })

    expect(formToStoreProxy(emptyForm).udp?.transport).toBeUndefined()
  })

  it.each([
    ['udp', 'v1'],
    ['udp', 'v2'],
    ['sudp', 'v1'],
    ['sudp', 'v2'],
  ] as const)(
    'preserves proxyProtocolMode in storeProxyToForm for %s proxies with %s proxyProtocol',
    (type, proxyProtocol) => {
      const form = storeProxyToForm({
        name: `${type}-proxy`,
        type,
        [type]: {
          localPort: 5353,
          transport: {
            proxyProtocol,
            proxyProtocolMode: 'per-packet',
          },
        },
      })

      expect(form.proxyProtocolVersion).toBe(proxyProtocol)
      expect(form.proxyProtocolMode).toBe('per-packet')
    },
  )

  it.each(['tcp', 'http', 'https', 'tcpmux', 'stcp', 'xtcp'] as const)(
    'clears proxyProtocolMode in storeProxyToForm for %s proxies',
    (type) => {
      const form = storeProxyToForm({
        name: `${type}-proxy`,
        type,
        [type]: {
          localPort: 8080,
          transport: {
            proxyProtocol: 'v2',
            proxyProtocolMode: 'per-packet',
          },
        },
      })

      expect(form.proxyProtocolVersion).toBe('v2')
      expect(form.proxyProtocolMode).toBe('')
    },
  )

  it.each(['tproxy', ''] as const)(
    'clears proxyProtocolMode in storeProxyToForm for udp proxies when proxyProtocol is %s',
    (proxyProtocol) => {
      const form = storeProxyToForm({
        name: 'udp-proxy',
        type: 'udp',
        udp: {
          localPort: 5353,
          transport: {
            ...(proxyProtocol ? { proxyProtocol } : {}),
            proxyProtocolMode: 'per-packet',
          },
        },
      })

      expect(form.proxyProtocolVersion).toBe(proxyProtocol)
      expect(form.proxyProtocolMode).toBe('')
    },
  )

  it.each([0, 2])(
    'preserves socketMark=%s in storeProxyToForm when proxyProtocol is tproxy',
    (socketMark) => {
      const form = storeProxyToForm({
        name: 'tcp-tproxy',
        type: 'tcp',
        tcp: {
          localPort: 8080,
          transport: {
            proxyProtocol: 'tproxy',
            socketMark,
          },
        },
      })

      expect(form.proxyProtocolVersion).toBe('tproxy')
      expect(form.socketMark).toBe(socketMark)
    },
  )

  it.each(['v1', 'v2', ''] as const)(
    'clears socketMark in storeProxyToForm when proxyProtocol is %s',
    (proxyProtocol) => {
      const form = storeProxyToForm({
        name: 'tcp-proxy',
        type: 'tcp',
        tcp: {
          localPort: 8080,
          transport: {
            ...(proxyProtocol ? { proxyProtocol } : {}),
            socketMark: 2,
          },
        },
      })

      expect(form.proxyProtocolVersion).toBe(proxyProtocol)
      expect(form.socketMark).toBeUndefined()
    },
  )

  it('does not serialize socketMark when proxyProtocolVersion is not tproxy', () => {
    const v2Form = createDefaultProxyForm()
    Object.assign(v2Form, {
      name: 'tcp-v2',
      type: 'tcp',
      localPort: 8080,
      proxyProtocolVersion: 'v2',
      socketMark: 2,
    })

    expect(formToStoreProxy(v2Form).tcp?.transport).toEqual({
      proxyProtocol: 'v2',
    })

    const emptyForm = createDefaultProxyForm()
    Object.assign(emptyForm, {
      name: 'tcp-empty',
      type: 'tcp',
      localPort: 8080,
      proxyProtocolVersion: '',
      socketMark: 2,
    })

    expect(formToStoreProxy(emptyForm).tcp?.transport).toBeUndefined()
  })

  it('serializes pluginType without localIP/localPort and spreads pluginConfig', () => {
    const form = createDefaultProxyForm()
    Object.assign(form, {
      name: 'static-site',
      type: 'tcp',
      localIP: '10.1.1.1',
      localPort: 8080,
      pluginType: 'static_file',
      pluginConfig: { localPath: '/srv/www', stripPrefix: '/files' },
    })

    expect(formToStoreProxy(form).tcp).toEqual({
      plugin: {
        type: 'static_file',
        localPath: '/srv/www',
        stripPrefix: '/files',
      },
    })
  })

  it('serializes bandwidthLimitMode, loadBalancer, healthCheck, annotations, and remotePort 0', () => {
    const form = createDefaultProxyForm()
    Object.assign(form, {
      name: 'lb-api',
      type: 'tcp',
      localPort: 0,
      remotePort: 0,
      bandwidthLimit: '1MB',
      bandwidthLimitMode: 'server',
      loadBalancerGroup: 'pool-a',
      loadBalancerGroupKey: 'secret',
      healthCheckType: 'http',
      healthCheckTimeoutSeconds: 3,
      healthCheckMaxFailed: 2,
      healthCheckIntervalSeconds: 10,
      healthCheckPath: '/healthz',
      healthCheckHTTPHeaders: [{ name: 'Host', value: 'api.local' }],
      annotations: [{ key: 'tier', value: 'edge' }],
    })

    expect(formToStoreProxy(form).tcp).toEqual({
      localPort: 0,
      remotePort: 0,
      transport: {
        bandwidthLimit: '1MB',
        bandwidthLimitMode: 'server',
      },
      loadBalancer: {
        group: 'pool-a',
        groupKey: 'secret',
      },
      healthCheck: {
        type: 'http',
        timeoutSeconds: 3,
        maxFailed: 2,
        intervalSeconds: 10,
        path: '/healthz',
        httpHeaders: [{ name: 'Host', value: 'api.local' }],
      },
      annotations: { tier: 'edge' },
    })
  })

  it('serializes http headers, tcpmux multiplexer, and xtcp/stcp/sudp secure fields', () => {
    const httpForm = createDefaultProxyForm()
    Object.assign(httpForm, {
      name: 'http-hdrs',
      type: 'http',
      localPort: 80,
      customDomains: ['a.example.com'],
      httpUser: 'admin',
      httpPassword: 'pw',
      hostHeaderRewrite: 'backend.local',
      routeByHTTPUser: 'u1',
      requestHeaders: [{ key: 'X-Req', value: '1' }],
      responseHeaders: [{ key: 'X-Res', value: '2' }],
    })
    expect(formToStoreProxy(httpForm).http).toMatchObject({
      httpUser: 'admin',
      httpPassword: 'pw',
      hostHeaderRewrite: 'backend.local',
      routeByHTTPUser: 'u1',
      requestHeaders: { set: { 'X-Req': '1' } },
      responseHeaders: { set: { 'X-Res': '2' } },
    })

    const muxForm = createDefaultProxyForm()
    Object.assign(muxForm, {
      name: 'mux-default',
      type: 'tcpmux',
      localPort: 8000,
      customDomains: ['mux.example.com'],
      multiplexer: 'httpconnect',
    })
    expect(formToStoreProxy(muxForm).tcpmux?.multiplexer).toBeUndefined()

    muxForm.multiplexer = 'custom-mux'
    expect(formToStoreProxy(muxForm).tcpmux?.multiplexer).toBe('custom-mux')

    const xtcpForm = createDefaultProxyForm()
    Object.assign(xtcpForm, {
      name: 'p2p',
      type: 'xtcp',
      localPort: 2222,
      secretKey: 'sec',
      allowUsers: ['*', ''],
      natTraversalDisableAssistedAddrs: true,
    })
    expect(formToStoreProxy(xtcpForm).xtcp).toEqual({
      localPort: 2222,
      secretKey: 'sec',
      allowUsers: ['*'],
      natTraversal: { disableAssistedAddrs: true },
    })
  })

  it('storeProxyToForm preserves input plugin object, supports legacy proxyProtocolVersion, and normalizes scalars', () => {
    const inputPlugin = { type: 'http_proxy', httpUser: 'alice' }
    const form = storeProxyToForm({
      name: 'legacy-http',
      type: 'http',
      http: {
        plugin: inputPlugin,
        transport: { proxyProtocolVersion: 'v2' },
        customDomains: 'single.example.com' as unknown as string[],
        locations: '/v1' as unknown as string[],
        requestHeaders: { set: { 'X-Env': 42 as unknown as string } },
      },
    })

    expect(inputPlugin).toEqual({ type: 'http_proxy', httpUser: 'alice' })
    expect(form.pluginType).toBe('http_proxy')
    expect(form.pluginConfig).toEqual({ httpUser: 'alice' })
    expect(form.proxyProtocolVersion).toBe('v2')
    expect(form.customDomains).toEqual(['single.example.com'])
    expect(form.locations).toEqual(['/v1'])
    expect(form.requestHeaders).toEqual([{ key: 'X-Env', value: '42' }])

    const stcpForm = storeProxyToForm({
      name: 'secret',
      type: 'stcp',
      stcp: {
        allowUsers: 'bob' as unknown as string[],
      },
    })
    expect(stcpForm.allowUsers).toEqual(['bob'])
  })

  it('round-trips visitors via formToStoreVisitor and storeVisitorToForm including xtcp 0 values and sudp plugin ignore', () => {
    const xtcpForm = createDefaultVisitorForm()
    Object.assign(xtcpForm, {
      name: 'xtcp-vis',
      type: 'xtcp',
      enabled: false,
      useEncryption: true,
      useCompression: true,
      secretKey: 's3cr3t',
      serverUser: 'owner',
      serverName: 'target',
      bindAddr: '0.0.0.0',
      bindPort: -1,
      pluginType: 'virtual_net',
      pluginDestinationIP: '10.8.0.2',
      protocol: 'kcp',
      keepTunnelOpen: true,
      maxRetriesAnHour: 0,
      minRetryInterval: 0,
      fallbackTo: 'backup-vis',
      fallbackTimeoutMs: 0,
      natTraversalDisableAssistedAddrs: true,
    })

    const stored = formToStoreVisitor(xtcpForm)
    expect(stored.xtcp).toEqual({
      enabled: false,
      transport: { useEncryption: true, useCompression: true },
      secretKey: 's3cr3t',
      serverUser: 'owner',
      serverName: 'target',
      bindAddr: '0.0.0.0',
      bindPort: -1,
      plugin: { type: 'virtual_net', destinationIP: '10.8.0.2' },
      protocol: 'kcp',
      keepTunnelOpen: true,
      maxRetriesAnHour: 0,
      minRetryInterval: 0,
      fallbackTo: 'backup-vis',
      fallbackTimeoutMs: 0,
      natTraversal: { disableAssistedAddrs: true },
    })

    const roundTripped = storeVisitorToForm(stored)
    expect(roundTripped).toMatchObject({
      name: 'xtcp-vis',
      type: 'xtcp',
      enabled: false,
      useEncryption: true,
      useCompression: true,
      secretKey: 's3cr3t',
      serverUser: 'owner',
      serverName: 'target',
      bindAddr: '0.0.0.0',
      bindPort: -1,
      pluginType: 'virtual_net',
      pluginDestinationIP: '10.8.0.2',
      protocol: 'kcp',
      keepTunnelOpen: true,
      maxRetriesAnHour: 0,
      minRetryInterval: 0,
      fallbackTo: 'backup-vis',
      fallbackTimeoutMs: 0,
      natTraversalDisableAssistedAddrs: true,
    })

    const sudpForm = storeVisitorToForm({
      name: 'sudp-vis',
      type: 'sudp',
      sudp: {
        bindPort: 6000,
        plugin: { type: 'virtual_net', destinationIP: '10.8.0.3' },
      },
    })
    expect(sudpForm.bindAddr).toBe('127.0.0.1')
    expect(sudpForm.pluginType).toBe('')
    expect(sudpForm.pluginDestinationIP).toBe('')
  })
})
