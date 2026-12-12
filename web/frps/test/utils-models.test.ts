import { afterEach, describe, expect, it, vi } from 'vitest'
import { Client } from '../src/utils/client'
import {
  BaseProxy,
  HTTPProxy,
  HTTPSProxy,
  STCPProxy,
  SUDPProxy,
  TCPMuxProxy,
  TCPProxy,
  UDPProxy,
} from '../src/utils/proxy'

describe('frps Client model', () => {
  afterEach(() => {
    vi.useRealTimers()
  })

  it('computes displayName, wireProtocolLabel, status fallback, and connection times', () => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-06-15T12:00:00Z'))
    const baseSec = Math.floor(Date.now() / 1000)

    const withUser = new Client({
      key: 'u.c1',
      user: 'alice',
      clientID: 'c1',
      runID: 'run-1',
      version: '0.71.1',
      wireProtocol: 'v2',
      hostname: 'host-a',
      clientIP: '10.0.0.5',
      firstConnectedAt: baseSec - 120,
      lastConnectedAt: baseSec - 30,
      disconnectedAt: 0,
      online: true,
    })

    expect(withUser.displayName).toBe('alice.c1')
    expect(withUser.wireProtocolLabel).toBe('Protocol v2')
    expect(withUser.disconnectedAt).toBeUndefined()
    expect(withUser.disconnectedAgo).toBe('')
    expect(withUser.status).toEqual({
      phase: 'online',
      curConns: 0,
      proxyCount: 0,
    })
    expect(withUser.firstConnectedAgo).toBe('2 minutes ago')
    expect(withUser.lastConnectedAgo).toBe('30 seconds ago')

    const clientIdOnly = new Client({
      key: 'c2',
      user: '',
      clientID: 'c2',
      runID: 'run-2',
      hostname: 'host-b',
      firstConnectedAt: baseSec - 7200,
      lastConnectedAt: baseSec - 7200,
      disconnectedAt: baseSec - 3601,
      online: false,
    })
    expect(clientIdOnly.displayName).toBe('c2')
    expect(clientIdOnly.wireProtocolLabel).toBe('')
    expect(clientIdOnly.disconnectedAgo).toBe('1 hours ago')
    expect(clientIdOnly.status.phase).toBe('offline')

    const runIdOnly = new Client({
      key: 'run-3',
      user: '',
      clientID: '',
      runID: 'run-3',
      hostname: 'host-c',
      firstConnectedAt: baseSec,
      lastConnectedAt: baseSec,
      online: true,
    })
    expect(runIdOnly.displayName).toBe('run-3')
  })
})

describe('frps Proxy models', () => {
  const baseStats = {
    name: 'p1',
    user: 'alice',
    clientID: 'c1',
    todayTrafficIn: 100,
    todayTrafficOut: 200,
    curConns: 5,
    lastStartTime: '06-15 10:00:00',
    lastCloseTime: '',
    status: 'online',
    conf: {
      annotations: { env: 'prod', owner: 'net' },
      transport: { useEncryption: true, useCompression: false },
    },
  }

  it('BaseProxy populates annotations Map and transport flags', () => {
    const bp = new BaseProxy(baseStats)
    expect(bp.annotations.get('env')).toBe('prod')
    expect(bp.annotations.get('owner')).toBe('net')
    expect(bp.encryption).toBe(true)
    expect(bp.compression).toBe(false)
    expect(bp.user).toBe('alice')
    expect(bp.clientID).toBe('c1')
  })

  it('TCPProxy and UDPProxy handle online vs offline conf', () => {
    const tcpOnline = new TCPProxy({
      ...baseStats,
      conf: { ...baseStats.conf, remotePort: 6000 },
    })
    expect(tcpOnline.type).toBe('tcp')
    expect(tcpOnline.addr).toBe(':6000')
    expect(tcpOnline.port).toBe(6000)

    const tcpOffline = new TCPProxy({ ...baseStats, conf: null })
    expect(tcpOffline.addr).toBe('')
    expect(tcpOffline.port).toBe(0)

    const udpOnline = new UDPProxy({
      ...baseStats,
      conf: { ...baseStats.conf, remotePort: 6001 },
    })
    expect(udpOnline.type).toBe('udp')
    expect(udpOnline.addr).toBe(':6001')
    expect(udpOnline.port).toBe(6001)

    const udpOffline = new UDPProxy({ ...baseStats, conf: null })
    expect(udpOffline.addr).toBe('')
    expect(udpOffline.port).toBe(0)
  })

  it('HTTPProxy, HTTPSProxy, TCPMuxProxy, STCPProxy, and SUDPProxy map vhost and protocol fields', () => {
    const http = new HTTPProxy(
      {
        ...baseStats,
        conf: {
          customDomains: ['a.example.com'],
          hostHeaderRewrite: 'internal.local',
          locations: ['/v1'],
          subdomain: 'app',
        },
      },
      8080,
      'frp.local',
    )
    expect(http.type).toBe('http')
    expect(http.port).toBe(8080)
    expect(http.subdomain).toBe('app.frp.local')
    expect(http.hostHeaderRewrite).toBe('internal.local')

    const https = new HTTPSProxy(
      {
        ...baseStats,
        conf: { customDomains: ['tls.example.com'] },
      },
      8443,
      'frp.local',
    )
    expect(https.type).toBe('https')
    expect(https.port).toBe(8443)
    expect(https.subdomain).toBe('')

    const tcpmux = new TCPMuxProxy(
      {
        ...baseStats,
        conf: {
          customDomains: ['mux.example.com'],
          subdomain: 'mux',
          multiplexer: 'httpconnect',
          routeByHTTPUser: 'bob',
        },
      },
      5002,
      'frp.local',
    )
    expect(tcpmux.type).toBe('tcpmux')
    expect(tcpmux.port).toBe(5002)
    expect(tcpmux.subdomain).toBe('mux.frp.local')
    expect(tcpmux.multiplexer).toBe('httpconnect')
    expect(tcpmux.routeByHTTPUser).toBe('bob')

    expect(new STCPProxy(baseStats).type).toBe('stcp')
    expect(new SUDPProxy(baseStats).type).toBe('sudp')
  })
})
