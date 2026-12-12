import { defineComponent } from 'vue'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const mocks = vi.hoisted(() => ({
  push: vi.fn(),
  replace: vi.fn(),
  back: vi.fn(),
  route: {
    path: '/',
    name: 'ServerOverview',
    params: {} as Record<string, string>,
    query: {} as Record<string, string>,
  },
  getServerInfo: vi.fn(),
  getClientsV2: vi.fn(),
  getClientV2: vi.fn(),
  getProxiesV2: vi.fn(),
  getProxyByNameV2: vi.fn(),
  clearOfflineProxies: vi.fn(),
  elMessage: Object.assign(vi.fn(), {
    success: vi.fn(),
    warning: vi.fn(),
    error: vi.fn(),
  }),
}))

vi.mock('vue-router', async () => {
  const vue = await import('vue')
  return {
    useRouter: () => ({
      push: mocks.push,
      replace: mocks.replace,
      back: mocks.back,
    }),
    useRoute: () => vue.reactive(mocks.route),
  }
})

vi.mock('../src/api/server', () => ({
  getServerInfo: mocks.getServerInfo,
}))

vi.mock('../src/api/client', () => ({
  getClientsV2: mocks.getClientsV2,
  getClientV2: mocks.getClientV2,
}))

vi.mock('../src/api/proxy', () => ({
  getProxiesV2: mocks.getProxiesV2,
  getProxyByNameV2: mocks.getProxyByNameV2,
  clearOfflineProxies: mocks.clearOfflineProxies,
}))

vi.mock('element-plus', async (importOriginal) => {
  const actual = await importOriginal<typeof import('element-plus')>()
  return {
    ...actual,
    ElMessage: mocks.elMessage,
    ElPagination: defineComponent({
      props: { currentPage: Number, pageSize: Number, total: Number },
      emits: ['current-change', 'size-change'],
      template: `<div class="el-pagination-stub"><button class="next-page" @click="$emit('current-change', 2)" /></div>`,
    }),
  }
})

import ServerOverview from '../src/views/ServerOverview.vue'
import Clients from '../src/views/Clients.vue'
import Proxies from '../src/views/Proxies.vue'
import ClientDetail from '../src/views/ClientDetail.vue'
import ProxyDetail from '../src/views/ProxyDetail.vue'

const commonStubs = {
  'el-row': { template: '<div><slot /></div>' },
  'el-col': { template: '<div><slot /></div>' },
  'el-card': { template: '<div><slot name="header" /><slot /></div>' },
  'el-tag': { template: '<span class="el-tag-stub"><slot /></span>' },
  'el-icon': { template: '<span><slot /></span>' },
  'el-empty': defineComponent({
    props: { description: String },
    template: '<div class="el-empty-stub">{{ description }}</div>',
  }),
  'el-button': { template: '<button><slot /></button>' },
  'el-input': defineComponent({
    props: { modelValue: String },
    emits: ['update:modelValue'],
    template: `<input class="el-input-stub" :value="modelValue" @input="$emit('update:modelValue', $event.target.value)" />`,
  }),
  'router-link': defineComponent({
    props: { to: { type: String, required: true } },
    template: '<a class="router-link-stub" :href="to"><slot /></a>',
  }),
  StatCard: defineComponent({
    props: { label: String, value: [String, Number], subtitle: String, to: String },
    template: '<div class="stat-card-stub" :data-label="label" :data-value="value" />',
  }),
  ClientCard: defineComponent({
    props: { client: Object },
    template: '<div class="client-card-stub">{{ client.displayName }}</div>',
  }),
  ProxyCard: defineComponent({
    props: { proxy: Object, showType: Boolean },
    template: '<div class="proxy-card-stub" :data-type="proxy.type">{{ proxy.name }}</div>',
  }),
  Traffic: defineComponent({
    props: { proxyName: String },
    template: '<div class="traffic-stub" :data-proxy="proxyName" />',
  }),
  ActionButton: defineComponent({
    emits: ['click'],
    template: '<button class="action-btn-stub" @click="$emit(\'click\')"><slot /></button>',
  }),
  ConfirmDialog: defineComponent({
    props: { modelValue: Boolean },
    emits: ['update:modelValue', 'confirm'],
    template: `<div v-if="modelValue" class="confirm-dialog-stub"><button class="confirm-yes" @click="$emit('confirm')" /></div>`,
  }),
}

const serverInfoSample = {
  version: '0.71.1',
  config: {
    bindPort: 7000,
    kcpBindPort: 7000,
    quicBindPort: 7002,
    vhostHTTPPort: 8080,
    vhostHTTPSPort: 8443,
    tcpmuxHTTPConnectPort: 5002,
    subdomainHost: 'frp.local',
    maxPoolCount: 5,
    maxPortsPerClient: 0,
    allowPortsStr: '1000-2000',
    tlsForce: true,
    heartbeatTimeout: 90,
  },
  status: {
    clientCounts: 2,
    curConns: 7,
    totalTrafficIn: 1024,
    totalTrafficOut: 2048,
    proxyTypeCount: { tcp: 3, http: 2 },
  },
}

describe('frps ServerOverview and Clients views', () => {
  beforeEach(() => {
    mocks.push.mockReset()
    mocks.replace.mockReset()
    mocks.back.mockReset()
    mocks.route.params = {}
    mocks.route.query = {}
    mocks.elMessage.mockReset()
    mocks.elMessage.error.mockReset()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('ServerOverview renders proxy counts, conditional ports, tlsForce, and error toast', async () => {
    mocks.getServerInfo.mockResolvedValueOnce(serverInfoSample)

    const wrapper = mount(ServerOverview, {
      global: { stubs: commonStubs },
    })
    await flushPromises()

    expect(wrapper.find('[data-label="Proxies"]').attributes('data-value')).toBe('5')
    expect(wrapper.find('[data-label="Traffic"]').attributes('data-value')).toBe('3 KB')
    expect(wrapper.text()).toContain('no limit')
    expect(wrapper.text()).toContain('KCP Port')
    expect(wrapper.text()).toContain('QUIC Port')
    expect(wrapper.text()).toContain('TLS Force')

    mocks.getServerInfo.mockRejectedValueOnce(new Error('server down'))
    mount(ServerOverview, { global: { stubs: commonStubs } })
    await flushPromises()
    expect(mocks.elMessage).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'error',
        message: 'Get server info from frps failed!',
      }),
    )
  })

  it('Clients handles tabs, search debounce, out-of-range page clamping, and unmount cleanup', async () => {
    vi.useFakeTimers()
    mocks.getClientsV2.mockResolvedValue({
      total: 25,
      page: 1,
      pageSize: 10,
      items: [],
    })

    const wrapper = mount(Clients, {
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()

    // Status tab switch
    await wrapper.findAll('.status-tab')[1].trigger('click')
    await flushPromises()
    expect(mocks.getClientsV2).toHaveBeenLastCalledWith(
      expect.objectContaining({ status: 'online', page: 1 }),
    )

    // Search debounce (300ms)
    await wrapper.find('input.el-input-stub').setValue('edge')
    vi.advanceTimersByTime(300)
    await flushPromises()
    expect(mocks.getClientsV2).toHaveBeenLastCalledWith(
      expect.objectContaining({ q: 'edge' }),
    )

    // Out-of-range page clamping: items empty, total=25, page=5 -> clamps to maxPage=3
    mocks.getClientsV2
      .mockResolvedValueOnce({ total: 25, page: 5, pageSize: 10, items: [] })
      .mockResolvedValueOnce({
        total: 25,
        page: 3,
        pageSize: 10,
        items: [
          {
            key: 'c3',
            user: '',
            clientID: 'c3',
            runID: 'r3',
            hostname: 'h3',
            firstConnectedAt: 1700000000,
            lastConnectedAt: 1700000000,
            online: true,
          },
        ],
      })

    await wrapper.find('.next-page').trigger('click')
    await flushPromises()
    expect(wrapper.find('.client-card-stub').text()).toBe('c3')

    const callsBeforeUnmount = mocks.getClientsV2.mock.calls.length
    wrapper.unmount()
    vi.advanceTimersByTime(10000)
    expect(mocks.getClientsV2).toHaveBeenCalledTimes(callsBeforeUnmount)
  })
})

describe('frps Proxies, ClientDetail, and ProxyDetail views', () => {
  beforeEach(() => {
    mocks.push.mockReset()
    mocks.replace.mockReset()
    mocks.back.mockReset()
    mocks.route.params = {}
    mocks.route.query = {}
    mocks.elMessage.mockReset()
    mocks.elMessage.error.mockReset()
    mocks.getServerInfo.mockReset()
    mocks.getProxiesV2.mockReset()
    mocks.getClientV2.mockReset()
    mocks.getProxyByNameV2.mockReset()
    mocks.clearOfflineProxies.mockReset()
  })

  it('Proxies sanitizes client query, deduplicates getServerInfo, supports xtcp fallback, and clears offline', async () => {
    mocks.route.query = { clientID: 'c1', user: 'u1', keep: 'yes' }
    mocks.getServerInfo.mockResolvedValue(serverInfoSample)
    mocks.getProxiesV2.mockResolvedValue({
      total: 3,
      page: 1,
      pageSize: 10,
      items: [
        {
          name: 'http-1',
          type: 'http',
          conf: { customDomains: ['a.local'] },
          user: '',
          clientID: '',
          todayTrafficIn: 0,
          todayTrafficOut: 0,
          curConns: 0,
          lastStartTime: '',
          lastCloseTime: '',
          status: 'online',
        },
        {
          name: 'https-1',
          type: 'https',
          conf: { customDomains: ['b.local'] },
          user: '',
          clientID: '',
          todayTrafficIn: 0,
          todayTrafficOut: 0,
          curConns: 0,
          lastStartTime: '',
          lastCloseTime: '',
          status: 'online',
        },
        {
          name: 'xtcp-1',
          type: 'xtcp',
          conf: {},
          user: '',
          clientID: '',
          todayTrafficIn: 0,
          todayTrafficOut: 0,
          curConns: 0,
          lastStartTime: '',
          lastCloseTime: '',
          status: 'online',
        },
      ],
    })

    const wrapper = mount(Proxies, {
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()

    expect(mocks.replace).toHaveBeenCalledWith({ query: { keep: 'yes' } })
    expect(mocks.getServerInfo).toHaveBeenCalledTimes(1)
    expect(wrapper.findAll('.proxy-card-stub')).toHaveLength(3)
    expect(wrapper.findAll('.proxy-card-stub')[2].attributes('data-type')).toBe(
      'xtcp',
    )

    // Clear Offline confirm -> success + refresh
    mocks.clearOfflineProxies.mockResolvedValueOnce({ cleared: 1 })
    await wrapper.findAll('.action-btn-stub')[1].trigger('click')
    await wrapper.find('.confirm-yes').trigger('click')
    await flushPromises()
    expect(mocks.clearOfflineProxies).toHaveBeenCalledTimes(1)
    expect(mocks.elMessage).toHaveBeenCalledWith(
      expect.objectContaining({ type: 'success' }),
    )
  })

  it('ClientDetail fetches client + proxies and renders not-found on missing client', async () => {
    mocks.route.params = { key: 'alice.c1' }
    mocks.getClientV2.mockResolvedValueOnce({
      key: 'alice.c1',
      user: 'alice',
      clientID: 'c1',
      runID: 'r1',
      hostname: 'edge-1',
      firstConnectedAt: 1700000000,
      lastConnectedAt: 1700000010,
      online: true,
    })
    mocks.getProxiesV2.mockResolvedValueOnce({
      total: 1,
      page: 1,
      pageSize: 10,
      items: [
        {
          name: 'ssh',
          type: 'tcp',
          conf: { remotePort: 6000 },
          user: 'alice',
          clientID: 'c1',
          todayTrafficIn: 10,
          todayTrafficOut: 20,
          curConns: 1,
          lastStartTime: '',
          lastCloseTime: '',
          status: 'online',
        },
      ],
    })

    const wrapper = mount(ClientDetail, {
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()

    expect(mocks.getProxiesV2).toHaveBeenCalledWith(
      expect.objectContaining({ clientID: 'c1', user: 'alice' }),
    )
    expect(wrapper.find('.proxy-card-stub').text()).toBe('ssh')

    mocks.getClientV2.mockRejectedValueOnce(new Error('404'))
    const missingWrapper = mount(ClientDetail, {
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()
    expect(missingWrapper.text()).toContain('Client not found')
  })

  it('ProxyDetail renders client breadcrumb, formatted traffic, annotations, and Traffic component', async () => {
    mocks.route.params = { name: 'web-app' }
    mocks.route.query = { from: 'client', client: 'alice.c1' }
    mocks.getProxyByNameV2.mockResolvedValueOnce({
      name: 'web-app',
      type: 'http',
      user: 'alice',
      clientID: 'c1',
      todayTrafficIn: 1536,
      todayTrafficOut: 2048,
      curConns: 4,
      lastStartTime: '06-15 10:00:00',
      lastCloseTime: '',
      status: 'online',
      conf: {
        customDomains: ['app.example.com'],
        subdomain: 'app',
        annotations: { env: 'prod' },
        transport: { useEncryption: true, useCompression: true },
      },
    })
    mocks.getServerInfo.mockResolvedValueOnce(serverInfoSample)

    const wrapper = mount(ProxyDetail, {
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()

    expect(wrapper.find('.breadcrumb').text()).toContain('alice.c1')
    expect(wrapper.find('.traffic-stub').attributes('data-proxy')).toBe('web-app')
    expect(wrapper.text()).toContain('1.5')
    expect(wrapper.text()).toContain('KB')
    expect(wrapper.text()).toContain('env')
    expect(wrapper.text()).toContain('prod')

    mocks.getProxyByNameV2.mockRejectedValueOnce(new Error('404'))
    const missingWrapper = mount(ProxyDetail, {
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()
    expect(missingWrapper.find('.not-found').exists()).toBe(true)
  })
})
