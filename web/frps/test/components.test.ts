import { defineComponent } from 'vue'
import { describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'

const mocks = vi.hoisted(() => ({
  push: vi.fn(),
  route: { name: 'Clients', params: {} as Record<string, string> },
  getProxyTraffic: vi.fn(),
  elMessage: vi.fn(),
}))

vi.mock('vue-router', () => ({
  useRouter: () => ({ push: mocks.push }),
  useRoute: () => mocks.route,
}))

vi.mock('../src/api/proxy', () => ({
  getProxyTraffic: mocks.getProxyTraffic,
}))

vi.mock('element-plus', async (importOriginal) => {
  const actual = await importOriginal<typeof import('element-plus')>()
  return {
    ...actual,
    ElMessage: mocks.elMessage,
  }
})

import StatCard from '../src/components/StatCard.vue'
import ClientCard from '../src/components/ClientCard.vue'
import ProxyCard from '../src/components/ProxyCard.vue'
import Traffic from '../src/components/Traffic.vue'
import { Client } from '../src/utils/client'
import { TCPProxy } from '../src/utils/proxy'

const commonStubs = {
  'el-card': defineComponent({
    emits: ['click'],
    template: '<div class="el-card-stub" @click="$emit(\'click\', $event)"><slot /></div>',
  }),
  'el-icon': defineComponent({ template: '<span class="el-icon-stub"><slot /></span>' }),
  'el-tag': defineComponent({ template: '<span class="el-tag-stub"><slot /></span>' }),
  'el-tooltip': defineComponent({
    props: { content: String },
    template: '<div class="el-tooltip-stub" :data-content="content"><slot /></div>',
  }),
  'el-empty': defineComponent({
    props: { description: String },
    template: '<div class="el-empty-stub">{{ description }}</div>',
  }),
  'router-link': defineComponent({
    props: { to: { type: String, required: true } },
    template: '<a class="router-link-stub" :href="to"><slot /></a>',
  }),
}

describe('frps StatCard, ClientCard, and ProxyCard', () => {
  it.each(['clients', 'proxies', 'connections', 'traffic'] as const)(
    'StatCard renders %s icon class and formats wrapper.html()',
    (type) => {
      const wrapper = mount(StatCard, {
        props: { label: `Label-${type}`, value: 42, type },
        global: { stubs: commonStubs },
      })

      expect(wrapper.find(`.icon-${type}`).exists()).toBe(true)
      expect(wrapper.find('.stat-subtitle').exists()).toBe(false)
      expect(wrapper.html()).toContain(`Label-${type}`)
    },
  )

  it('ClientCard displays online/offline details and navigates on click', async () => {
    mocks.push.mockClear()
    const onlineClient = new Client({
      key: 'alice.c1',
      user: 'alice',
      clientID: 'c1',
      runID: 'r1',
      version: '0.71.1',
      wireProtocol: 'v2',
      hostname: 'edge-1',
      clientIP: '10.0.0.10',
      firstConnectedAt: Math.floor(Date.now() / 1000) - 60,
      lastConnectedAt: Math.floor(Date.now() / 1000) - 5,
      online: true,
    })

    const wrapper = mount(ClientCard, {
      props: { client: onlineClient },
      global: { stubs: commonStubs },
    })

    expect(wrapper.find('.status-badge').classes()).toContain('online')
    expect(wrapper.find('.status-badge').text()).toBe('Online')
    expect(wrapper.find('.hostname-badge').text()).toBe('edge-1')
    expect(wrapper.html()).toContain('v0.71.1')
    expect(wrapper.html()).toContain('Protocol v2')
    expect(wrapper.html()).toContain('10.0.0.10')

    await wrapper.find('.client-card').trigger('click')
    expect(mocks.push).toHaveBeenCalledWith({
      name: 'ClientDetail',
      params: { key: 'alice.c1' },
    })

    const offlineClient = new Client({
      key: 'c2',
      user: '',
      clientID: 'c2',
      runID: 'r2',
      hostname: '',
      firstConnectedAt: 1700000000,
      lastConnectedAt: 1700000000,
      disconnectedAt: 1700000100,
      online: false,
    })
    const offlineWrapper = mount(ClientCard, {
      props: { client: offlineClient },
      global: { stubs: commonStubs },
    })
    expect(offlineWrapper.find('.status-badge').text()).toBe('Offline')
  })

  it('ProxyCard formats port, traffic, client link, and ClientDetail context query', () => {
    mocks.route.name = 'Proxies'
    mocks.route.params = {}

    const proxy = new TCPProxy({
      name: 'ssh',
      user: 'alice',
      clientID: 'c1',
      todayTrafficIn: 1024,
      todayTrafficOut: 2048,
      curConns: 2,
      status: 'online',
      conf: { remotePort: 6000 },
    })

    const wrapper = mount(ProxyCard, {
      props: { proxy, showType: true },
      global: { stubs: commonStubs },
    })
    expect(wrapper.find('.type-tag').text()).toBe('TCP')
    expect(wrapper.find('.router-link-stub').attributes('href')).toBe('/proxy/ssh')
    expect(wrapper.html()).toContain('6000')
    expect(wrapper.html()).toContain('alice.c1')
    expect(wrapper.html()).toContain('2 KB')
    expect(wrapper.html()).toContain('1 KB')

    mocks.route.name = 'ClientDetail'
    mocks.route.params = { key: 'alice.c1' }
    const fromClientWrapper = mount(ProxyCard, {
      props: { proxy, showType: false },
      global: { stubs: commonStubs },
    })
    expect(fromClientWrapper.find('.type-tag').exists()).toBe(false)
    expect(fromClientWrapper.find('.router-link-stub').attributes('href')).toBe(
      '/proxy/ssh?from=client&client=alice.c1',
    )
  })
})

describe('frps Traffic component', () => {
  it('renders bars with minimum 100B scale, formatted date labels, and legend', async () => {
    mocks.getProxyTraffic.mockResolvedValueOnce({
      name: 'web',
      unit: 'bytes',
      granularity: 'day',
      history: [
        { date: '2026-04-09', trafficIn: 50, trafficOut: 25 },
        { date: '2026-04-10', trafficIn: 10, trafficOut: 0 },
      ],
    })

    const wrapper = mount(Traffic, {
      props: { proxyName: 'web' },
      global: {
        stubs: commonStubs,
        directives: { loading: {} },
      },
    })

    await flushPromises()

    expect(mocks.getProxyTraffic).toHaveBeenCalledWith('web')
    expect(wrapper.find('.y-axis').text()).toContain('100 B')
    expect(wrapper.find('.y-axis').text()).toContain('50 B')
    const cols = wrapper.findAll('.day-column')
    expect(cols).toHaveLength(2)
    expect(cols[0].find('.date-label').text()).toBe('4-9')
    expect(cols[0].find('.bar-in').attributes('style')).toContain('height: 50%')
    expect(cols[1].find('.bar-out').attributes('style')).toContain('height: 1%')
    expect(wrapper.find('.legend').exists()).toBe(true)
    expect(wrapper.html()).toContain('Traffic In')
  })

  it('renders el-empty when history is empty and warns on fetch failure', async () => {
    mocks.elMessage.mockClear()
    mocks.getProxyTraffic.mockResolvedValueOnce({
      name: 'empty',
      unit: 'bytes',
      granularity: 'day',
      history: [],
    })

    const emptyWrapper = mount(Traffic, {
      props: { proxyName: 'empty' },
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()
    expect(emptyWrapper.find('.el-empty-stub').text()).toBe('No traffic data')

    mocks.getProxyTraffic.mockRejectedValueOnce(new Error('HTTP 500'))
    mount(Traffic, {
      props: { proxyName: 'broken' },
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()
    expect(mocks.elMessage).toHaveBeenCalledWith(
      expect.objectContaining({ type: 'warning' }),
    )
  })
})
