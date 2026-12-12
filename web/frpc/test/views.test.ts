import { defineComponent } from 'vue'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { flushPromises, mount } from '@vue/test-utils'

const mocks = vi.hoisted(() => ({
  push: vi.fn(),
  replace: vi.fn(),
  back: vi.fn(),
  route: {
    path: '/proxies',
    params: {} as Record<string, string>,
    query: {} as Record<string, string>,
  },
  leaveHooks: [] as Array<() => Promise<boolean | undefined> | boolean | undefined>,
  getStatus: vi.fn(),
  listStoreProxies: vi.fn(),
  getStoreProxy: vi.fn(),
  createStoreProxy: vi.fn(),
  updateStoreProxy: vi.fn(),
  deleteStoreProxy: vi.fn(),
  getProxyConfig: vi.fn(),
  getStoreVisitor: vi.fn(),
  listStoreVisitors: vi.fn(),
  createStoreVisitor: vi.fn(),
  updateStoreVisitor: vi.fn(),
  getConfig: vi.fn(),
  putConfig: vi.fn(),
  reloadConfig: vi.fn(),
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
    onBeforeRouteLeave: (fn: () => Promise<boolean | undefined>) => {
      mocks.leaveHooks.push(fn)
    },
  }
})

vi.mock('../src/api/frpc', () => ({
  getStatus: mocks.getStatus,
  listStoreProxies: mocks.listStoreProxies,
  getStoreProxy: mocks.getStoreProxy,
  createStoreProxy: mocks.createStoreProxy,
  updateStoreProxy: mocks.updateStoreProxy,
  deleteStoreProxy: mocks.deleteStoreProxy,
  getProxyConfig: mocks.getProxyConfig,
  getStoreVisitor: mocks.getStoreVisitor,
  listStoreVisitors: mocks.listStoreVisitors,
  createStoreVisitor: mocks.createStoreVisitor,
  updateStoreVisitor: mocks.updateStoreVisitor,
  getConfig: mocks.getConfig,
  putConfig: mocks.putConfig,
  reloadConfig: mocks.reloadConfig,
}))

vi.mock('../src/composables/useResponsive', async () => {
  const vue = await import('vue')
  return {
    useResponsive: () => ({ isMobile: vue.ref(false) }),
  }
})

vi.mock('element-plus', async (importOriginal) => {
  const actual = await importOriginal<typeof import('element-plus')>()
  return {
    ...actual,
    ElMessage: mocks.elMessage,
  }
})

import ProxyList from '../src/views/ProxyList.vue'
import ProxyDetail from '../src/views/ProxyDetail.vue'
import ProxyEdit from '../src/views/ProxyEdit.vue'
import VisitorEdit from '../src/views/VisitorEdit.vue'
import ClientConfigure from '../src/views/ClientConfigure.vue'
import { useProxyStore } from '../src/stores/proxy'

const commonStubs = {
  'el-icon': { template: '<span><slot /></span>' },
  'el-input': defineComponent({
    props: { modelValue: String, placeholder: String },
    emits: ['update:modelValue'],
    template: `<input class="el-input-stub" :value="modelValue" @input="$emit('update:modelValue', $event.target.value)" />`,
  }),
  'router-link': defineComponent({
    props: { to: { type: String, required: true } },
    template: '<a class="router-link-stub" :href="to"><slot /></a>',
  }),
  ActionButton: defineComponent({
    props: { loading: Boolean },
    emits: ['click'],
    template: `<button class="action-btn-stub" :disabled="loading" @click="$emit('click')"><slot /></button>`,
  }),
  ConfirmDialog: defineComponent({
    props: { modelValue: Boolean, title: String, message: String },
    emits: ['update:modelValue', 'confirm', 'cancel'],
    template: `
      <div v-if="modelValue" class="confirm-dialog-stub" :data-title="title">
        <button class="confirm-yes" @click="$emit('confirm')">Yes</button>
        <button class="confirm-no" @click="$emit('cancel')">No</button>
      </div>
    `,
  }),
  FilterDropdown: { template: '<div class="filter-dropdown-stub" />' },
  StatusPills: defineComponent({
    props: { modelValue: String, items: Array },
    emits: ['update:modelValue'],
    template: `<div class="status-pills-stub"><button class="filter-running" @click="$emit('update:modelValue', 'running')" /></div>`,
  }),
  ProxyCard: defineComponent({
    props: { proxy: Object, showActions: Boolean },
    emits: ['click', 'edit', 'toggle', 'delete'],
    template: `
      <div class="proxy-card-stub" :data-name="proxy.name">
        <button class="card-click" @click="$emit('click', proxy)" />
        <button class="card-toggle" @click="$emit('toggle', proxy, false)" />
        <button class="card-delete" @click="$emit('delete', proxy)" />
      </div>
    `,
  }),
  ProxyFormLayout: { template: '<div class="proxy-form-layout-stub" />' },
  VisitorFormLayout: { template: '<div class="visitor-form-layout-stub" />' },
}

describe('frpc ProxyList and ProxyDetail views', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    mocks.push.mockReset()
    mocks.replace.mockReset()
    mocks.back.mockReset()
    mocks.leaveHooks.length = 0
    mocks.route.params = {}
    mocks.route.query = {}
    mocks.elMessage.mockReset()
    mocks.elMessage.success.mockReset()
    mocks.elMessage.warning.mockReset()
    mocks.elMessage.error.mockReset()
  })

  it('ProxyList switches tabs, filters runtime proxies, and handles store toggle/delete errors', async () => {
    mocks.getStatus.mockResolvedValue({
      tcp: [
        {
          name: 'ssh-run',
          type: 'tcp',
          status: 'running',
          err: '',
          local_addr: '127.0.0.1:22',
          remote_addr: ':6000',
          plugin: '',
          source: 'store',
        },
        {
          name: 'web-err',
          type: 'http',
          status: 'error',
          err: 'bind failed',
          local_addr: '127.0.0.1:80',
          remote_addr: 'app.local:80',
          plugin: '',
        },
      ],
    })
    mocks.listStoreProxies.mockResolvedValue({
      proxies: [{ name: 'ssh-run', type: 'tcp', tcp: { localPort: 22 } }],
    })

    const wrapper = mount(ProxyList, {
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()

    expect(wrapper.findAll('.proxy-card-stub')).toHaveLength(2)

    await wrapper.find('.filter-running').trigger('click')
    expect(wrapper.findAll('.proxy-card-stub')).toHaveLength(1)
    expect(wrapper.find('.proxy-card-stub').attributes('data-name')).toBe('ssh-run')

    // Switch to Store tab
    await wrapper.findAll('.tab-btn')[1].trigger('click')
    expect(mocks.replace).toHaveBeenCalledWith({ query: { tab: 'store' } })

    mocks.route.query = { tab: 'store' }
    const storeWrapper = mount(ProxyList, {
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()

    mocks.getStoreProxy.mockRejectedValueOnce(new Error('toggle boom'))
    await storeWrapper.find('.card-toggle').trigger('click')
    await flushPromises()
    expect(mocks.elMessage.error).toHaveBeenCalledWith(
      'Operation failed: toggle boom',
    )

    mocks.deleteStoreProxy.mockRejectedValueOnce(new Error('delete boom'))
    await storeWrapper.find('.card-delete').trigger('click')
    await storeWrapper.find('.confirm-yes').trigger('click')
    await flushPromises()
    expect(mocks.elMessage.error).toHaveBeenCalledWith(
      'Delete failed: delete boom',
    )
  })

  it('ProxyDetail falls back to disabled config definition and renders error banner or not-found', async () => {
    mocks.route.params = { name: 'disabled-ssh' }
    mocks.getStatus.mockResolvedValueOnce({ tcp: [] })
    mocks.getProxyConfig.mockResolvedValueOnce({
      name: 'disabled-ssh',
      type: 'tcp',
      tcp: { enabled: false, localPort: 22, remotePort: 6022 },
    })
    mocks.getStoreProxy.mockResolvedValueOnce({
      name: 'disabled-ssh',
      type: 'tcp',
      tcp: { enabled: false, localPort: 22 },
    })

    const wrapper = mount(ProxyDetail, {
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()

    expect(wrapper.find('.detail-title').text()).toBe('disabled-ssh')
    expect(wrapper.find('.status-pill').text()).toContain('disabled')
    expect(wrapper.html()).toContain('Source: store')

    // Missing proxy renders not-found
    mocks.route.params = { name: 'missing' }
    mocks.getStatus.mockResolvedValueOnce({ tcp: [] })
    mocks.getProxyConfig.mockRejectedValueOnce(new Error('404'))
    mocks.getStoreProxy.mockRejectedValueOnce(new Error('404'))
    const missingWrapper = mount(ProxyDetail, {
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()
    expect(missingWrapper.find('.not-found').exists()).toBe(true)

    // Runtime proxy with error shows error-banner
    mocks.route.params = { name: 'broken' }
    mocks.getStatus.mockResolvedValueOnce({
      tcp: [
        {
          name: 'broken',
          type: 'tcp',
          status: 'error',
          err: 'connection refused',
          local_addr: '127.0.0.1:22',
          remote_addr: ':6000',
          plugin: '',
        },
      ],
    })
    mocks.getProxyConfig.mockRejectedValueOnce(new Error('404'))
    mocks.getStoreProxy.mockRejectedValueOnce(new Error('404'))
    const errWrapper = mount(ProxyDetail, {
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()
    expect(errWrapper.find('.error-banner').text()).toContain('connection refused')
  })
})

describe('frpc ProxyEdit, VisitorEdit, and ClientConfigure views', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    mocks.push.mockReset()
    mocks.leaveHooks.length = 0
    mocks.route.params = {}
    mocks.route.query = {}
    mocks.elMessage.mockReset()
    mocks.elMessage.success.mockReset()
    mocks.elMessage.warning.mockReset()
    mocks.elMessage.error.mockReset()
  })

  it('ProxyEdit validates form rules, blocks dirty navigation, and handles load failure', async () => {
    let capturedRules: Record<string, any[]> = {}
    let validatePasses = false
    const elFormStub = defineComponent({
      props: { model: Object, rules: Object },
      setup(props, { expose }) {
        capturedRules = (props.rules || {}) as Record<string, any[]>
        expose({
          validate: () =>
            validatePasses ? Promise.resolve() : Promise.reject(new Error('invalid')),
        })
        return {}
      },
      template: '<form class="el-form-stub"><slot /></form>',
    })

    const wrapper = mount(ProxyEdit, {
      global: {
        stubs: { ...commonStubs, 'el-form': elFormStub },
        directives: { loading: {} },
      },
    })
    await flushPromises()

    // Test custom validators directly via capturedRules
    const runValidator = (rule: any, value: unknown) =>
      new Promise<string | null>((resolve) => {
        rule.validator(rule, value, (err?: Error) =>
          resolve(err ? err.message : null),
        )
      })

    await expect(runValidator(capturedRules.localPort[0], undefined)).resolves.toBe(
      'Local port is required',
    )
    await expect(runValidator(capturedRules.localPort[0], 8080)).resolves.toBeNull()

    ;(wrapper.vm as unknown as { form: { type: string; healthCheckType: string } }).form.type =
      'http'
    await expect(runValidator(capturedRules.customDomains[0], [])).resolves.toBe(
      'Custom domains or subdomain is required',
    )
    ;(wrapper.vm as unknown as { form: { healthCheckType: string } }).form.healthCheckType =
      'http'
    await expect(runValidator(capturedRules.healthCheckPath[0], '')).resolves.toBe(
      'Path is required for HTTP health check',
    )

    // Save fails validation
    const saveBtn = wrapper.findAll('.action-btn-stub')[1]
    await saveBtn.trigger('click')
    expect(mocks.elMessage.warning).toHaveBeenCalledWith('Please fix the form errors')

    // Unsaved changes guard blocks until cancelled/confirmed
    const leavePromise = mocks.leaveHooks[0]()
    await wrapper.vm.$nextTick()
    expect(wrapper.find('.confirm-dialog-stub').exists()).toBe(true)
    await wrapper.find('.confirm-no').trigger('click')
    await expect(leavePromise).resolves.toBe(false)

    // Valid create saves and navigates
    validatePasses = true
    mocks.createStoreProxy.mockResolvedValueOnce({ name: 'p1', type: 'http' })
    mocks.listStoreProxies.mockResolvedValueOnce({ proxies: [] })
    await saveBtn.trigger('click')
    await flushPromises()
    expect(mocks.elMessage.success).toHaveBeenCalledWith('Proxy created')
    expect(mocks.push).toHaveBeenCalledWith('/proxies?tab=store')

    // Load failure redirects in edit mode
    mocks.route.params = { name: 'broken' }
    mocks.getStoreProxy.mockRejectedValueOnce(new Error('not found'))
    mount(ProxyEdit, {
      global: {
        stubs: { ...commonStubs, 'el-form': elFormStub },
        directives: { loading: {} },
      },
    })
    await flushPromises()
    expect(mocks.elMessage.error).toHaveBeenCalledWith('Failed to load proxy: not found')
  })

  it('VisitorEdit enforces sudp/stcp bindPort and virtual_net validators and handles load error', async () => {
    let capturedRules: Record<string, any[]> = {}
    const elFormStub = defineComponent({
      props: { model: Object, rules: Object },
      setup(props, { expose }) {
        capturedRules = (props.rules || {}) as Record<string, any[]>
        expose({ validate: () => Promise.resolve() })
        return {}
      },
      template: '<form class="el-form-stub"><slot /></form>',
    })

    const wrapper = mount(VisitorEdit, {
      global: {
        stubs: { ...commonStubs, 'el-form': elFormStub },
        directives: { loading: {} },
      },
    })
    await flushPromises()

    const runValidator = (rule: any, value: unknown) =>
      new Promise<string | null>((resolve) => {
        rule.validator(rule, value, (err?: Error) =>
          resolve(err ? err.message : null),
        )
      })

    const vmForm = (
      wrapper.vm as unknown as {
        form: { type: string; pluginType: string }
      }
    ).form

    vmForm.type = 'stcp'
    await expect(runValidator(capturedRules.bindPort[1], 0)).resolves.toBe(
      'Bind port cannot be 0',
    )
    await expect(runValidator(capturedRules.bindPort[1], -1)).resolves.toBeNull()
    await expect(runValidator(capturedRules.bindPort[1], 70000)).resolves.toBe(
      'Bind port must be less than or equal to 65535',
    )

    vmForm.type = 'sudp'
    await expect(runValidator(capturedRules.bindPort[1], -1)).resolves.toBe(
      'SUDP bind port must be greater than 0',
    )
    await expect(runValidator(capturedRules.bindPort[1], 6000)).resolves.toBeNull()

    vmForm.type = 'xtcp'
    vmForm.pluginType = 'virtual_net'
    await expect(
      runValidator(capturedRules.pluginDestinationIP[0], '   '),
    ).resolves.toBe('Destination IP is required for virtual_net')
    await expect(
      runValidator(capturedRules.pluginDestinationIP[0], '10.0.0.2'),
    ).resolves.toBeNull()

    // Edit mode load failure redirects
    mocks.route.params = { name: 'missing-v' }
    mocks.getStoreVisitor.mockRejectedValueOnce(new Error('404'))
    mount(VisitorEdit, {
      global: {
        stubs: { ...commonStubs, 'el-form': elFormStub },
        directives: { loading: {} },
      },
    })
    await flushPromises()
    expect(mocks.elMessage.error).toHaveBeenCalledWith('Failed to load visitor: 404')
    expect(mocks.push).toHaveBeenCalledWith('/visitors')
  })

  it('ClientConfigure blocks whitespace-only config and runs save -> reload flow', async () => {
    mocks.getConfig.mockResolvedValueOnce('   ')
    const wrapper = mount(ClientConfigure, {
      global: { stubs: commonStubs },
    })
    await flushPromises()

    await wrapper.find('.action-btn-stub').trigger('click')
    await wrapper.find('.confirm-yes').trigger('click')
    expect(mocks.elMessage.warning).toHaveBeenCalledWith(
      'Configuration content cannot be empty!',
    )
    expect(mocks.putConfig).not.toHaveBeenCalled()

    await wrapper.find('input.el-input-stub').setValue('serverPort = 7000')
    mocks.putConfig.mockResolvedValueOnce(undefined)
    mocks.reloadConfig.mockResolvedValueOnce(undefined)
    await wrapper.find('.confirm-yes').trigger('click')
    await flushPromises()
    expect(mocks.putConfig).toHaveBeenCalledWith('serverPort = 7000')
    expect(mocks.reloadConfig).toHaveBeenCalledTimes(1)
    expect(mocks.elMessage.success).toHaveBeenCalledWith(
      'Configuration updated and reloaded successfully',
    )

    // Keep pinia active store usage lint-clean
    expect(useProxyStore()).toBeDefined()
  })
})
