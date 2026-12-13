import { defineComponent, reactive } from 'vue'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { flushPromises, mount } from '@vue/test-utils'

const mocks = vi.hoisted(() => ({
  push: vi.fn(),
  replace: vi.fn(),
  back: vi.fn(),
  listStoreVisitors: vi.fn(),
  getStoreVisitor: vi.fn(),
  getVisitorConfig: vi.fn(),
  deleteStoreVisitor: vi.fn(),
  elMessage: Object.assign(vi.fn(), {
    success: vi.fn(),
    warning: vi.fn(),
    error: vi.fn(),
  }),
}))

const routeState = reactive({
  path: '/visitors',
  params: {} as Record<string, string>,
  query: {} as Record<string, string>,
})

vi.mock('vue-router', () => ({
  useRouter: () => ({
    push: mocks.push,
    replace: mocks.replace,
    back: mocks.back,
  }),
  useRoute: () => routeState,
}))

vi.mock('../src/api/frpc', () => ({
  listStoreVisitors: mocks.listStoreVisitors,
  getStoreVisitor: mocks.getStoreVisitor,
  getVisitorConfig: mocks.getVisitorConfig,
  deleteStoreVisitor: mocks.deleteStoreVisitor,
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

import VisitorList from '../src/views/VisitorList.vue'
import VisitorDetail from '../src/views/VisitorDetail.vue'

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
  FilterDropdown: defineComponent({
    props: { modelValue: String, options: Array },
    emits: ['update:modelValue'],
    template: `
      <select class="filter-dropdown-stub" :value="modelValue" @change="$emit('update:modelValue', $event.target.value)">
        <option value="">All</option>
        <option v-for="opt in options" :key="opt.value" :value="opt.value">{{ opt.label }}</option>
      </select>
    `,
  }),
  PopoverMenu: {
    template: '<div class="popover-menu-stub"><slot name="trigger" /><slot /></div>',
  },
  PopoverMenuItem: defineComponent({
    props: { danger: Boolean },
    emits: ['click'],
    template: `<button class="popover-item-stub" :class="{ danger }" @click="$emit('click')"><slot /></button>`,
  }),
  ConfirmDialog: defineComponent({
    props: { modelValue: Boolean, title: String, message: String },
    emits: ['update:modelValue', 'confirm', 'cancel'],
    template: `
      <div v-if="modelValue" class="confirm-dialog-stub" :data-title="title">
        <span class="confirm-msg">{{ message }}</span>
        <button class="confirm-yes" @click="$emit('confirm')">Yes</button>
        <button class="confirm-no" @click="$emit('cancel')">No</button>
      </div>
    `,
  }),
  VisitorFormLayout: defineComponent({
    props: { modelValue: Object, readonly: Boolean },
    template: `<div class="visitor-form-layout-stub" :data-readonly="String(readonly)" :data-name="modelValue?.name" />`,
  }),
}

describe('frpc VisitorList and VisitorDetail views', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    mocks.push.mockReset()
    mocks.replace.mockReset()
    mocks.back.mockReset()
    mocks.listStoreVisitors.mockReset()
    mocks.getStoreVisitor.mockReset()
    mocks.getVisitorConfig.mockReset()
    mocks.deleteStoreVisitor.mockReset()
    mocks.elMessage.mockReset()
    mocks.elMessage.success.mockReset()
    mocks.elMessage.warning.mockReset()
    mocks.elMessage.error.mockReset()
    routeState.path = '/visitors'
    routeState.params = {}
    routeState.query = {}
  })

  it('VisitorList shows store-disabled hint when store returns 404', async () => {
    mocks.listStoreVisitors.mockRejectedValueOnce({ status: 404, message: 'Not Found' })

    const wrapper = mount(VisitorList, {
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()

    expect(wrapper.find('.store-disabled').exists()).toBe(true)
    expect(wrapper.text()).toContain('Store is not enabled')
    expect(wrapper.text()).toContain('./frpc_store.json')
  })

  it('VisitorList filters by type and search, encodes routes, and deletes without redundant fetch', async () => {
    const visitors = [
      { name: 'v/a b', type: 'stcp', stcp: { serverName: 'ssh-srv', bindPort: 6000 } },
      { name: 'dns-sudp', type: 'sudp', sudp: { serverName: 'dns-srv', bindPort: 6001 } },
      { name: 'p2p-xtcp', type: 'xtcp', xtcp: { serverName: 'p2p-srv', bindPort: 6002 } },
    ]
    mocks.listStoreVisitors.mockResolvedValue({ visitors })
    mocks.deleteStoreVisitor.mockResolvedValue({})

    const wrapper = mount(VisitorList, {
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()

    expect(mocks.listStoreVisitors).toHaveBeenCalledTimes(1)
    const cards = wrapper.findAll('.visitor-card')
    expect(cards).toHaveLength(3)
    expect(cards[0].find('.card-meta').text()).toBe('ssh-srv')
    expect(cards[1].find('.card-meta').text()).toBe('dns-srv')
    expect(cards[2].find('.card-meta').text()).toBe('p2p-srv')

    // Click card navigates to detail with encodeURIComponent
    await cards[0].trigger('click')
    expect(mocks.push).toHaveBeenCalledWith('/visitors/detail/v%2Fa%20b')

    // Edit action navigates to edit with encodeURIComponent
    await cards[0].findAll('.popover-item-stub')[0].trigger('click')
    expect(mocks.push).toHaveBeenCalledWith('/visitors/v%2Fa%20b/edit')

    // Filter by type
    await wrapper.find('.filter-dropdown-stub').setValue('xtcp')
    expect(wrapper.findAll('.visitor-card')).toHaveLength(1)
    expect(wrapper.find('.visitor-name').text()).toBe('p2p-xtcp')

    // Reset type filter and search case-insensitively
    await wrapper.find('.filter-dropdown-stub').setValue('')
    await wrapper.find('.el-input-stub').setValue('SUDP')
    expect(wrapper.findAll('.visitor-card')).toHaveLength(1)
    expect(wrapper.find('.visitor-name').text()).toBe('dns-sudp')

    // Clear search and test delete confirmation (should refresh storeVisitors once via deleteVisitor, not twice)
    await wrapper.find('.el-input-stub').setValue('')
    await wrapper.findAll('.visitor-card')[0].findAll('.popover-item-stub')[1].trigger('click')
    expect(wrapper.find('.confirm-dialog-stub').exists()).toBe(true)

    await wrapper.find('.confirm-yes').trigger('click')
    await flushPromises()

    expect(mocks.deleteStoreVisitor).toHaveBeenCalledWith('v/a b')
    expect(mocks.elMessage.success).toHaveBeenCalledWith('Visitor deleted')
    // 1 initial mount fetch + 1 refresh inside store.deleteVisitor = 2 total (no redundant fetchData)
    expect(mocks.listStoreVisitors).toHaveBeenCalledTimes(2)

    // Delete error toast keeps dialog error reported
    mocks.deleteStoreVisitor.mockRejectedValueOnce(new Error('delete boom'))
    await wrapper.findAll('.visitor-card')[0].findAll('.popover-item-stub')[1].trigger('click')
    await wrapper.find('.confirm-yes').trigger('click')
    await flushPromises()
    expect(mocks.elMessage.error).toHaveBeenCalledWith('Delete failed: delete boom')
  })

  it('VisitorDetail renders config with store edit button, distinguishes 404 vs 500 errors, and reacts to route changes', async () => {
    routeState.params = { name: 'v/1' }
    mocks.getVisitorConfig.mockResolvedValueOnce({
      name: 'v/1',
      type: 'stcp',
      stcp: { serverName: 'srv1', bindPort: 6000 },
    })
    mocks.getStoreVisitor.mockResolvedValueOnce({
      name: 'v/1',
      type: 'stcp',
      stcp: { serverName: 'srv1', bindPort: 6000 },
    })

    const wrapper = mount(VisitorDetail, {
      global: { stubs: commonStubs, directives: { loading: {} } },
    })
    await flushPromises()

    expect(wrapper.find('.detail-title').text()).toBe('v/1')
    expect(wrapper.find('.header-subtitle').text()).toContain('STCP')
    expect(wrapper.find('.visitor-form-layout-stub').attributes('data-readonly')).toBe('true')
    const editBtn = wrapper.find('.header-actions .action-btn-stub')
    expect(editBtn.exists()).toBe(true)
    await editBtn.trigger('click')
    expect(mocks.push).toHaveBeenCalledWith('/visitors/v%2F1/edit')

    // Reactive route param change to a non-existent (404) visitor
    mocks.getVisitorConfig.mockRejectedValueOnce({ status: 404, message: 'Not found' })
    routeState.params = { name: 'missing-visitor' }
    await flushPromises()

    expect(wrapper.find('.not-found').exists()).toBe(true)
    expect(wrapper.find('.load-error').exists()).toBe(false)
    expect(wrapper.find('.not-found').text()).toContain('missing-visitor')

    // Reactive route param change to a 500/network error shows load-error, NOT not-found
    mocks.getVisitorConfig.mockRejectedValueOnce({ status: 500, message: 'internal server error' })
    routeState.params = { name: 'err-visitor' }
    await flushPromises()

    expect(wrapper.find('.not-found').exists()).toBe(false)
    expect(wrapper.find('.load-error').exists()).toBe(true)
    expect(wrapper.find('.load-error').text()).toContain('Failed to load visitor')
    expect(wrapper.find('.load-error').text()).toContain('internal server error')
    expect(mocks.elMessage.error).toHaveBeenCalledWith('Failed to load visitor: internal server error')
  })
})
