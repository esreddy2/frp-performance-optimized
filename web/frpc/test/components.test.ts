import { defineComponent, reactive } from 'vue'
import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import ConfigField from '../src/components/ConfigField.vue'
import ConfigSection from '../src/components/ConfigSection.vue'
import KeyValueEditor from '../src/components/KeyValueEditor.vue'
import ProxyCard from '../src/components/ProxyCard.vue'
import StatusPills from '../src/components/StatusPills.vue'
import StringListEditor from '../src/components/StringListEditor.vue'
import ProxyBackendSection from '../src/components/proxy-form/ProxyBackendSection.vue'
import VisitorConnectionSection from '../src/components/visitor-form/VisitorConnectionSection.vue'
import VisitorFormLayout from '../src/components/visitor-form/VisitorFormLayout.vue'
import { createDefaultProxyForm, createDefaultVisitorForm } from '../src/types'

const elInputStub = defineComponent({
  props: {
    modelValue: { type: [String, Number], default: '' },
    placeholder: { type: String, default: '' },
    disabled: Boolean,
    type: { type: String, default: 'text' },
  },
  emits: ['update:modelValue'],
  template: `<input class="el-input-stub" :type="type" :value="modelValue" :placeholder="placeholder" :disabled="disabled" @input="$emit('update:modelValue', $event.target.value)" />`,
})

const elFormItemStub = defineComponent({
  props: { label: String, prop: String },
  template: '<div class="el-form-item-stub" :data-label="label"><slot /></div>',
})

const elSwitchStub = defineComponent({
  props: { modelValue: Boolean, disabled: Boolean, size: String },
  emits: ['update:modelValue'],
  template: `<input type="checkbox" class="el-switch-stub" :checked="modelValue" :disabled="disabled" @change="$emit('update:modelValue', $event.target.checked)" />`,
})

describe('frpc ConfigField non-numeric modes', () => {
  it('renders text, switch, password, kv, and tags modes and readonly password mask', async () => {
    const textWrapper = mount(ConfigField, {
      props: { label: 'Local IP', type: 'text', modelValue: '127.0.0.1' },
      global: { stubs: { 'el-form-item': elFormItemStub, 'el-input': elInputStub } },
    })
    await textWrapper.find('input').setValue('10.0.0.2')
    expect(textWrapper.emitted('update:modelValue')).toEqual([['10.0.0.2']])

    const switchWrapper = mount(ConfigField, {
      props: {
        label: 'Encryption',
        type: 'switch',
        modelValue: false,
        tip: 'Encrypt tunnel',
      },
      global: { stubs: { 'el-form-item': elFormItemStub, 'el-switch': elSwitchStub } },
    })
    expect(switchWrapper.find('.config-field-switch-tip').text()).toBe('Encrypt tunnel')
    await switchWrapper.find('input').setValue(true)
    expect(switchWrapper.emitted('update:modelValue')).toEqual([[true]])

    const readonlyPw = mount(ConfigField, {
      props: { label: 'Secret', type: 'password', modelValue: 's3cr3t', readonly: true },
      global: { stubs: { 'el-input': elInputStub } },
    })
    expect((readonlyPw.find('input').element as HTMLInputElement).value).toBe('••••••')

    const readonlySelect = mount(ConfigField, {
      props: {
        label: 'Mode',
        type: 'select',
        modelValue: 'v2',
        readonly: true,
        options: [
          { label: 'Version 1', value: 'v1' },
          { label: 'Version 2', value: 'v2' },
        ],
      },
      global: { stubs: { 'el-input': elInputStub } },
    })
    expect((readonlySelect.find('input').element as HTMLInputElement).value).toBe('Version 2')
  })

  it('filters select options in PopoverMenu slot and forwards kv/tags emits', async () => {
    const popoverStub = defineComponent({
      props: { modelValue: [String, Number], displayValue: String },
      emits: ['update:modelValue'],
      template: `<div class="popover-stub" :data-display="displayValue"><slot filter-text="soc" /></div>`,
    })
    const popoverItemStub = defineComponent({
      props: { value: [String, Number] },
      template: '<div class="popover-item-stub" :data-value="value"><slot /></div>',
    })

    const selectWrapper = mount(ConfigField, {
      props: {
        label: 'Plugin',
        type: 'select',
        modelValue: 'socks5',
        options: [
          { label: 'HTTP Proxy', value: 'http_proxy' },
          { label: 'SOCKS5 Proxy', value: 'socks5' },
        ],
      },
      global: {
        stubs: {
          'el-form-item': elFormItemStub,
          PopoverMenu: popoverStub,
          PopoverMenuItem: popoverItemStub,
        },
      },
    })
    const items = selectWrapper.findAll('.popover-item-stub')
    expect(items).toHaveLength(1)
    expect(items[0].attributes('data-value')).toBe('socks5')
    expect(selectWrapper.find('.popover-stub').attributes('data-display')).toBe('SOCKS5 Proxy')

    const kvWrapper = mount(ConfigField, {
      props: { label: 'Headers', type: 'kv', modelValue: [{ key: 'A', value: '1' }] },
      global: { stubs: { 'el-form-item': elFormItemStub, 'el-input': elInputStub } },
    })
    await kvWrapper.find('.kv-add-btn').trigger('click')
    expect(kvWrapper.emitted('update:modelValue')).toEqual([
      [[{ key: 'A', value: '1' }, { key: '', value: '' }]],
    ])

    const tagsWrapper = mount(ConfigField, {
      props: { label: 'Domains', type: 'tags', modelValue: ['a.example.com'] },
      global: { stubs: { 'el-form-item': elFormItemStub, 'el-input': elInputStub } },
    })
    await tagsWrapper.find('.list-add-btn').trigger('click')
    expect(tagsWrapper.emitted('update:modelValue')).toEqual([
      [['a.example.com', '']],
    ])
  })
})

describe('frpc ConfigSection, KeyValueEditor, StringListEditor, ProxyCard, StatusPills', () => {
  it('ConfigSection manages collapsible state, not-configured badge, and async hasValue auto-expand', async () => {
    const wrapper = mount(ConfigSection, {
      props: { title: 'Metadata', collapsible: true, readonly: true, hasValue: false },
      slots: { default: '<div class="inner">Body</div>' },
      global: { stubs: { 'el-icon': { template: '<span><slot /></span>' } } },
    })

    expect(wrapper.find('.not-configured-badge').text()).toBe('Not configured')
    expect(wrapper.find('.collapse-arrow').exists()).toBe(false)
    expect(wrapper.find('.collapse-wrapper').classes()).not.toContain('expanded')

    await wrapper.find('.section-header').trigger('click')
    expect(wrapper.find('.collapse-wrapper').classes()).not.toContain('expanded')

    await wrapper.setProps({ hasValue: true })
    expect(wrapper.find('.collapse-wrapper').classes()).toContain('expanded')
    expect(wrapper.find('.collapse-arrow').exists()).toBe(true)

    await wrapper.find('.section-header').trigger('click')
    expect(wrapper.find('.collapse-wrapper').classes()).not.toContain('expanded')
    expect(wrapper.html()).toContain('Metadata')
  })

  it('KeyValueEditor and StringListEditor support readonly dash, inline SVGs, and immutable updates', async () => {
    const kvReadonlyEmpty = mount(KeyValueEditor, {
      props: { modelValue: [], readonly: true },
    })
    expect(kvReadonlyEmpty.find('.kv-empty').text()).toBe('—')

    const kvEditable = mount(KeyValueEditor, {
      props: { modelValue: [{ key: 'env', value: 'prod' }] },
      global: { stubs: { 'el-input': elInputStub } },
    })
    expect(kvEditable.findAll('svg')).toHaveLength(2)
    await kvEditable.findAll('input')[1].setValue('staging')
    expect(kvEditable.emitted('update:modelValue')?.[0]).toEqual([
      [{ key: 'env', value: 'staging' }],
    ])
    await kvEditable.find('.kv-remove-btn').trigger('click')
    expect(kvEditable.emitted('update:modelValue')?.[1]).toEqual([[]])

    const listReadonlyEmpty = mount(StringListEditor, {
      props: { modelValue: [], readonly: true },
    })
    expect(listReadonlyEmpty.find('.list-empty').text()).toBe('—')

    const listEditable = mount(StringListEditor, {
      props: { modelValue: ['one', 'two'] },
      global: { stubs: { 'el-input': elInputStub } },
    })
    expect(listEditable.findAll('svg')).toHaveLength(3)
    await listEditable.findAll('input')[0].setValue('updated')
    expect(listEditable.emitted('update:modelValue')?.[0]).toEqual([
      ['updated', 'two'],
    ])
    await listEditable.findAll('.item-remove')[1].trigger('click')
    expect(listEditable.emitted('update:modelValue')?.[1]).toEqual([['one']])
  })

  it('ProxyCard formats plugin vs local_addr, error state, and stops propagation on actions', async () => {
    const proxy = {
      name: 'web',
      type: 'http',
      status: 'error',
      err: 'port in use',
      local_addr: '127.0.0.1:80',
      remote_addr: 'app.example.com:80',
      plugin: 'static_file',
      source: 'store' as const,
    }
    const wrapper = mount(ProxyCard, {
      props: { proxy, showSource: true, showActions: true },
      global: {
        stubs: {
          'el-icon': { template: '<span><slot /></span>' },
          ActionButton: { template: '<button><slot /></button>' },
          PopoverMenu: { template: '<div class="menu"><slot name="trigger" /><slot /></div>' },
          PopoverMenuItem: defineComponent({
            emits: ['click'],
            template: '<button class="menu-item" @click="$emit(\'click\')"><slot /></button>',
          }),
        },
      },
    })

    expect(wrapper.find('.proxy-card').classes()).toContain('has-error')
    expect(wrapper.find('.status-pill').classes()).toContain('error')
    expect(wrapper.find('.card-address').text()).toContain('app.example.com:80 → plugin:static_file')
    expect(wrapper.find('.source-label').text()).toBe('store')
    expect(wrapper.html()).toContain('plugin:static_file')

    const items = wrapper.findAll('.menu-item')
    await items[0].trigger('click')
    await items[1].trigger('click')
    await items[2].trigger('click')

    expect(wrapper.emitted('toggle')).toEqual([[proxy, false]])
    expect(wrapper.emitted('edit')).toEqual([[proxy]])
    expect(wrapper.emitted('delete')).toEqual([[proxy]])
    expect(wrapper.emitted('click')).toBeUndefined()

    await wrapper.find('.proxy-card').trigger('click')
    expect(wrapper.emitted('click')).toEqual([[proxy]])
  })

  it('StatusPills computes status counts and emits selected status', async () => {
    const wrapper = mount(StatusPills, {
      props: {
        modelValue: '',
        items: [
          { status: 'running' },
          { status: 'running' },
          { status: 'error' },
          { status: 'waiting' },
        ],
      },
    })

    const pills = wrapper.findAll('button.pill')
    expect(pills.map((p) => p.text())).toEqual([
      'All 4',
      'Running 2',
      'Error 1',
      'Waiting 1',
    ])
    expect(pills[0].classes()).toContain('active')

    await pills[1].trigger('click')
    expect(wrapper.emitted('update:modelValue')).toEqual([['running']])
  })
})

describe('frpc ProxyBackendSection and Visitor form layout', () => {
  it('ProxyBackendSection switches direct/plugin and preserves initial pluginConfig during hydration', async () => {
    const form = reactive(createDefaultProxyForm())
    form.pluginType = 'static_file'
    form.pluginConfig = { localPath: '/srv/data' }

    const wrapper = mount(ProxyBackendSection, {
      props: { modelValue: form },
      global: {
        stubs: {
          'el-form-item': elFormItemStub,
          'el-radio-group': defineComponent({
            props: { modelValue: String },
            emits: ['update:modelValue'],
            template: `<div class="radio-group"><button class="to-direct" @click="$emit('update:modelValue', 'direct')" /><button class="to-plugin" @click="$emit('update:modelValue', 'plugin')" /><slot /></div>`,
          }),
          'el-radio': { template: '<span><slot /></span>' },
          ConfigField: defineComponent({
            props: { label: String, modelValue: [String, Number, Boolean, Array] },
            template: '<div class="cfg-field" :data-label="label" :data-val="String(modelValue ?? \'\')" />',
          }),
        },
      },
    })

    await wrapper.vm.$nextTick()
    expect(form.pluginConfig).toEqual({ localPath: '/srv/data' })
    expect(wrapper.find('[data-label="Local Path"]').attributes('data-val')).toBe('/srv/data')

    await wrapper.find('.to-direct').trigger('click')
    expect(form.pluginType).toBe('')
    expect(form.pluginConfig).toEqual({})

    await wrapper.find('.to-plugin').trigger('click')
    expect(form.pluginType).toBe('http2https')
  })

  it('VisitorFormLayout and VisitorConnectionSection adapt to sudp vs xtcp types', async () => {
    const form = reactive(createDefaultVisitorForm())
    form.type = 'sudp'

    const wrapper = mount(VisitorFormLayout, {
      props: { modelValue: form },
      global: {
        stubs: {
          ConfigSection: { template: '<div class="sec"><slot /></div>' },
          VisitorBaseSection: { template: '<div class="v-base" />' },
          VisitorPluginSection: { template: '<div class="v-plugin" />' },
          VisitorTransportSection: { template: '<div class="v-transport" />' },
          VisitorXtcpSection: { template: '<div class="v-xtcp" />' },
          ConfigField: defineComponent({
            props: { label: String, min: Number, tip: String },
            template: '<div class="v-field" :data-label="label" :data-min="min ?? \'\'" :data-tip="tip ?? \'\'" />',
          }),
        },
      },
    })

    expect(wrapper.find('.v-plugin').exists()).toBe(false)
    expect(wrapper.find('.v-xtcp').exists()).toBe(false)
    const sudpBindPort = wrapper.find('[data-label="Bind Port"]')
    expect(sudpBindPort.attributes('data-min')).toBe('1')
    expect(sudpBindPort.attributes('data-tip')).toBe('')

    form.type = 'xtcp'
    await wrapper.vm.$nextTick()
    expect(wrapper.find('.v-plugin').exists()).toBe(true)
    expect(wrapper.find('.v-xtcp').exists()).toBe(true)
    const connSection = wrapper.findComponent(VisitorConnectionSection)
    expect(connSection.find('[data-label="Bind Port"]').attributes('data-min')).toBe('')
    expect(connSection.find('[data-label="Bind Port"]').attributes('data-tip')).toContain('-1')
  })
})
