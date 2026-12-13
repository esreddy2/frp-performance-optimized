import { defineComponent, reactive } from 'vue'
import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import ProxyAuthSection from '../src/components/proxy-form/ProxyAuthSection.vue'
import ProxyBaseSection from '../src/components/proxy-form/ProxyBaseSection.vue'
import ProxyFormLayout from '../src/components/proxy-form/ProxyFormLayout.vue'
import ProxyHealthSection from '../src/components/proxy-form/ProxyHealthSection.vue'
import ProxyHttpSection from '../src/components/proxy-form/ProxyHttpSection.vue'
import ProxyLoadBalanceSection from '../src/components/proxy-form/ProxyLoadBalanceSection.vue'
import ProxyMetadataSection from '../src/components/proxy-form/ProxyMetadataSection.vue'
import ProxyNatSection from '../src/components/proxy-form/ProxyNatSection.vue'
import ProxyRemoteSection from '../src/components/proxy-form/ProxyRemoteSection.vue'
import VisitorBaseSection from '../src/components/visitor-form/VisitorBaseSection.vue'
import VisitorPluginSection from '../src/components/visitor-form/VisitorPluginSection.vue'
import VisitorTransportSection from '../src/components/visitor-form/VisitorTransportSection.vue'
import VisitorXtcpSection from '../src/components/visitor-form/VisitorXtcpSection.vue'
import { createDefaultProxyForm, createDefaultVisitorForm } from '../src/types'

const elInputStub = defineComponent({
  props: {
    modelValue: { type: [String, Number], default: '' },
    placeholder: { type: String, default: '' },
    disabled: Boolean,
  },
  emits: ['update:modelValue'],
  template: `<input class="el-input-stub" :value="modelValue" :placeholder="placeholder" :disabled="disabled" @input="$emit('update:modelValue', $event.target.value)" />`,
})

const elSwitchStub = defineComponent({
  props: { modelValue: Boolean, disabled: Boolean },
  emits: ['update:modelValue'],
  template: `<input type="checkbox" class="el-switch-stub" :checked="modelValue" :disabled="disabled" @change="$emit('update:modelValue', $event.target.checked)" />`,
})

const elFormItemStub = defineComponent({
  props: { label: String, prop: String },
  template: '<div class="el-form-item-stub" :data-label="label"><slot /></div>',
})

const configFieldStub = defineComponent({
  props: {
    label: String,
    type: String,
    modelValue: [String, Number, Boolean, Array],
    readonly: Boolean,
    disabled: Boolean,
  },
  emits: ['update:modelValue'],
  template: `<div class="cfg-field" :data-label="label" :data-type="type" :data-readonly="String(readonly)" :data-disabled="String(disabled)" :data-val="JSON.stringify(modelValue ?? null)" />`,
})

const configSectionStub = defineComponent({
  props: { title: String, hasValue: Boolean, readonly: Boolean },
  template: `<div class="cfg-section" :data-title="title" :data-has-value="String(hasValue)"><slot /></div>`,
})

const globalStubs = {
  'el-input': elInputStub,
  'el-switch': elSwitchStub,
  'el-form-item': elFormItemStub,
  'el-icon': { template: '<span><slot /></span>' },
  ConfigField: configFieldStub,
  ConfigSection: configSectionStub,
}

describe('frpc proxy-form sections', () => {
  it('ProxyAuthSection switches HTTP vs SecretKey fields by proxy type', () => {
    const httpForm = reactive(createDefaultProxyForm())
    httpForm.type = 'http'
    const httpWrapper = mount(ProxyAuthSection, {
      props: { modelValue: httpForm },
      global: { stubs: globalStubs },
    })
    expect(httpWrapper.find('[data-label="HTTP User"]').exists()).toBe(true)
    expect(httpWrapper.find('[data-label="Secret Key"]').exists()).toBe(false)

    const xtcpForm = reactive(createDefaultProxyForm())
    xtcpForm.type = 'xtcp'
    const xtcpWrapper = mount(ProxyAuthSection, {
      props: { modelValue: xtcpForm },
      global: { stubs: globalStubs },
    })
    expect(xtcpWrapper.find('[data-label="HTTP User"]').exists()).toBe(false)
    expect(xtcpWrapper.find('[data-label="Secret Key"]').exists()).toBe(true)
    expect(xtcpWrapper.find('[data-label="Allow Users"]').exists()).toBe(true)
  })

  it('ProxyBaseSection renders editable editing state and readonly summary', async () => {
    const form = reactive(createDefaultProxyForm())
    form.name = 'web-1'
    form.type = 'tcp'
    form.enabled = true

    const editWrapper = mount(ProxyBaseSection, {
      props: { modelValue: form, editing: true },
      global: { stubs: globalStubs },
    })
    expect((editWrapper.find('.el-input-stub').element as HTMLInputElement).disabled).toBe(true)
    expect(editWrapper.find('[data-label="Type"]').attributes('data-disabled')).toBe('true')
    await editWrapper.find('.el-switch-stub').setValue(false)
    expect(form.enabled).toBe(false)

    const readonlyWrapper = mount(ProxyBaseSection, {
      props: { modelValue: form, readonly: true },
      global: { stubs: globalStubs },
    })
    expect(readonlyWrapper.find('[data-label="Name"]').attributes('data-readonly')).toBe('true')
    expect(readonlyWrapper.find('[data-label="Type"]').attributes('data-val')).toBe('"TCP"')
  })

  it('ProxyRemoteSection renders remotePort for tcp/udp and domains/subdomain/multiplexer for http/tcpmux', () => {
    const tcpForm = reactive(createDefaultProxyForm())
    tcpForm.type = 'tcp'
    const tcpW = mount(ProxyRemoteSection, {
      props: { modelValue: tcpForm },
      global: { stubs: globalStubs },
    })
    expect(tcpW.find('[data-label="Remote Port"]').exists()).toBe(true)
    expect(tcpW.find('[data-label="Custom Domains"]').exists()).toBe(false)

    const httpForm = reactive(createDefaultProxyForm())
    httpForm.type = 'http'
    const httpW = mount(ProxyRemoteSection, {
      props: { modelValue: httpForm },
      global: { stubs: globalStubs },
    })
    expect(httpW.find('[data-label="Custom Domains"]').exists()).toBe(true)
    expect(httpW.find('[data-label="Subdomain"]').exists()).toBe(true)
    expect(httpW.find('[data-label="Multiplexer"]').exists()).toBe(false)

    const muxForm = reactive(createDefaultProxyForm())
    muxForm.type = 'tcpmux'
    const muxW = mount(ProxyRemoteSection, {
      props: { modelValue: muxForm },
      global: { stubs: globalStubs },
    })
    expect(muxW.find('[data-label="Multiplexer"]').exists()).toBe(true)
    expect(muxW.find('[data-label="Subdomain"]').exists()).toBe(false)
  })

  it('ProxyHealthSection toggles tcp vs http fields and maps healthCheckHTTPHeaders', async () => {
    const form = reactive(createDefaultProxyForm())
    const wrapper = mount(ProxyHealthSection, {
      props: { modelValue: form },
      global: { stubs: globalStubs },
    })
    expect(wrapper.find('[data-label="Timeout (s)"]').exists()).toBe(false)

    form.healthCheckType = 'http'
    form.healthCheckHTTPHeaders = [{ name: 'X-Probe', value: '1' }]
    await wrapper.vm.$nextTick()

    expect(wrapper.find('[data-label="Path"]').exists()).toBe(true)
    const headersField = wrapper.findComponent({ name: 'cfg-field' })
    expect(headersField.exists()).toBe(false)
    const kvEl = wrapper.find('[data-label="HTTP Headers"]')
    expect(kvEl.attributes('data-val')).toBe('[{"key":"X-Probe","value":"1"}]')

    // Emit update on HTTP Headers ConfigField
    const allFields = wrapper.findAllComponents(configFieldStub)
    const httpHeadersField = allFields.find((f) => f.props('label') === 'HTTP Headers')!
    httpHeadersField.vm.$emit('update:modelValue', [{ key: 'Authorization', value: 'Bearer t' }])
    expect(form.healthCheckHTTPHeaders).toEqual([{ name: 'Authorization', value: 'Bearer t' }])
  })

  it('ProxyHttpSection, ProxyLoadBalanceSection, ProxyMetadataSection, and ProxyNatSection track hasValue', () => {
    const form = reactive(createDefaultProxyForm())
    form.locations = ['/api']
    form.loadBalancerGroup = 'grp1'
    form.metadatas = [{ key: 'env', value: 'prod' }]
    form.natTraversalDisableAssistedAddrs = true

    const httpSec = mount(ProxyHttpSection, { props: { modelValue: form }, global: { stubs: globalStubs } })
    expect(httpSec.find('.cfg-section').attributes('data-has-value')).toBe('true')

    const lbSec = mount(ProxyLoadBalanceSection, { props: { modelValue: form }, global: { stubs: globalStubs } })
    expect(lbSec.find('.cfg-section').attributes('data-has-value')).toBe('true')

    const metaSec = mount(ProxyMetadataSection, { props: { modelValue: form }, global: { stubs: globalStubs } })
    expect(metaSec.find('.cfg-section').attributes('data-has-value')).toBe('true')

    const natSec = mount(ProxyNatSection, { props: { modelValue: form }, global: { stubs: globalStubs } })
    expect(natSec.find('.cfg-section').attributes('data-has-value')).toBe('true')
  })

  it('ProxyFormLayout conditionally shows sections based on proxy type', async () => {
    const form = reactive(createDefaultProxyForm())
    form.type = 'tcp'
    const wrapper = mount(ProxyFormLayout, {
      props: { modelValue: form },
      global: {
        stubs: {
          ...globalStubs,
          ProxyBaseSection: { template: '<div class="sec-base" />' },
          ProxyRemoteSection: { template: '<div class="sec-remote" />' },
          ProxyBackendSection: { template: '<div class="sec-backend" />' },
          ProxyAuthSection: { template: '<div class="sec-auth" />' },
          ProxyHttpSection: { template: '<div class="sec-http" />' },
          ProxyTransportSection: { template: '<div class="sec-transport" />' },
          ProxyHealthSection: { template: '<div class="sec-health" />' },
          ProxyLoadBalanceSection: { template: '<div class="sec-lb" />' },
          ProxyNatSection: { template: '<div class="sec-nat" />' },
          ProxyMetadataSection: { template: '<div class="sec-meta" />' },
        },
      },
    })
    expect(wrapper.find('.sec-remote').exists()).toBe(true)
    expect(wrapper.find('.sec-auth').exists()).toBe(false)
    expect(wrapper.find('.sec-http').exists()).toBe(false)
    expect(wrapper.find('.sec-nat').exists()).toBe(false)

    form.type = 'http'
    await wrapper.vm.$nextTick()
    expect(wrapper.find('.sec-auth').exists()).toBe(true)
    expect(wrapper.find('.sec-http').exists()).toBe(true)
    expect(wrapper.find('.sec-nat').exists()).toBe(false)

    form.type = 'xtcp'
    await wrapper.vm.$nextTick()
    expect(wrapper.find('.sec-remote').exists()).toBe(false)
    expect(wrapper.find('.sec-auth').exists()).toBe(true)
    expect(wrapper.find('.sec-nat').exists()).toBe(true)
  })
})

describe('frpc visitor-form sections', () => {
  it('VisitorBaseSection renders editable and readonly states', () => {
    const form = reactive(createDefaultVisitorForm())
    form.name = 'vis-1'
    form.type = 'xtcp'
    form.enabled = false

    const editW = mount(VisitorBaseSection, {
      props: { modelValue: form, editing: true },
      global: { stubs: globalStubs },
    })
    expect((editW.find('.el-input-stub').element as HTMLInputElement).disabled).toBe(true)
    expect(editW.find('[data-label="Type"]').attributes('data-disabled')).toBe('true')

    const roW = mount(VisitorBaseSection, {
      props: { modelValue: form, readonly: true },
      global: { stubs: globalStubs },
    })
    expect(roW.find('[data-label="Type"]').attributes('data-val')).toBe('"XTCP"')
    expect(roW.find('[data-label="Enabled"]').attributes('data-val')).toBe('false')
  })

  it('VisitorPluginSection shows Destination IP only when pluginType is virtual_net', async () => {
    const form = reactive(createDefaultVisitorForm())
    const wrapper = mount(VisitorPluginSection, {
      props: { modelValue: form },
      global: { stubs: globalStubs },
    })
    expect(wrapper.find('[data-label="Destination IP"]').exists()).toBe(false)

    form.pluginType = 'virtual_net'
    await wrapper.vm.$nextTick()
    expect(wrapper.find('[data-label="Destination IP"]').exists()).toBe(true)
  })

  it('VisitorTransportSection and VisitorXtcpSection track hasValue and fields', () => {
    const form = reactive(createDefaultVisitorForm())
    form.useEncryption = true
    form.protocol = 'kcp'
    form.natTraversalDisableAssistedAddrs = true

    const transW = mount(VisitorTransportSection, {
      props: { modelValue: form },
      global: { stubs: globalStubs },
    })
    expect(transW.find('.cfg-section').attributes('data-has-value')).toBe('true')

    const xtcpW = mount(VisitorXtcpSection, {
      props: { modelValue: form },
      global: { stubs: globalStubs },
    })
    const sections = xtcpW.findAll('.cfg-section')
    expect(sections).toHaveLength(2)
    expect(sections[0].attributes('data-title')).toBe('XTCP Options')
    expect(sections[0].attributes('data-has-value')).toBe('true')
    expect(sections[1].attributes('data-title')).toBe('NAT Traversal')
    expect(sections[1].attributes('data-has-value')).toBe('true')
    expect(xtcpW.find('[data-label="Fallback To"]').exists()).toBe(true)
  })
})
