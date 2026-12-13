import { defineComponent } from 'vue'
import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import FilterDropdown from '../components/FilterDropdown.vue'

const ElPopoverStub = defineComponent({
  name: 'ElPopover',
  props: { visible: Boolean, width: Number, placement: String },
  template: `
    <div class="el-popover-stub" :data-visible="String(visible)" :data-width="String(width)" :data-placement="placement">
      <slot name="reference" />
      <div v-if="visible" class="el-popover-stub__content"><slot /></div>
    </div>
  `,
})

describe('FilterDropdown', () => {
  const options = [
    { label: 'TCP', value: 'tcp' },
    { label: 'HTTP', value: 'http' },
  ]

  const globalOpts = {
    stubs: {
      'el-popover': ElPopoverStub,
      'el-icon': { template: '<span class="el-icon-stub"><slot /></span>' },
    },
  }

  it('displays custom allLabel when empty and maps option labels when selected', () => {
    const wrapper = mount(FilterDropdown, {
      props: {
        modelValue: '',
        label: 'Type',
        options,
        allLabel: 'Everything',
        minWidth: 180,
      },
      global: globalOpts,
    })

    const trigger = wrapper.find('.filter-trigger')
    expect(trigger.classes()).not.toContain('has-value')
    expect(trigger.attributes('style')).toContain('min-width: 180px')
    expect(wrapper.find('.filter-label').text()).toBe('Type:')
    expect(wrapper.find('.filter-value').text()).toBe('Everything')
  })

  it('omits minWidth style when isMobile is true and falls back to raw modelValue if unknown', () => {
    const wrapper = mount(FilterDropdown, {
      props: {
        modelValue: 'xtcp',
        label: 'Type',
        options,
        minWidth: 180,
        isMobile: true,
      },
      global: globalOpts,
    })

    const trigger = wrapper.find('.filter-trigger')
    expect(trigger.classes()).toContain('has-value')
    expect(trigger.attributes('style') || '').not.toContain('min-width')
    expect(wrapper.find('.filter-value').text()).toBe('xtcp')
  })

  it('opens menu and emits update:modelValue when selecting an option or All', async () => {
    const wrapper = mount(FilterDropdown, {
      props: {
        modelValue: 'tcp',
        label: 'Type',
        options,
        width: 200,
      },
      global: globalOpts,
    })

    expect(wrapper.find('.filter-value').text()).toBe('TCP')
    await wrapper.find('.popover-trigger').trigger('click')

    const items = wrapper.findAll('.popover-menu-item')
    expect(items).toHaveLength(3)
    expect(items[1].classes()).toContain('is-selected')

    await items[2].trigger('click')
    expect(wrapper.emitted('update:modelValue')?.[0]).toEqual(['http'])

    await wrapper.find('.popover-trigger').trigger('click')
    await wrapper.findAll('.popover-menu-item')[0].trigger('click')
    expect(wrapper.emitted('update:modelValue')?.[1]).toEqual([''])
  })
})
