import { defineComponent, h } from 'vue'
import { describe, expect, it, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import PopoverMenu from '../components/PopoverMenu.vue'
import PopoverMenuItem from '../components/PopoverMenuItem.vue'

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

const ElInputStub = defineComponent({
  name: 'ElInput',
  props: {
    modelValue: { type: String, default: '' },
    placeholder: { type: String, default: '' },
    disabled: Boolean,
    readonly: Boolean,
  },
  emits: ['update:modelValue', 'click'],
  setup(_, { expose }) {
    expose({ blur: vi.fn() })
    return {}
  },
  template: `
    <div class="el-input-stub">
      <input
        :value="modelValue"
        :placeholder="placeholder"
        :disabled="disabled"
        :readonly="readonly"
        @click="$emit('click')"
        @input="$emit('update:modelValue', $event.target.value)"
      />
      <slot name="suffix" />
    </div>
  `,
})

describe('PopoverMenu and PopoverMenuItem', () => {
  const globalOpts = {
    stubs: {
      'el-popover': ElPopoverStub,
      'el-input': ElInputStub,
      'el-icon': { template: '<span class="el-icon-stub"><slot /></span>' },
    },
  }

  it('opens on trigger click, closes on outside click, coordinates across instances, and cleans up listeners', async () => {
    const first = mount(PopoverMenu, {
      attachTo: document.body,
      slots: {
        trigger: '<button class="open-first">First</button>',
        default: '<div class="first-body">Body 1</div>',
      },
      global: globalOpts,
    })
    const second = mount(PopoverMenu, {
      attachTo: document.body,
      slots: {
        trigger: '<button class="open-second">Second</button>',
        default: '<div class="second-body">Body 2</div>',
      },
      global: globalOpts,
    })

    await first.find('.popover-trigger').trigger('click')
    expect(first.find('.el-popover-stub').attributes('data-visible')).toBe('true')
    expect(second.find('.el-popover-stub').attributes('data-visible')).toBe('false')

    // Opening second closes first via CLOSE_ALL_EVENT
    await second.find('.popover-trigger').trigger('click')
    expect(first.find('.el-popover-stub').attributes('data-visible')).toBe('false')
    expect(second.find('.el-popover-stub').attributes('data-visible')).toBe('true')

    // Outside click closes second
    const outside = document.createElement('div')
    document.body.appendChild(outside)
    outside.dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await second.vm.$nextTick()
    expect(second.find('.el-popover-stub').attributes('data-visible')).toBe('false')

    const removeSpy = vi.spyOn(document, 'removeEventListener')
    first.unmount()
    second.unmount()
    expect(removeSpy).toHaveBeenCalledWith('click', expect.any(Function))
  })

  it('respects disabled state and item danger/disabled/click behavior', async () => {
    const disabledMenu = mount(PopoverMenu, {
      props: { disabled: true },
      slots: {
        trigger: '<button>Open</button>',
        default: '<span>Content</span>',
      },
      global: globalOpts,
    })
    await disabledMenu.find('.popover-trigger').trigger('click')
    expect(disabledMenu.find('.el-popover-stub').attributes('data-visible')).toBe('false')

    const dangerClick = vi.fn()
    const disabledClick = vi.fn()
    const menu = mount(PopoverMenu, {
      slots: {
        trigger: '<button>Actions</button>',
        default: () => [
          h(PopoverMenuItem, { danger: true, onClick: dangerClick }, () => 'Delete'),
          h(PopoverMenuItem, { disabled: true, onClick: disabledClick }, () => 'Locked'),
        ],
      },
      global: globalOpts,
    })

    await menu.find('.popover-trigger').trigger('click')
    const items = menu.findAll('.popover-menu-item')
    expect(items).toHaveLength(2)
    expect(items[0].classes()).toContain('is-danger')
    expect(items[1].classes()).toContain('is-disabled')

    await items[1].trigger('click')
    expect(disabledClick).not.toHaveBeenCalled()
    expect(menu.find('.el-popover-stub').attributes('data-visible')).toBe('true')

    await items[0].trigger('click')
    expect(dangerClick).toHaveBeenCalledTimes(1)
    expect(menu.find('.el-popover-stub').attributes('data-visible')).toBe('false')
  })

  it('supports filterable, clearable including numeric 0, and reactive selectable PopoverMenuItem', async () => {
    const wrapper = mount(PopoverMenu, {
      props: {
        filterable: true,
        clearable: true,
        selectable: false,
        modelValue: 0,
        displayValue: 'Zero Option',
        filterPlaceholder: 'Type to filter',
      },
      slots: {
        default: `
          <PopoverMenuItem :value="0">Zero Option</PopoverMenuItem>
          <PopoverMenuItem :value="1">One Option</PopoverMenuItem>
        `,
      },
      global: {
        ...globalOpts,
        components: { PopoverMenuItem },
      },
    })

    // Numeric 0 must be treated as a present modelValue
    const input = wrapper.find('input')
    expect((input.element as HTMLInputElement).value).toBe('Zero Option')

    // Hovering shows clear icon even for modelValue === 0
    await wrapper.find('.filterable-trigger').trigger('mouseenter')
    expect(wrapper.find('.clear-icon').exists()).toBe(true)
    await wrapper.find('.clear-icon').trigger('click')
    expect(wrapper.emitted('update:modelValue')?.[0]).toEqual([''])
    expect(wrapper.emitted('filter-change')?.[0]).toEqual([''])

    // Open and type filter text
    await input.trigger('click')
    expect(wrapper.find('.el-popover-stub').attributes('data-visible')).toBe('true')
    await input.setValue('one')
    expect(wrapper.emitted('filter-change')?.[1]).toEqual(['one'])

    // Reactive selectable toggle from false -> true enables checkmark and selection
    let items = wrapper.findAll('.popover-menu-item')
    expect(items[0].classes()).not.toContain('is-selected')
    expect(items[0].find('.check-icon').exists()).toBe(false)

    await wrapper.setProps({ selectable: true })
    items = wrapper.findAll('.popover-menu-item')
    expect(items[0].classes()).toContain('is-selected')
    expect(items[0].find('.check-icon').exists()).toBe(true)

    await items[1].trigger('click')
    expect(wrapper.emitted('update:modelValue')?.[1]).toEqual([1])
    expect(wrapper.find('.el-popover-stub').attributes('data-visible')).toBe('false')
  })
})
