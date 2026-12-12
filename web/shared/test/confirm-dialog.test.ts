import { defineComponent } from 'vue'
import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import ConfirmDialog from '../components/ConfirmDialog.vue'

const ElDialogStub = defineComponent({
  name: 'ElDialog',
  props: {
    modelValue: { type: Boolean, required: true },
    title: { type: String, default: '' },
    width: { type: String, default: '' },
    fullscreen: { type: Boolean, default: false },
    closeOnClickModal: { type: Boolean, default: true },
    appendToBody: { type: Boolean, default: false },
  },
  emits: ['update:modelValue'],
  template: `
    <div
      v-if="modelValue"
      class="el-dialog-stub"
      :data-title="title"
      :data-width="width"
      :data-fullscreen="String(fullscreen)"
    >
      <div class="el-dialog-stub__body"><slot /></div>
      <div class="el-dialog-stub__footer"><slot name="footer" /></div>
    </div>
  `,
})

describe('ConfirmDialog', () => {
  it('renders message, custom button labels, and mobile fullscreen state', () => {
    const wrapper = mount(ConfirmDialog, {
      props: {
        modelValue: true,
        title: 'Delete Proxy',
        message: 'Are you sure?',
        confirmText: 'Remove',
        cancelText: 'Keep',
        danger: true,
        isMobile: true,
      },
      global: {
        stubs: {
          'el-dialog': ElDialogStub,
        },
      },
    })

    const dialog = wrapper.find('.el-dialog-stub')
    expect(dialog.exists()).toBe(true)
    expect(dialog.attributes('data-title')).toBe('Delete Proxy')
    expect(dialog.attributes('data-width')).toBe('100%')
    expect(dialog.attributes('data-fullscreen')).toBe('true')
    expect(wrapper.find('.confirm-message').text()).toBe('Are you sure?')
    expect(wrapper.html()).toContain('Remove')
    expect(wrapper.html()).toContain('Keep')

    const buttons = wrapper.findAll('button.action-button')
    expect(buttons).toHaveLength(2)
    expect(buttons[1].classes()).toContain('is-danger')
  })

  it('emits confirm on confirm click and closes + emits cancel on cancel click', async () => {
    const wrapper = mount(ConfirmDialog, {
      props: {
        modelValue: true,
        title: 'Confirm Action',
        message: 'Proceed?',
      },
      global: {
        stubs: {
          'el-dialog': ElDialogStub,
        },
      },
    })

    const buttons = wrapper.findAll('button.action-button')
    await buttons[1].trigger('click')
    expect(wrapper.emitted('confirm')).toHaveLength(1)

    await buttons[0].trigger('click')
    expect(wrapper.emitted('update:modelValue')).toEqual([[false]])
    expect(wrapper.emitted('cancel')).toHaveLength(1)
  })

  it('forwards loading state to disable confirm action while pending', async () => {
    const wrapper = mount(ConfirmDialog, {
      props: {
        modelValue: true,
        title: 'Updating',
        message: 'Wait...',
        loading: true,
      },
      global: {
        stubs: {
          'el-dialog': ElDialogStub,
        },
      },
    })

    const buttons = wrapper.findAll('button.action-button')
    await buttons[1].trigger('click')

    expect((buttons[1].element as HTMLButtonElement).disabled).toBe(true)
    expect(wrapper.emitted('confirm')).toBeUndefined()
  })

  it('hides dialog content when modelValue is false', () => {
    const wrapper = mount(ConfirmDialog, {
      props: {
        modelValue: false,
        title: 'Hidden',
        message: 'Not shown',
      },
      global: {
        stubs: {
          'el-dialog': ElDialogStub,
        },
      },
    })

    expect(wrapper.find('.el-dialog-stub').exists()).toBe(false)
  })
})
