import { defineComponent } from 'vue'
import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import BaseDialog from '../components/BaseDialog.vue'

const ElDialogStub = defineComponent({
  name: 'ElDialog',
  props: {
    modelValue: { type: Boolean, required: true },
    title: { type: String, default: '' },
    width: { type: String, default: '' },
    top: { type: String, default: '' },
    fullscreen: { type: Boolean, default: false },
    destroyOnClose: { type: Boolean, default: true },
    closeOnClickModal: { type: Boolean, default: true },
    closeOnPressEscape: { type: Boolean, default: true },
    appendToBody: { type: Boolean, default: false },
  },
  emits: ['update:modelValue'],
  template: `
    <div
      v-if="modelValue"
      class="el-dialog-stub"
      :data-title="title"
      :data-width="width"
      :data-top="top"
      :data-fullscreen="String(fullscreen)"
      :data-destroy="String(destroyOnClose)"
      :data-modal="String(closeOnClickModal)"
      :data-escape="String(closeOnPressEscape)"
      :data-append="String(appendToBody)"
    >
      <div class="el-dialog-stub__body"><slot /></div>
      <div v-if="$slots.footer" class="el-dialog-stub__footer"><slot name="footer" /></div>
      <button class="el-dialog-stub__close" @click="$emit('update:modelValue', false)">Close</button>
    </div>
  `,
})

describe('BaseDialog', () => {
  it('applies desktop props by default and renders default and footer slots', () => {
    const wrapper = mount(BaseDialog, {
      props: {
        modelValue: true,
        title: 'Desktop Dialog',
        width: '640px',
        top: '10vh',
        appendToBody: true,
        closeOnClickModal: false,
        closeOnPressEscape: false,
        destroyOnClose: false,
      },
      slots: {
        default: '<p class="body-content">Dialog body</p>',
        footer: '<button class="footer-btn">Save</button>',
      },
      global: {
        stubs: {
          'el-dialog': ElDialogStub,
        },
      },
    })

    const dialog = wrapper.find('.el-dialog-stub')
    expect(dialog.exists()).toBe(true)
    expect(dialog.classes()).not.toContain('mobile-dialog')
    expect(dialog.attributes('data-title')).toBe('Desktop Dialog')
    expect(dialog.attributes('data-width')).toBe('640px')
    expect(dialog.attributes('data-top')).toBe('10vh')
    expect(dialog.attributes('data-fullscreen')).toBe('false')
    expect(dialog.attributes('data-append')).toBe('true')
    expect(dialog.attributes('data-modal')).toBe('false')
    expect(dialog.attributes('data-escape')).toBe('false')
    expect(dialog.attributes('data-destroy')).toBe('false')
    expect(wrapper.find('.body-content').text()).toBe('Dialog body')
    expect(wrapper.find('.footer-btn').text()).toBe('Save')
  })

  it('overrides width, top, fullscreen, and class when isMobile is true', () => {
    const wrapper = mount(BaseDialog, {
      props: {
        modelValue: true,
        title: 'Mobile Dialog',
        width: '720px',
        top: '20vh',
        isMobile: true,
      },
      slots: {
        default: '<span>Content</span>',
      },
      global: {
        stubs: {
          'el-dialog': ElDialogStub,
        },
      },
    })

    const dialog = wrapper.find('.el-dialog-stub')
    expect(dialog.classes()).toContain('mobile-dialog')
    expect(dialog.attributes('data-width')).toBe('100%')
    expect(dialog.attributes('data-top')).toBe('0')
    expect(dialog.attributes('data-fullscreen')).toBe('true')
    expect(wrapper.find('.el-dialog-stub__footer').exists()).toBe(false)
  })

  it('forwards update:modelValue when dialog closes', async () => {
    const wrapper = mount(BaseDialog, {
      props: {
        modelValue: true,
        title: 'Closable',
      },
      global: {
        stubs: {
          'el-dialog': ElDialogStub,
        },
      },
    })

    await wrapper.find('.el-dialog-stub__close').trigger('click')
    expect(wrapper.emitted('update:modelValue')).toEqual([[false]])
  })
})
