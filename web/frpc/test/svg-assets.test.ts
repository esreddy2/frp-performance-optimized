import { createRequire } from 'node:module'
import { defineComponent, reactive } from 'vue'
import { describe, expect, it, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import GitHubIcon from '../src/assets/icons/github.svg?component'
import LogoIcon from '../src/assets/icons/logo.svg?component'

const routeState = vi.hoisted(() => ({ path: '/proxies' }))
const isDarkRef = vi.hoisted(() => ({ value: false }))
const isMobileRef = vi.hoisted(() => ({ value: false }))

vi.mock('vue-router', async () => {
  const vue = await import('vue')
  return {
    useRoute: () => vue.reactive(routeState),
  }
})

vi.mock('@vueuse/core', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@vueuse/core')>()
  const vue = await import('vue')
  return {
    ...actual,
    useDark: () => vue.ref(isDarkRef.value),
  }
})

vi.mock('../src/composables/useResponsive', async () => {
  const vue = await import('vue')
  return {
    useResponsive: () => ({
      isMobile: vue.computed(() => isMobileRef.value),
    }),
  }
})

import App from '../src/App.vue'

const stubMatchMedia = () => {
  vi.stubGlobal(
    'matchMedia',
    vi.fn().mockImplementation((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  )
}

describe('frpc SVG assets and App shell', () => {
  it('transforms and mounts github.svg and logo.svg via vite-svg-loader', () => {
    const githubWrapper = mount(GitHubIcon)
    const githubSvg = githubWrapper.find('svg')
    expect(githubSvg.exists()).toBe(true)
    expect(githubSvg.attributes('viewBox')).toBe('0 0 16 16')
    expect(githubWrapper.find('path').exists()).toBe(true)
    expect(githubWrapper.html()).toContain('<svg')

    const logoWrapper = mount(LogoIcon)
    const logoSvg = logoWrapper.find('svg')
    expect(logoSvg.exists()).toBe(true)
    expect(logoSvg.attributes('viewBox')).toBe('0 0 100 100')
    expect(logoSvg.attributes('aria-label')).toBe('F icon')
    expect(logoSvg.attributes('role')).toBeUndefined()
    expect(logoWrapper.find('circle').exists()).toBe(true)
    expect(logoWrapper.find('path').exists()).toBe(true)
  })

  it('runs svgo.optimize with <style> CSS selectors exercising css-what and css-select', () => {
    const require = createRequire(import.meta.url)
    const { optimize } = require('svgo') as {
      optimize: (svg: string, config?: Record<string, unknown>) => { data: string }
    }

    const input = `
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
        <style>
          .accent { fill: red; }
          g > path[fill="none"] { stroke-width: 2; }
          rect:first-child { opacity: 0.5; }
        </style>
        <g>
          <rect width="10" height="10" />
          <path class="accent" fill="none" d="M0 0h10v10H0z" />
        </g>
      </svg>
    `

    const result = optimize(input)
    expect(result.data).toContain('<svg')
    expect(result.data).toContain('viewBox="0 0 24 24"')
    expect(result.data).toContain('fill=')
  })

  it('mounts App.vue with SVG header icons, links, and mobile sidebar behavior', async () => {
    stubMatchMedia()
    const reactiveRoute = reactive(routeState)
    reactiveRoute.path = '/proxies'
    isMobileRef.value = true

    const wrapper = mount(App, {
      global: {
        stubs: {
          'el-switch': defineComponent({
            props: { modelValue: Boolean },
            emits: ['update:modelValue'],
            template: '<button class="el-switch-stub" />',
          }),
          'router-link': defineComponent({
            props: { to: { type: String, required: true } },
            template: '<a :href="to"><slot /></a>',
          }),
          'router-view': defineComponent({
            template: '<div class="router-view-stub" />',
          }),
        },
      },
    })

    expect(wrapper.find('.logo-icon').exists()).toBe(true)
    expect(wrapper.find('.github-icon').exists()).toBe(true)

    const githubLink = wrapper.find('a.github-link')
    expect(githubLink.attributes('href')).toBe('https://github.com/fatedier/frp')
    expect(githubLink.attributes('rel')).toBe('noopener noreferrer')
    expect(wrapper.html()).toContain('Client')

    const links = wrapper.findAll('.sidebar-link')
    expect(links[0].classes()).toContain('active')
    expect(links[1].classes()).not.toContain('active')

    await wrapper.find('.hamburger-btn').trigger('click')
    expect(wrapper.find('.sidebar').classes()).toContain('mobile-open')
    expect(wrapper.find('.sidebar-overlay').exists()).toBe(true)

    reactiveRoute.path = '/config'
    await wrapper.vm.$nextTick()
    expect(wrapper.find('.sidebar').classes()).not.toContain('mobile-open')
    expect(wrapper.find('.sidebar-overlay').exists()).toBe(false)
  })
})
