import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  formatDistanceToNow,
  formatFileSize,
  formatUnixSeconds,
} from '../src/utils/format'

describe('frps format utilities', () => {
  afterEach(() => {
    vi.useRealTimers()
  })

  it('formatFileSize handles zero, invalid/negative numbers, units, and YB clamping', () => {
    expect(formatFileSize(0)).toBe('0 B')
    expect(formatFileSize(-10)).toBe('0 B')
    expect(formatFileSize(Number.NaN)).toBe('0 B')
    expect(formatFileSize(Number.POSITIVE_INFINITY)).toBe('0 B')
    expect(formatFileSize(Number.NEGATIVE_INFINITY)).toBe('0 B')

    expect(formatFileSize(512)).toBe('512 B')
    expect(formatFileSize(1024)).toBe('1 KB')
    expect(formatFileSize(1536)).toBe('1.5 KB')
    expect(formatFileSize(1234)).toBe('1.21 KB')
    expect(formatFileSize(1024 ** 2)).toBe('1 MB')
    expect(formatFileSize(1024 ** 3)).toBe('1 GB')
    expect(formatFileSize(1024 ** 10)).toMatch(/YB$/)
  })

  it('formatUnixSeconds returns empty string for non-positive/invalid inputs and formats local timestamps', () => {
    expect(formatUnixSeconds(undefined)).toBe('')
    expect(formatUnixSeconds(0)).toBe('')
    expect(formatUnixSeconds(-100)).toBe('')
    expect(formatUnixSeconds(Number.NaN)).toBe('')
    expect(formatUnixSeconds(Number.POSITIVE_INFINITY)).toBe('')

    const epochSec = 1700000005
    const date = new Date(epochSec * 1000)
    const pad = (v: number) => v.toString().padStart(2, '0')
    const expected = `${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`

    expect(formatUnixSeconds(epochSec)).toBe(expected)
  })

  it('formatDistanceToNow uses strict > 1 thresholds across seconds through years', () => {
    vi.useFakeTimers()
    const now = new Date('2026-06-15T12:00:00Z')
    vi.setSystemTime(now)

    const ago = (seconds: number) => new Date(now.getTime() - seconds * 1000)

    expect(formatDistanceToNow(ago(10))).toBe('10 seconds ago')
    expect(formatDistanceToNow(ago(60))).toBe('60 seconds ago')
    expect(formatDistanceToNow(ago(61))).toBe('1 minutes ago')
    expect(formatDistanceToNow(ago(3600))).toBe('60 minutes ago')
    expect(formatDistanceToNow(ago(3601))).toBe('1 hours ago')
    expect(formatDistanceToNow(ago(86401))).toBe('1 days ago')
    expect(formatDistanceToNow(ago(2592001))).toBe('1 months ago')
    expect(formatDistanceToNow(ago(31536001))).toBe('1 years ago')
  })
})
