import { describe, expect, it } from 'vitest'
import { classifyFilePreviewKind } from './components/file-preview-edit-dialog'
import { formatFileSize } from '@/service/file-center'

describe('file center helpers', () => {
  it('classifies preview kinds for perf traces, html reports, text, and images', () => {
    expect(
      classifyFilePreviewKind({
        name: 'battle_perfetto.perfetto-trace',
        path: 'autotest/runs/1/battle_perfetto.perfetto-trace',
        is_dir: false,
        size: 1024,
        mtime_ms: 0,
        content_type: 'application/octet-stream',
        public_url: '',
      }),
    ).toBe('perfetto')

    expect(
      classifyFilePreviewKind({
        name: 'battle_simpleperf_report.html',
        path: 'autotest/runs/1/battle_simpleperf_report.html',
        is_dir: false,
        size: 2048,
        mtime_ms: 0,
        content_type: 'text/html',
        public_url: '',
      }),
    ).toBe('html')

    expect(
      classifyFilePreviewKind({
        name: 'config.yaml',
        path: 'config/config.yaml',
        is_dir: false,
        size: 128,
        mtime_ms: 0,
        content_type: 'application/octet-stream',
        public_url: '',
      }),
    ).toBe('text')

    expect(
      classifyFilePreviewKind({
        name: 'screen.png',
        path: 'autotest/runs/1/screen.png',
        is_dir: false,
        size: 4096,
        mtime_ms: 0,
        content_type: 'image/png',
        public_url: '',
      }),
    ).toBe('image')
  })

  it('formats byte sizes cleanly', () => {
    expect(formatFileSize(0)).toBe('0 B')
    expect(formatFileSize(1536)).toBe('1.5 KB')
    expect(formatFileSize(10 * 1024 * 1024)).toBe('10.0 MB')
  })
})
