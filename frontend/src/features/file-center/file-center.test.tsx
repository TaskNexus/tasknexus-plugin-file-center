import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import i18next from 'i18next'
import { initReactI18next } from 'react-i18next'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import * as pluginSdk from '@tasknexus/plugin-sdk'
import {
  FilePreviewEditDialog,
  classifyFilePreviewKind,
} from './components/file-preview-edit-dialog'
import FileBrowserPage from './pages/file-browser-page'
import { FileSourcesSettingsPanel } from '@/features/settings/file-sources-settings'
import { fileCenterLocale, fileCenterSettingsLocale } from '@/locales'
import {
  fileCenterApi,
  formatFileSize,
  type FileEntryItem,
  type FileSourceItem,
} from '@/service/file-center'

const sampleSource: FileSourceItem = {
  id: 1,
  name: '内网文件服务 (dl.gem.io)',
  slug: 'dl-gem-io',
  driver: 'dufs',
  base_url: 'http://dl.gem.io/',
  host: '',
  port: 22,
  username: '',
  has_secret: false,
  root_path: '/',
  public_url_prefix: 'http://dl.gem.io',
  allow_write: true,
  allow_delete: true,
  is_default: true,
  enabled: true,
  description: '',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}

function makeEntry(name: string, overrides?: Partial<FileEntryItem>): FileEntryItem {
  return {
    name,
    path: `android/dev/${name}`,
    is_dir: false,
    size: 1024,
    mtime_ms: 1700000000000,
    content_type: 'application/octet-stream',
    public_url: `http://dl.gem.io/android/dev/${name}`,
    ...overrides,
  }
}

beforeAll(async () => {
  await i18next.use(initReactI18next).init({
    lng: 'zh',
    fallbackLng: 'zh',
    resources: {
      zh: {
        fileCenter: fileCenterLocale.zh,
        fileCenterSettings: fileCenterSettingsLocale.zh,
      },
    },
    interpolation: { escapeValue: false },
  })
})

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('file center helpers', () => {
  it('classifies preview kinds for perf traces, html reports, text, images, and videos', () => {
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

    expect(
      classifyFilePreviewKind({
        name: 'recording.mp4',
        path: 'temp/recording.mp4',
        is_dir: false,
        size: 104857600,
        mtime_ms: 0,
        content_type: 'video/mp4',
        public_url: 'http://dl.gem.io/temp/recording.mp4',
      }),
    ).toBe('video')

    expect(
      classifyFilePreviewKind({
        name: 'clip.webm',
        path: 'temp/clip.webm',
        is_dir: false,
        size: 2048,
        mtime_ms: 0,
        content_type: 'application/octet-stream',
        public_url: '',
      }),
    ).toBe('video')
  })

  it('formats byte sizes cleanly', () => {
    expect(formatFileSize(0)).toBe('0 B')
    expect(formatFileSize(1536)).toBe('1.5 KB')
    expect(formatFileSize(10 * 1024 * 1024)).toBe('10.0 MB')
  })
})

describe('FilePreviewEditDialog video streaming', () => {
  it('renders native video streaming directly from public_url without blob download', async () => {
    const blobSpy = vi.spyOn(fileCenterApi, 'fetchFileBlob')
    const videoEntry = makeEntry('gem1.mp4', {
      path: 'temp/gem1.mp4',
      size: 108399994,
      content_type: 'video/mp4',
      public_url: 'http://dl.gem.io/temp/gem1.mp4',
    })

    const { container } = render(
      <FilePreviewEditDialog
        sourceId={1}
        entry={videoEntry}
        canWrite={true}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    )

    await waitFor(() => {
      const video = container.querySelector('video')
      expect(video).not.toBeNull()
      expect(video?.getAttribute('src')).toBe('http://dl.gem.io/temp/gem1.mp4')
      expect(video?.getAttribute('preload')).toBe('metadata')
    })
    expect(blobSpy).not.toHaveBeenCalled()
  })
})

describe('FileBrowserPage pagination', () => {
  it('requests paginated entries and resets page on page size change or search', async () => {
    vi.spyOn(fileCenterApi, 'listSources').mockResolvedValue([sampleSource])
    const listEntriesSpy = vi
      .spyOn(fileCenterApi, 'listEntries')
      .mockImplementation(async (_sourceId, path, options) => {
        const page = options?.page ?? 1
        const pageSize = options?.pageSize ?? 50
        return {
          source: sampleSource,
          path,
          capabilities: {
            allow_upload: true,
            allow_delete: true,
            allow_search: true,
            allow_archive: true,
          },
          entries: [makeEntry(`build_${page}.apk`, { path: `${path ? `${path}/` : ''}build_${page}.apk` })],
          pagination: {
            page,
            page_size: pageSize,
            total: 120,
            total_pages: Math.ceil(120 / pageSize),
            has_next: page < Math.ceil(120 / pageSize),
            has_previous: page > 1,
          },
        }
      })

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })

    render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={['/file-center?source=dl-gem-io&path=android/dev']}>
          <FileBrowserPage />
        </MemoryRouter>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('build_1.apk')).toBeTruthy()
      expect(screen.getByText('共 120 条')).toBeTruthy()
    })
    expect(listEntriesSpy).toHaveBeenCalledWith(1, 'android/dev', {
      search: '',
      page: 1,
      pageSize: 50,
    })

    fireEvent.click(screen.getByRole('button', { name: '下一页' }))
    await waitFor(() => {
      expect(screen.getByText('build_2.apk')).toBeTruthy()
    })
    expect(listEntriesSpy).toHaveBeenLastCalledWith(1, 'android/dev', {
      search: '',
      page: 2,
      pageSize: 50,
    })

    fireEvent.change(screen.getByLabelText('每页条数'), { target: { value: '100' } })
    await waitFor(() => {
      expect(listEntriesSpy).toHaveBeenLastCalledWith(1, 'android/dev', {
        search: '',
        page: 1,
        pageSize: 100,
      })
    })

    fireEvent.click(screen.getByRole('button', { name: '下一页' }))
    await waitFor(() => {
      expect(listEntriesSpy).toHaveBeenLastCalledWith(1, 'android/dev', {
        search: '',
        page: 2,
        pageSize: 100,
      })
    })

    fireEvent.change(screen.getByPlaceholderText('搜索当前目录及子目录文件'), {
      target: { value: 'release' },
    })
    fireEvent.click(screen.getByRole('button', { name: '搜索' }))
    await waitFor(() => {
      expect(listEntriesSpy).toHaveBeenLastCalledWith(1, 'android/dev', {
        search: 'release',
        page: 1,
        pageSize: 100,
      })
    })
  })
})

describe('FileSourcesSettingsPanel', () => {
  it('filters by driver, validates drawer fields, tracks per-card test loading, and confirms deletes', async () => {
    const sftpSource: FileSourceItem = {
      ...sampleSource,
      id: 2,
      name: '构建机 SFTP',
      slug: 'build-sftp',
      driver: 'sftp',
      base_url: '',
      host: '192.168.10.20',
      port: 22,
      username: 'builder',
      has_secret: true,
      public_url_prefix: '',
      is_default: false,
    }

    vi.spyOn(fileCenterApi, 'listSources').mockResolvedValue([sampleSource, sftpSource])
    const confirmSpy = vi.spyOn(pluginSdk, 'confirm').mockResolvedValue(true)
    const deleteSpy = vi.spyOn(fileCenterApi, 'deleteSource').mockResolvedValue()
    const createSpy = vi.spyOn(fileCenterApi, 'createSource').mockResolvedValue(sampleSource)

    const deferredTest: {
      resolve?: (value: Awaited<ReturnType<typeof fileCenterApi.testSource>>) => void
    } = {}
    vi.spyOn(fileCenterApi, 'testSource').mockImplementation(
      () =>
        new Promise((resolve) => {
          deferredTest.resolve = resolve
        }),
    )

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
    })

    render(
      <QueryClientProvider client={queryClient}>
        <FileSourcesSettingsPanel onDirtyChange={() => {}} />
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('内网文件服务 (dl.gem.io)')).toBeTruthy()
      expect(screen.getByText('构建机 SFTP')).toBeTruthy()
    })

    const testButtons = screen.getAllByRole('button', { name: '测试连接' })
    fireEvent.click(testButtons[0])

    await waitFor(() => {
      expect(testButtons[0].getAttribute('data-loading')).toBe('true')
      expect(testButtons[1].getAttribute('data-loading')).toBe('false')
    })

    deferredTest.resolve?.({
      ok: true,
      driver: 'dufs',
      capabilities: {
        allow_upload: true,
        allow_delete: true,
        allow_search: true,
        allow_archive: true,
      },
      item_count: 3,
    })

    await waitFor(() => {
      expect(testButtons[0].getAttribute('data-loading')).toBe('false')
    })

    fireEvent.click(screen.getByRole('button', { name: '新增文件源' }))
    const saveButton = screen.getByRole('button', { name: '保存' })
    expect((saveButton as HTMLButtonElement).disabled).toBe(true)

    fireEvent.change(screen.getByPlaceholderText('内网文件服务 (dl.gem.io)'), {
      target: { value: '测试源' },
    })
    fireEvent.change(screen.getByPlaceholderText('dl-gem-io'), {
      target: { value: 'test-dufs' },
    })
    expect((saveButton as HTMLButtonElement).disabled).toBe(true)

    fireEvent.change(screen.getByPlaceholderText('http://dl.gem.io/'), {
      target: { value: 'http://10.0.0.5/' },
    })
    expect((saveButton as HTMLButtonElement).disabled).toBe(false)
    fireEvent.click(saveButton)

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          name: '测试源',
          slug: 'test-dufs',
          driver: 'dufs',
          base_url: 'http://10.0.0.5/',
        }),
      )
    })

    fireEvent.click(screen.getAllByRole('button', { name: '删除' })[0])
    await waitFor(() => {
      expect(confirmSpy).toHaveBeenCalledWith(expect.objectContaining({ destructive: true }))
      expect(deleteSpy).toHaveBeenCalledWith(1)
    })
  })
})
