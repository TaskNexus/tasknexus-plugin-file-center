import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useSearchParams } from 'react-router'
import {
  Avatar,
  Badge,
  Button,
  Card,
  Dialog,
  EmptyState,
  Field,
  Input,
  Loading,
  Pagination,
  Panel,
  Select,
  confirm,
  copyToClipboard,
  errorMessage,
  formatDateTime,
  toast,
  usePermission,
} from '@tasknexus/plugin-sdk'
import {
  DEFAULT_FILE_PAGE_SIZE,
  FILE_PAGE_SIZE_OPTIONS,
  fileCenterApi,
  fileCenterKeys,
  formatFileSize,
  type FileEntryItem,
} from '@/service/file-center'
import { FilePreviewEditDialog, classifyFilePreviewKind } from '../components/file-preview-edit-dialog'
import { FileUploadDialog } from '../components/file-upload-dialog'

const QUICK_PATHS = [
  { label: '根目录', path: '' },
  { label: 'android', path: 'android' },
  { label: 'assets', path: 'assets' },
  { label: 'config', path: 'config' },
  { label: 'autotest', path: 'autotest' },
]

function entryIconClass(entry: FileEntryItem): string {
  if (entry.is_dir) return 'icon-[ri--folder-3-fill] text-text-warning'
  const kind = classifyFilePreviewKind(entry)
  if (kind === 'image') return 'icon-[ri--image-line] text-text-accent'
  if (kind === 'video') return 'icon-[ri--film-line] text-text-accent'
  if (kind === 'html') return 'icon-[ri--html5-line] text-text-accent'
  if (kind === 'perfetto') return 'icon-[ri--line-chart-line] text-text-success'
  if (kind === 'text') return 'icon-[ri--file-code-line] text-text-secondary'
  return 'icon-[ri--file-3-line] text-text-tertiary'
}

function parsePositivePage(raw: string | null): number {
  const parsed = Number(raw)
  return Number.isInteger(parsed) && parsed >= 1 ? parsed : 1
}

function parsePageSize(raw: string | null): number {
  const parsed = Number(raw)
  return FILE_PAGE_SIZE_OPTIONS.includes(parsed) ? parsed : DEFAULT_FILE_PAGE_SIZE
}

export default function FileBrowserPage() {
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()
  const canWrite = usePermission('file_center.write')
  const canDelete = usePermission('file_center.delete')
  const canManage = usePermission('file_center.manage')

  const requestedSourceSlug = searchParams.get('source') || ''
  const currentPath = (searchParams.get('path') || '').replace(/^\/+|\/+$/g, '')
  const currentPage = parsePositivePage(searchParams.get('page'))
  const pageSize = parsePageSize(searchParams.get('page_size'))
  const listTopRef = useRef<HTMLDivElement | null>(null)

  const [searchInput, setSearchInput] = useState('')
  const [activeSearch, setActiveSearch] = useState('')
  const [uploadOpen, setUploadOpen] = useState(false)
  const [mkdirOpen, setMkdirOpen] = useState(false)
  const [newDirName, setNewDirName] = useState('')
  const [moveTarget, setMoveTarget] = useState<FileEntryItem | null>(null)
  const [moveDestPath, setMoveDestPath] = useState('')
  const [previewEntry, setPreviewEntry] = useState<FileEntryItem | null>(null)
  const [auditOpen, setAuditOpen] = useState(false)

  const sourcesQuery = useQuery({
    queryKey: fileCenterKeys.sources(),
    queryFn: () => fileCenterApi.listSources(),
  })

  const enabledSources = useMemo(
    () => (sourcesQuery.data ?? []).filter((item) => item.enabled),
    [sourcesQuery.data],
  )

  const activeSource = useMemo(() => {
    if (enabledSources.length === 0) return null
    if (requestedSourceSlug) {
      const matched = enabledSources.find((item) => item.slug === requestedSourceSlug)
      if (matched) return matched
    }
    return enabledSources.find((item) => item.is_default) ?? enabledSources[0]
  }, [enabledSources, requestedSourceSlug])

  useEffect(() => {
    setSearchInput('')
    setActiveSearch('')
  }, [activeSource?.id, currentPath])

  const entriesQuery = useQuery({
    queryKey: fileCenterKeys.entries(
      activeSource?.id ?? '',
      currentPath,
      activeSearch,
      currentPage,
      pageSize,
    ),
    queryFn: () =>
      fileCenterApi.listEntries(activeSource!.id, currentPath, {
        search: activeSearch,
        page: currentPage,
        pageSize,
      }),
    enabled: Boolean(activeSource),
    placeholderData: keepPreviousData,
  })

  const auditLogsQuery = useQuery({
    queryKey: fileCenterKeys.auditLogs(activeSource?.id),
    queryFn: () => fileCenterApi.listAuditLogs(activeSource?.id),
    enabled: auditOpen && Boolean(activeSource),
  })

  const updateQueryParams = (updates: {
    sourceSlug?: string
    path?: string
    page?: number
    pageSize?: number
  }) => {
    const cleanPath = (updates.path ?? currentPath).replace(/^\/+|\/+$/g, '')
    const slug = updates.sourceSlug ?? activeSource?.slug ?? ''
    const nextPage = updates.page ?? currentPage
    const nextPageSize = updates.pageSize ?? pageSize
    const next = new URLSearchParams()
    if (slug) next.set('source', slug)
    if (cleanPath) next.set('path', cleanPath)
    if (nextPage > 1) next.set('page', String(nextPage))
    if (nextPageSize !== DEFAULT_FILE_PAGE_SIZE) next.set('page_size', String(nextPageSize))
    setSearchParams(next)
  }

  const navigateTo = (nextPath: string, nextSourceSlug?: string) => {
    updateQueryParams({
      path: nextPath,
      sourceSlug: nextSourceSlug,
      page: 1,
    })
  }

  const applySearch = (keyword: string) => {
    setActiveSearch(keyword)
    if (currentPage !== 1) {
      updateQueryParams({ page: 1 })
    }
  }

  const handlePageChange = (nextPage: number, nextPageSize: number) => {
    updateQueryParams({ page: nextPage, pageSize: nextPageSize })
    listTopRef.current?.scrollIntoView?.({ behavior: 'smooth', block: 'nearest' })
  }

  const serverPage = entriesQuery.data?.pagination.page
  useEffect(() => {
    if (
      !entriesQuery.isPlaceholderData &&
      !entriesQuery.isFetching &&
      serverPage &&
      serverPage !== currentPage
    ) {
      updateQueryParams({ page: serverPage })
    }
  }, [entriesQuery.isPlaceholderData, entriesQuery.isFetching, serverPage, currentPage])

  const refreshEntries = () => {
    if (!activeSource) return
    void queryClient.invalidateQueries({
      queryKey: fileCenterKeys.entriesScope(activeSource.id),
    })
  }

  const seedMutation = useMutation({
    mutationFn: () => fileCenterApi.seedDefaultSource(),
    onSuccess: (result) => {
      toast.success('已初始化 dl.gem.io 文件源')
      void queryClient.invalidateQueries({ queryKey: fileCenterKeys.sources() })
      navigateTo('', result.source.slug)
    },
    onError: (error) => toast.error(errorMessage(error, '初始化 dl.gem.io 失败')),
  })

  const mkdirMutation = useMutation({
    mutationFn: () => {
      const cleanName = newDirName.trim().replace(/^\/+|\/+$/g, '')
      const fullPath = currentPath ? `${currentPath}/${cleanName}` : cleanName
      return fileCenterApi.mkdir(activeSource!.id, fullPath)
    },
    onSuccess: () => {
      toast.success('目录已创建')
      setNewDirName('')
      setMkdirOpen(false)
      refreshEntries()
    },
    onError: (error) => toast.error(errorMessage(error, '创建目录失败')),
  })

  const moveMutation = useMutation({
    mutationFn: () =>
      fileCenterApi.moveEntry(activeSource!.id, moveTarget!.path, moveDestPath.trim().replace(/^\/+/, '')),
    onSuccess: () => {
      toast.success('已更新文件/目录路径')
      setMoveTarget(null)
      setMoveDestPath('')
      refreshEntries()
    },
    onError: (error) => toast.error(errorMessage(error, '重命名或移动失败')),
  })

  const deleteMutation = useMutation({
    mutationFn: (entry: FileEntryItem) => fileCenterApi.deleteEntry(activeSource!.id, entry.path),
    onSuccess: () => {
      toast.success('已删除目标')
      refreshEntries()
    },
    onError: (error) => toast.error(errorMessage(error, '删除失败')),
  })

  const handleDownload = async (entry: FileEntryItem, archive = false) => {
    if (!activeSource) return
    try {
      const blob = await fileCenterApi.fetchFileBlob(activeSource.id, entry.path, { archive })
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      const baseName = entry.name.split('/').pop() || entry.name || 'download'
      anchor.download = archive ? `${baseName}.zip` : baseName
      document.body.appendChild(anchor)
      anchor.click()
      anchor.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (error) {
      toast.error(errorMessage(error, '下载失败'))
    }
  }

  if (sourcesQuery.isLoading) {
    return <Loading label="加载文件中心..." />
  }

  if (!activeSource) {
    return (
      <Panel className="p-8">
        <EmptyState
          icon="icon-[ri--folder-cloud-line]"
          title="尚未配置局域网文件源"
          description="请初始化默认的 http://dl.gem.io/ 文件源，或前往系统设置 → 文件中心配置自定义 dufs / SFTP / 本地目录源。"
        />
        {canManage && (
          <div className="mt-4 flex justify-center">
            <Button variant="primary" disabled={seedMutation.isPending} onClick={() => seedMutation.mutate()}>
              一键接入 http://dl.gem.io/
            </Button>
          </div>
        )}
      </Panel>
    )
  }

  const breadcrumbs = currentPath ? currentPath.split('/') : []
  const listing = entriesQuery.data
  const entries = listing?.entries ?? []
  const pagination = listing?.pagination ?? {
    page: currentPage,
    page_size: pageSize,
    total: entries.length,
    total_pages: 1,
    has_next: false,
    has_previous: false,
  }
  const effectiveCanWrite = canWrite && activeSource.allow_write
  const effectiveCanDelete = canDelete && activeSource.allow_delete

  return (
    <div className="flex flex-col gap-4">
      <Panel className="flex flex-col gap-3 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="w-64">
              <Select
                value={activeSource.slug}
                options={enabledSources.map((source) => ({
                  value: source.slug,
                  label: `${source.name} (${source.driver.toUpperCase()})`,
                }))}
                onChange={(value) => navigateTo('', String(value))}
              />
            </div>
            {activeSource.public_url_prefix && (
              <Badge tone="blue">
                <span className="system-xs-regular">{activeSource.public_url_prefix}</span>
              </Badge>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1.5">
              <Input
                className="w-56"
                value={searchInput}
                placeholder="搜索当前目录及子目录文件"
                onChange={(event) => setSearchInput(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter') applySearch(searchInput.trim())
                }}
              />
              <Button size="small" variant="secondary" onClick={() => applySearch(searchInput.trim())}>
                搜索
              </Button>
              {activeSearch && (
                <Button
                  size="small"
                  variant="ghost"
                  onClick={() => {
                    setSearchInput('')
                    applySearch('')
                  }}
                >
                  清除
                </Button>
              )}
            </div>
            <Button size="small" variant="ghost" onClick={refreshEntries}>
              <span className="icon-[ri--refresh-line] size-3.5" />
              刷新
            </Button>
            <Button size="small" variant="ghost" onClick={() => setAuditOpen(true)}>
              <span className="icon-[ri--history-line] size-3.5" />
              操作记录
            </Button>
            {effectiveCanWrite && (
              <>
                <Button size="small" variant="secondary" onClick={() => setMkdirOpen(true)}>
                  <span className="icon-[ri--folder-add-line] size-3.5" />
                  新建目录
                </Button>
                <Button size="small" variant="primary" onClick={() => setUploadOpen(true)}>
                  <span className="icon-[ri--upload-2-line] size-3.5" />
                  上传文件
                </Button>
              </>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-divider-subtle pt-3">
          <div className="flex flex-wrap items-center gap-1 text-text-secondary system-xs-medium">
            <button
              type="button"
              onClick={() => navigateTo('')}
              className="cursor-pointer rounded px-1.5 py-0.5 hover:bg-state-base-hover hover:text-text-primary"
            >
              /
            </button>
            {breadcrumbs.map((segment, index) => {
              const target = breadcrumbs.slice(0, index + 1).join('/')
              return (
                <span key={target} className="inline-flex items-center gap-1">
                  <span className="text-text-quaternary">/</span>
                  <button
                    type="button"
                    onClick={() => navigateTo(target)}
                    className="cursor-pointer rounded px-1.5 py-0.5 system-xs-regular hover:bg-state-base-hover hover:text-text-primary"
                  >
                    {segment}
                  </button>
                </span>
              )
            })}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-text-tertiary system-2xs-regular">快捷目录：</span>
            {QUICK_PATHS.map((shortcut) => (
              <button
                key={shortcut.label}
                type="button"
                onClick={() => navigateTo(shortcut.path)}
                className="cursor-pointer rounded-md border border-divider-subtle px-2 py-0.5 text-text-secondary system-2xs-medium hover:bg-state-base-hover hover:text-text-primary"
              >
                {shortcut.label}
              </button>
            ))}
          </div>
        </div>
      </Panel>

      <div ref={listTopRef}>
        <Panel className="overflow-hidden">
          {entriesQuery.isLoading ? (
            <div className="py-12">
              <Loading label="读取目录内容..." />
            </div>
          ) : entriesQuery.isError ? (
            <div className="p-6 text-text-destructive system-sm-regular">
              {errorMessage(entriesQuery.error, '读取目录列表失败')}
            </div>
          ) : entries.length === 0 ? (
            <div className="p-8">
              <EmptyState
                icon="icon-[ri--folder-open-line]"
                title={activeSearch ? `未找到匹配「${activeSearch}」的文件` : '当前目录为空'}
              />
            </div>
          ) : (
            <>
              <div
                className={`divide-y divide-divider-subtle ${entriesQuery.isPlaceholderData ? 'opacity-60 transition-opacity' : ''}`}
              >
                {currentPath && !activeSearch && (
                  <button
                    type="button"
                    onClick={() => {
                      const parent = breadcrumbs.slice(0, -1).join('/')
                      navigateTo(parent)
                    }}
                    className="flex w-full cursor-pointer items-center gap-2 px-5 py-2.5 text-left text-text-secondary system-xs-medium hover:bg-state-base-hover-subtle"
                  >
                    <span className="icon-[ri--arrow-go-back-line] size-4" />
                    返回上一级
                  </button>
                )}
                {entries.map((entry) => (
                  <div
                    key={entry.path}
                    className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 transition-colors hover:bg-state-base-hover-subtle"
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2.5">
                      <span className={`${entryIconClass(entry)} size-4 shrink-0`} />
                      <button
                        type="button"
                        onClick={() => {
                          if (entry.is_dir) {
                            navigateTo(entry.path)
                          } else {
                            setPreviewEntry(entry)
                          }
                        }}
                        className="cursor-pointer truncate text-left text-text-primary system-sm-regular hover:text-text-accent hover:underline"
                      >
                        {entry.name}
                      </button>
                      {entry.is_dir && <Badge tone="gray">目录</Badge>}
                    </div>

                    <div className="flex flex-wrap items-center gap-3">
                      <span className="w-20 text-right text-text-tertiary system-xs-regular tabular-nums">
                        {entry.is_dir ? `${entry.size} 项` : formatFileSize(entry.size)}
                      </span>
                      <span className="w-36 text-right text-text-tertiary system-xs-regular">
                        {entry.mtime_ms > 0 ? formatDateTime(new Date(entry.mtime_ms).toISOString()) : '-'}
                      </span>
                      <div className="flex items-center gap-1">
                        {!entry.is_dir && (
                          <Button size="small" variant="ghost" onClick={() => setPreviewEntry(entry)}>
                            {classifyFilePreviewKind(entry) === 'text' && effectiveCanWrite ? '编辑' : '预览'}
                          </Button>
                        )}
                        {(!entry.is_dir || listing?.capabilities.allow_archive) && (
                          <Button
                            size="small"
                            variant="ghost"
                            onClick={() => void handleDownload(entry, entry.is_dir)}
                          >
                            {entry.is_dir ? '打包下载' : '下载'}
                          </Button>
                        )}
                        {entry.public_url && (
                          <Button
                            size="small"
                            variant="ghost"
                            onClick={() => {
                              void copyToClipboard(entry.public_url).then(
                                () => toast.success('已复制内网直链'),
                                () => toast.error('复制失败，请手动复制'),
                              )
                            }}
                          >
                            复制直链
                          </Button>
                        )}
                        {effectiveCanWrite && (
                          <Button
                            size="small"
                            variant="ghost"
                            onClick={() => {
                              setMoveTarget(entry)
                              setMoveDestPath(entry.path)
                            }}
                          >
                            重命名
                          </Button>
                        )}
                        {effectiveCanDelete && (
                          <Button
                            size="small"
                            variant="ghost"
                            tone="destructive"
                            onClick={async () => {
                              const ok = await confirm({
                                title: `删除「${entry.name}」`,
                                description: entry.is_dir
                                  ? '将递归删除整个目录及其下全部文件，此操作不可恢复。'
                                  : '删除后不可恢复，请确认操作。',
                                confirmText: '确认删除',
                                destructive: true,
                              })
                              if (ok) deleteMutation.mutate(entry)
                            }}
                          >
                            删除
                          </Button>
                        )}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
              <div className="border-t border-divider-subtle px-5 py-3">
                <Pagination
                  page={currentPage}
                  pageSize={pageSize}
                  total={pagination.total}
                  pageSizeOptions={FILE_PAGE_SIZE_OPTIONS}
                  onChange={handlePageChange}
                />
              </div>
            </>
          )}
        </Panel>
      </div>

      <FileUploadDialog
        open={uploadOpen}
        sourceId={activeSource.id}
        currentPath={currentPath}
        onClose={() => setUploadOpen(false)}
        onUploaded={refreshEntries}
      />

      <FilePreviewEditDialog
        sourceId={activeSource.id}
        entry={previewEntry}
        canWrite={effectiveCanWrite}
        onClose={() => setPreviewEntry(null)}
        onSaved={refreshEntries}
      />

      <Dialog
        open={mkdirOpen}
        onOpenChange={setMkdirOpen}
        width={460}
        title="新建目录"
        footer={
          <>
            <Button size="small" variant="ghost" onClick={() => setMkdirOpen(false)}>
              取消
            </Button>
            <Button
              size="small"
              variant="primary"
              disabled={!newDirName.trim() || mkdirMutation.isPending}
              onClick={() => mkdirMutation.mutate()}
            >
              创建
            </Button>
          </>
        }
      >
        <Field label={`目录名称（位于 /${currentPath}）`}>
          <Input
            value={newDirName}
            placeholder="例如 perf-reports"
            onChange={(event) => setNewDirName(event.target.value)}
          />
        </Field>
      </Dialog>

      <Dialog
        open={Boolean(moveTarget)}
        onOpenChange={(nextOpen) => {
          if (!nextOpen) setMoveTarget(null)
        }}
        width={520}
        title="重命名 / 移动"
        footer={
          <>
            <Button size="small" variant="ghost" onClick={() => setMoveTarget(null)}>
              取消
            </Button>
            <Button
              size="small"
              variant="primary"
              disabled={!moveDestPath.trim() || moveMutation.isPending}
              onClick={() => moveMutation.mutate()}
            >
              确认移动
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-3">
          <div className="text-text-tertiary system-xs-regular">
            源路径：<span className="system-xs-regular text-text-secondary">/{moveTarget?.path}</span>
          </div>
          <Field label="目标相对路径">
            <Input
              value={moveDestPath}
              onChange={(event) => setMoveDestPath(event.target.value)}
              placeholder="例如 autotest/new-name.txt"
            />
          </Field>
        </div>
      </Dialog>

      <Dialog
        open={auditOpen}
        onOpenChange={setAuditOpen}
        width={780}
        title="文件操作审计记录"
        footer={
          <Button size="small" variant="ghost" onClick={() => setAuditOpen(false)}>
            关闭
          </Button>
        }
      >
        {auditLogsQuery.isLoading ? (
          <Loading label="加载审计日志..." />
        ) : (auditLogsQuery.data ?? []).length === 0 ? (
          <EmptyState icon="icon-[ri--history-line]" title="暂无操作记录" />
        ) : (
          <div className="flex max-h-[60vh] flex-col gap-2 overflow-auto">
            {(auditLogsQuery.data ?? []).map((log) => (
              <Card key={log.id} className="flex flex-wrap items-center justify-between gap-2 p-3">
                <div className="flex min-w-0 flex-col gap-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={log.succeeded ? 'green' : 'red'}>{log.action.toUpperCase()}</Badge>
                    <span className="inline-flex items-center gap-1.5 text-text-primary system-xs-medium">
                      {log.operator ? (
                        <Avatar
                          name={log.operator_name}
                          src={log.operator_avatar_url}
                          size={16}
                          className="rounded-full"
                        />
                      ) : null}
                      <span>{log.operator_name}</span>
                    </span>
                    <span className="system-xs-regular text-text-secondary">/{log.path}</span>
                    {log.target_path && (
                      <span className="system-xs-regular text-text-accent">-&gt; /{log.target_path}</span>
                    )}
                  </div>
                  {log.error_message && (
                    <span className="text-text-destructive system-2xs-regular">{log.error_message}</span>
                  )}
                </div>
                <span className="text-text-tertiary system-2xs-regular">{formatDateTime(log.created_at)}</span>
              </Card>
            ))}
          </div>
        )}
      </Dialog>
    </div>
  )
}
