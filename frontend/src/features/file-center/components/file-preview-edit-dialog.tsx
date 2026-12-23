import { useEffect, useState } from 'react'
import {
  Badge,
  Button,
  Dialog,
  Loading,
  Textarea,
  copyToClipboard,
  errorMessage,
  toast,
} from '@tasknexus/plugin-sdk'
import { fileCenterApi, formatFileSize, type FileEntryItem } from '@/service/file-center'

export type FilePreviewKind = 'image' | 'video' | 'html' | 'text' | 'perfetto' | 'binary'

const IMAGE_EXTENSIONS = new Set(['png', 'jpg', 'jpeg', 'webp', 'gif', 'bmp', 'svg'])
const VIDEO_EXTENSIONS = new Set(['mp4', 'webm', 'mov', 'm4v', 'ogg', 'ogv'])
const MAX_PRIVATE_VIDEO_BLOB_BYTES = 50 * 1024 * 1024
const HTML_EXTENSIONS = new Set(['html', 'htm'])
const PERFETTO_EXTENSIONS = new Set(['perfetto-trace', 'pftrace'])
const CODE_EXTENSIONS = new Set([
  'json',
  'yaml',
  'yml',
  'xml',
  'ini',
  'cfg',
  'conf',
  'toml',
  'pbtx',
  'py',
  'sh',
  'ps1',
  'ts',
  'tsx',
  'js',
  'css',
])
const TEXT_EXTENSIONS = new Set([
  'txt',
  'log',
  'csv',
  'md',
  ...CODE_EXTENSIONS,
])

function extractExtension(name: string): string {
  const lower = name.toLowerCase()
  if (lower.endsWith('.perfetto-trace')) return 'perfetto-trace'
  const index = lower.lastIndexOf('.')
  return index >= 0 ? lower.slice(index + 1) : ''
}

export function classifyFilePreviewKind(entry: FileEntryItem): FilePreviewKind {
  const ext = extractExtension(entry.name)
  if (IMAGE_EXTENSIONS.has(ext) || entry.content_type.startsWith('image/')) return 'image'
  if (VIDEO_EXTENSIONS.has(ext) || entry.content_type.startsWith('video/')) return 'video'
  if (HTML_EXTENSIONS.has(ext) || entry.content_type.includes('text/html')) return 'html'
  if (PERFETTO_EXTENSIONS.has(ext)) return 'perfetto'
  if (TEXT_EXTENSIONS.has(ext) || entry.content_type.startsWith('text/') || entry.content_type.includes('json')) {
    return 'text'
  }
  return 'binary'
}

export function openBlobInPerfettoUi(blob: Blob, title: string, perfettoUiUrl = 'https://ui.perfetto.dev'): void {
  const targetOrigin = new URL(perfettoUiUrl).origin
  const popup = window.open(perfettoUiUrl, '_blank')
  if (!popup) {
    toast.error('浏览器拦截了弹窗，请允许弹窗或下载后手动拖入 Perfetto UI')
    return
  }
  void blob.arrayBuffer().then((buffer) => {
    let attempts = 0
    const timer = window.setInterval(() => {
      attempts += 1
      if (popup.closed || attempts > 40) {
        window.clearInterval(timer)
        return
      }
      popup.postMessage('PING', targetOrigin)
    }, 250)

    const onMessage = (event: MessageEvent) => {
      if (event.origin !== targetOrigin || event.data !== 'PONG') return
      window.clearInterval(timer)
      window.removeEventListener('message', onMessage)
      popup.postMessage(
        {
          perfetto: {
            buffer,
            title,
          },
        },
        targetOrigin,
      )
    }
    window.addEventListener('message', onMessage)
  })
}

export interface FilePreviewEditDialogProps {
  sourceId: number
  entry: FileEntryItem | null
  canWrite: boolean
  onClose: () => void
  onSaved: () => void
}

export function FilePreviewEditDialog({
  sourceId,
  entry,
  canWrite,
  onClose,
  onSaved,
}: FilePreviewEditDialogProps) {
  const [loading, setLoading] = useState(false)
  const [saving, setSaving] = useState(false)
  const [loadError, setLoadError] = useState('')
  const [videoError, setVideoError] = useState('')
  const [textContent, setTextContent] = useState('')
  const [initialText, setInitialText] = useState('')
  const [blob, setBlob] = useState<Blob | null>(null)
  const [objectUrl, setObjectUrl] = useState('')

  const kind: FilePreviewKind = entry ? classifyFilePreviewKind(entry) : 'binary'
  const videoSrc = kind === 'video' ? entry?.public_url || objectUrl : ''

  useEffect(() => {
    if (!entry) {
      setBlob(null)
      setObjectUrl('')
      setTextContent('')
      setInitialText('')
      setLoadError('')
      setVideoError('')
      setLoading(false)
      return
    }

    let active = true
    let createdUrl = ''
    setLoading(true)
    setLoadError('')
    setVideoError('')
    setBlob(null)
    setObjectUrl('')
    setTextContent('')
    setInitialText('')

    void (async () => {
      try {
        const previewKind = classifyFilePreviewKind(entry)
        if (previewKind === 'text') {
          const result = await fileCenterApi.readTextContent(sourceId, entry.path)
          if (!active) return
          setTextContent(result.content)
          setInitialText(result.content)
        } else if (previewKind === 'video') {
          if (!entry.public_url) {
            if (entry.size > MAX_PRIVATE_VIDEO_BLOB_BYTES) {
              setLoadError('当前文件源未配置直链前缀，且视频体积超过 50 MB，请配置公开访问前缀开启流式播放或下载后查看。')
            } else {
              const fetched = await fileCenterApi.fetchFileBlob(sourceId, entry.path, { inline: true })
              if (!active) return
              createdUrl = URL.createObjectURL(fetched)
              setBlob(fetched)
              setObjectUrl(createdUrl)
            }
          }
        } else if (previewKind === 'image' || previewKind === 'html') {
          const fetched = await fileCenterApi.fetchFileBlob(sourceId, entry.path, { inline: true })
          if (!active) return
          const typed =
            previewKind === 'html' ? new Blob([fetched], { type: 'text/html; charset=utf-8' }) : fetched
          createdUrl = URL.createObjectURL(typed)
          setBlob(typed)
          setObjectUrl(createdUrl)
        } else if (previewKind === 'perfetto') {
          const fetched = await fileCenterApi.fetchFileBlob(sourceId, entry.path)
          if (!active) return
          setBlob(fetched)
        }
      } catch (error) {
        if (!active) return
        setLoadError(errorMessage(error, '加载文件内容失败'))
      } finally {
        if (active) setLoading(false)
      }
    })()

    return () => {
      active = false
      if (createdUrl) URL.revokeObjectURL(createdUrl)
    }
  }, [entry, sourceId])

  const handleSave = async () => {
    if (!entry) return
    setSaving(true)
    try {
      await fileCenterApi.writeTextContent(sourceId, entry.path, textContent)
      setInitialText(textContent)
      toast.success('文件修改已保存')
      onSaved()
    } catch (error) {
      toast.error(errorMessage(error, '保存文件失败'))
    } finally {
      setSaving(false)
    }
  }

  const handleDownload = async () => {
    if (!entry) return
    try {
      const targetBlob = blob ?? (await fileCenterApi.fetchFileBlob(sourceId, entry.path))
      const url = URL.createObjectURL(targetBlob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = entry.name.split('/').pop() || entry.name
      document.body.appendChild(anchor)
      anchor.click()
      anchor.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (error) {
      toast.error(errorMessage(error, '下载文件失败'))
    }
  }

  const isDirty = kind === 'text' && textContent !== initialText

  return (
    <Dialog
      open={Boolean(entry)}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) onClose()
      }}
      width={980}
      title={entry?.name || '文件预览'}
      description={
        entry ? (
          <span className="inline-flex flex-wrap items-center gap-2">
            <Badge>{kind}</Badge>
            <span className="system-xs-regular text-text-secondary">/{entry.path}</span>
            <span>·</span>
            <span>{formatFileSize(entry.size)}</span>
          </span>
        ) : undefined
      }
      footer={
        entry && (
          <>
            {kind === 'perfetto' && blob && (
              <Button
                size="small"
                variant="secondary"
                onClick={() => openBlobInPerfettoUi(blob, entry.name)}
              >
                <span className="icon-[ri--line-chart-line] size-3.5" />
                在 Perfetto UI 打开
              </Button>
            )}
            {kind === 'html' && objectUrl && (
              <Button
                size="small"
                variant="secondary"
                onClick={() => window.open(objectUrl, '_blank', 'noopener,noreferrer')}
              >
                <span className="icon-[ri--external-link-line] size-3.5" />
                新标签页打开报告
              </Button>
            )}
            {kind === 'video' && entry.public_url && (
              <Button
                size="small"
                variant="secondary"
                onClick={() => window.open(entry.public_url, '_blank', 'noopener,noreferrer')}
              >
                <span className="icon-[ri--external-link-line] size-3.5" />
                新标签页播放
              </Button>
            )}
            {entry.public_url && (
              <Button
                size="small"
                variant="secondary"
                onClick={() => {
                  void copyToClipboard(entry.public_url).then(
                    () => toast.success('已复制内网直链'),
                    () => toast.error('复制失败，请手动复制'),
                  )
                }}
              >
                <span className="icon-[ri--link] size-3.5" />
                复制直链
              </Button>
            )}
            <Button size="small" variant="secondary" onClick={() => void handleDownload()}>
              <span className="icon-[ri--download-2-line] size-3.5" />
              下载文件
            </Button>
            {kind === 'text' && canWrite && (
              <Button
                size="small"
                variant="primary"
                disabled={!isDirty || saving}
                onClick={() => void handleSave()}
              >
                {saving ? '保存中...' : '保存修改'}
              </Button>
            )}
            <Button size="small" variant="ghost" onClick={onClose}>
              关闭
            </Button>
          </>
        )
      }
    >
      {loading && (
        <div className="py-12">
          <Loading label="正在加载文件内容..." />
        </div>
      )}

      {!loading && loadError && (
        <div className="rounded-xl border border-divider-subtle bg-background-section p-4 text-text-destructive system-sm-regular">
          {loadError}
        </div>
      )}

      {!loading && !loadError && kind === 'image' && objectUrl && (
        <div className="flex max-h-[65vh] items-center justify-center overflow-auto rounded-xl border border-divider-subtle bg-background-section/60 p-3">
          <img src={objectUrl} alt={entry?.name} className="max-h-[60vh] max-w-full rounded-lg object-contain" />
        </div>
      )}

      {!loading && !loadError && kind === 'video' && videoError && (
        <div className="rounded-xl border border-divider-subtle bg-background-section p-4 text-text-destructive system-sm-regular">
          {videoError}
        </div>
      )}

      {!loading && !loadError && kind === 'video' && !videoError && videoSrc && (
        <div className="flex flex-col gap-2">
          <div className="flex max-h-[65vh] items-center justify-center overflow-hidden rounded-xl border border-divider-subtle bg-black">
            <video
              key={videoSrc}
              src={videoSrc}
              controls
              preload="metadata"
              playsInline
              onError={() =>
                setVideoError('视频无法在当前浏览器播放（可能是编码格式不受支持或链接不可访问），请下载后使用本地播放器打开。')
              }
              className="max-h-[62vh] w-full object-contain"
            />
          </div>
          {entry?.public_url && (
            <div className="text-text-tertiary system-2xs-regular">
              已通过文件服务器直链流式播放（支持拖动进度条按需加载）。
            </div>
          )}
        </div>
      )}

      {!loading && !loadError && kind === 'html' && objectUrl && (
        <iframe
          src={objectUrl}
          title={entry?.name || 'HTML 预览'}
          sandbox="allow-scripts"
          className="h-[68vh] w-full rounded-xl border border-divider-subtle bg-white"
        />
      )}

      {!loading && !loadError && kind === 'text' && (
        <Textarea
          mono={entry ? CODE_EXTENSIONS.has(extractExtension(entry.name)) : false}
          rows={22}
          value={textContent}
          readOnly={!canWrite}
          onChange={(event) => setTextContent(event.target.value)}
          className="min-h-[52vh]"
        />
      )}

      {!loading && !loadError && kind === 'perfetto' && (
        <div className="flex flex-col gap-3 rounded-xl border border-divider-subtle bg-background-section/50 p-5 text-text-secondary system-sm-regular">
          <span>
            该文件为 Perfetto 性能追踪数据（<span className="system-xs-regular">{entry?.name}</span>，
            {formatFileSize(entry?.size ?? 0)}）。
          </span>
          <span>可点击下方「在 Perfetto UI 打开」直接分析，或「下载文件」保存到本地打开。</span>
        </div>
      )}

      {!loading && !loadError && kind === 'binary' && (
        <div className="rounded-xl border border-divider-subtle bg-background-section/50 p-5 text-text-secondary system-sm-regular">
          当前文件为二进制格式，暂不支持在线预览，请点击下方「下载文件」获取。
        </div>
      )}
    </Dialog>
  )
}
