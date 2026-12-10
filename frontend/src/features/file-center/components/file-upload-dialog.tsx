import { useRef, useState } from 'react'
import { Button, Dialog, errorMessage, toast } from '@tasknexus/plugin-sdk'
import { fileCenterApi, formatFileSize } from '@/service/file-center'

export interface FileUploadDialogProps {
  open: boolean
  sourceId: number
  currentPath: string
  onClose: () => void
  onUploaded: () => void
}

export function FileUploadDialog({
  open,
  sourceId,
  currentPath,
  onClose,
  onUploaded,
}: FileUploadDialogProps) {
  const inputRef = useRef<HTMLInputElement | null>(null)
  const [selectedFiles, setSelectedFiles] = useState<File[]>([])
  const [uploading, setUploading] = useState(false)
  const [progress, setProgress] = useState(0)

  const handleClose = () => {
    if (uploading) return
    setSelectedFiles([])
    setProgress(0)
    onClose()
  }

  const handleUpload = async () => {
    if (selectedFiles.length === 0) return
    setUploading(true)
    setProgress(0)
    try {
      await fileCenterApi.uploadFiles(sourceId, currentPath, selectedFiles, setProgress)
      toast.success(`已上传 ${selectedFiles.length} 个文件`)
      setSelectedFiles([])
      setProgress(0)
      onUploaded()
      onClose()
    } catch (error) {
      toast.error(errorMessage(error, '上传文件失败'))
    } finally {
      setUploading(false)
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) handleClose()
      }}
      width={560}
      title="上传文件"
      description={
        <span>
          目标目录：<span className="system-xs-regular">/{currentPath || ''}</span>
        </span>
      }
      footer={
        <>
          <Button size="small" variant="ghost" disabled={uploading} onClick={handleClose}>
            取消
          </Button>
          <Button
            size="small"
            variant="primary"
            disabled={selectedFiles.length === 0 || uploading}
            onClick={() => void handleUpload()}
          >
            {uploading ? `上传中 (${progress}%)` : `开始上传 (${selectedFiles.length})`}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <div
          onDragOver={(event) => event.preventDefault()}
          onDrop={(event) => {
            event.preventDefault()
            const dropped = Array.from(event.dataTransfer.files)
            if (dropped.length > 0) {
              setSelectedFiles((current) => [...current, ...dropped])
            }
          }}
          className="flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-divider-regular bg-background-section/40 px-6 py-8 text-center"
        >
          <span className="icon-[ri--upload-cloud-2-line] size-8 text-text-accent" />
          <p className="text-text-primary system-sm-medium">拖拽文件到此处，或点击下方按钮选择文件</p>
          <p className="text-text-tertiary system-xs-regular">同名文件将自动覆盖目标路径文件</p>
          <input
            ref={inputRef}
            type="file"
            multiple
            className="hidden"
            onChange={(event) => {
              const picked = Array.from(event.target.files ?? [])
              if (picked.length > 0) {
                setSelectedFiles((current) => [...current, ...picked])
              }
              event.target.value = ''
            }}
          />
          <Button size="small" variant="secondary" disabled={uploading} onClick={() => inputRef.current?.click()}>
            选择本地文件
          </Button>
        </div>

        {selectedFiles.length > 0 && (
          <div className="flex max-h-48 flex-col divide-y divide-divider-subtle overflow-auto rounded-lg border border-divider-subtle">
            {selectedFiles.map((file, index) => (
              <div key={`${file.name}-${index}`} className="flex items-center justify-between gap-2 px-3 py-2">
                <div className="flex min-w-0 flex-col">
                  <span className="truncate text-text-primary system-xs-medium">{file.name}</span>
                  <span className="text-text-tertiary system-2xs-regular">{formatFileSize(file.size)}</span>
                </div>
                <Button
                  size="small"
                  variant="ghost"
                  disabled={uploading}
                  onClick={() => setSelectedFiles((current) => current.filter((_, idx) => idx !== index))}
                >
                  移除
                </Button>
              </div>
            ))}
          </div>
        )}
      </div>
    </Dialog>
  )
}
