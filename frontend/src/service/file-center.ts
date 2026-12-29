import { http } from '@tasknexus/plugin-sdk'

export type FileDriverType = 'dufs' | 'sftp' | 'local'

export interface FileSourceItem {
  id: number
  name: string
  slug: string
  driver: FileDriverType
  base_url: string
  host: string
  port: number
  username: string
  has_secret: boolean
  root_path: string
  public_url_prefix: string
  allow_write: boolean
  allow_delete: boolean
  is_default: boolean
  enabled: boolean
  description: string
  created_at: string
  updated_at: string
}

export interface FileSourcePayload {
  name: string
  slug: string
  driver: FileDriverType
  base_url?: string
  host?: string
  port?: number
  username?: string
  secret?: string
  root_path?: string
  public_url_prefix?: string
  allow_write?: boolean
  allow_delete?: boolean
  is_default?: boolean
  enabled?: boolean
  description?: string
}

export interface FileEntryItem {
  name: string
  path: string
  is_dir: boolean
  size: number
  mtime_ms: number
  content_type: string
  public_url: string
}

export interface FileCapabilities {
  allow_upload: boolean
  allow_delete: boolean
  allow_search: boolean
  allow_archive: boolean
}

export interface FileListingPagination {
  page: number
  page_size: number
  total: number
  total_pages: number
  has_next: boolean
  has_previous: boolean
}

export interface FileListingResponse {
  source: FileSourceItem
  path: string
  capabilities: FileCapabilities
  entries: FileEntryItem[]
  pagination: FileListingPagination
}

export const DEFAULT_FILE_PAGE_SIZE = 50
export const FILE_PAGE_SIZE_OPTIONS = [20, 50, 100, 200]

export interface FileSourceTestResult {
  ok: boolean
  driver: string
  url?: string
  host?: string
  port?: number
  root_path?: string
  capabilities: FileCapabilities & { auth?: boolean }
  item_count: number
}

export interface FileAuditLogItem {
  id: number
  source: number | null
  source_slug: string
  source_name: string
  operator: number | null
  operator_name: string
  operator_avatar_url?: string
  action: 'upload' | 'edit' | 'mkdir' | 'move' | 'delete'
  path: string
  target_path: string
  size_bytes: number
  succeeded: boolean
  error_message: string
  created_at: string
}

export const fileCenterKeys = {
  all: ['file-center'] as const,
  sources: () => ['file-center', 'sources'] as const,
  entriesScope: (sourceId: number | string) => ['file-center', 'entries', String(sourceId)] as const,
  entries: (
    sourceId: number | string,
    path: string,
    search: string,
    page: number,
    pageSize: number,
  ) => ['file-center', 'entries', String(sourceId), path, search, page, pageSize] as const,
  auditLogs: (sourceId?: number | string) =>
    ['file-center', 'audit-logs', String(sourceId ?? 'all')] as const,
}

export function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let size = bytes
  let index = 0
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024
    index += 1
  }
  return index === 0 ? `${Math.round(size)} B` : `${size.toFixed(size >= 100 ? 0 : 1)} ${units[index]}`
}

export const fileCenterApi = {
  listSources: async (): Promise<FileSourceItem[]> => {
    const { data } = await http.get<FileSourceItem[]>('/api/file-center/sources/')
    return data
  },

  seedDefaultSource: async (): Promise<{ created: boolean; source: FileSourceItem }> => {
    const { data } = await http.post<{ created: boolean; source: FileSourceItem }>(
      '/api/file-center/sources/seed-default/',
    )
    return data
  },

  createSource: async (payload: FileSourcePayload): Promise<FileSourceItem> => {
    const { data } = await http.post<FileSourceItem>('/api/file-center/sources/', payload)
    return data
  },

  updateSource: async (sourceId: number, payload: Partial<FileSourcePayload>): Promise<FileSourceItem> => {
    const { data } = await http.patch<FileSourceItem>(`/api/file-center/sources/${sourceId}/`, payload)
    return data
  },

  deleteSource: async (sourceId: number): Promise<void> => {
    await http.delete(`/api/file-center/sources/${sourceId}/`)
  },

  testSource: async (sourceId: number): Promise<FileSourceTestResult> => {
    const { data } = await http.post<FileSourceTestResult>(`/api/file-center/sources/${sourceId}/test/`)
    return data
  },

  listEntries: async (
    sourceId: number,
    path: string,
    options?: { search?: string; page?: number; pageSize?: number },
  ): Promise<FileListingResponse> => {
    const { data } = await http.get<FileListingResponse>(`/api/file-center/sources/${sourceId}/entries/`, {
      params: {
        path,
        search: options?.search ?? '',
        page: options?.page ?? 1,
        page_size: options?.pageSize ?? DEFAULT_FILE_PAGE_SIZE,
      },
    })
    return data
  },

  mkdir: async (sourceId: number, path: string): Promise<void> => {
    await http.post(`/api/file-center/sources/${sourceId}/mkdir/`, { path })
  },

  uploadFiles: async (
    sourceId: number,
    dirPath: string,
    files: File[],
    onProgress?: (percent: number) => void,
  ): Promise<{ items: Array<{ name: string; path: string; size_bytes: number; public_url: string }> }> => {
    const formData = new FormData()
    formData.append('path', dirPath)
    for (const file of files) {
      formData.append('files', file)
    }
    const { data } = await http.post(`/api/file-center/sources/${sourceId}/upload/`, formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
      onUploadProgress: (event) => {
        if (onProgress && event.total && event.total > 0) {
          onProgress(Math.min(100, Math.round((event.loaded / event.total) * 100)))
        }
      },
    })
    return data
  },

  fetchFileBlob: async (sourceId: number, path: string, options?: { archive?: boolean; inline?: boolean }): Promise<Blob> => {
    const { data } = await http.get<Blob>(`/api/file-center/sources/${sourceId}/download/`, {
      params: {
        path,
        archive: options?.archive ? '1' : '0',
        inline: options?.inline ? '1' : '0',
      },
      responseType: 'blob',
    })
    return data
  },

  readTextContent: async (sourceId: number, path: string): Promise<{ path: string; content: string; public_url: string }> => {
    const { data } = await http.get<{ path: string; content: string; public_url: string }>(
      `/api/file-center/sources/${sourceId}/content/`,
      { params: { path } },
    )
    return data
  },

  writeTextContent: async (sourceId: number, path: string, content: string): Promise<{ ok: boolean; size_bytes: number }> => {
    const { data } = await http.put<{ ok: boolean; size_bytes: number }>(
      `/api/file-center/sources/${sourceId}/content/`,
      { path, content },
    )
    return data
  },

  moveEntry: async (sourceId: number, sourcePath: string, targetPath: string): Promise<void> => {
    await http.post(`/api/file-center/sources/${sourceId}/move/`, {
      source_path: sourcePath,
      target_path: targetPath,
    })
  },

  deleteEntry: async (sourceId: number, path: string): Promise<void> => {
    await http.delete(`/api/file-center/sources/${sourceId}/entries/`, {
      params: { path },
    })
  },

  listAuditLogs: async (sourceId?: number): Promise<FileAuditLogItem[]> => {
    const { data } = await http.get<FileAuditLogItem[]>('/api/file-center/audit-logs/', {
      params: sourceId ? { source_id: sourceId } : undefined,
    })
    return data
  },
}
