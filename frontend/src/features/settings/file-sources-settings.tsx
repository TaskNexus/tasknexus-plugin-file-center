import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import {
  Badge,
  Button,
  Card,
  Dialog,
  EmptyState,
  Field,
  Input,
  Loading,
  Select,
  Switch,
  Textarea,
  confirm,
  errorMessage,
  toast,
  type PluginGeneralSettingsSectionProps,
} from '@tasknexus/plugin-sdk'
import {
  fileCenterApi,
  fileCenterKeys,
  type FileDriverType,
  type FileSourceItem,
} from '@/service/file-center'

export function FileSourcesSettingsPanel(_props: PluginGeneralSettingsSectionProps) {
  const queryClient = useQueryClient()
  const sourcesQuery = useQuery({
    queryKey: fileCenterKeys.sources(),
    queryFn: () => fileCenterApi.listSources(),
  })

  const [dialogOpen, setDialogOpen] = useState(false)
  const [editing, setEditing] = useState<FileSourceItem | null>(null)
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [driver, setDriver] = useState<FileDriverType>('dufs')
  const [baseUrl, setBaseUrl] = useState('http://dl.gem.io/')
  const [host, setHost] = useState('')
  const [port, setPort] = useState('22')
  const [username, setUsername] = useState('')
  const [secret, setSecret] = useState('')
  const [rootPath, setRootPath] = useState('/')
  const [publicUrlPrefix, setPublicUrlPrefix] = useState('http://dl.gem.io')
  const [allowWrite, setAllowWrite] = useState(true)
  const [allowDelete, setAllowDelete] = useState(true)
  const [isDefault, setIsDefault] = useState(true)
  const [enabled, setEnabled] = useState(true)
  const [description, setDescription] = useState('')

  const openCreate = (presetDlGem = false) => {
    setEditing(null)
    setName(presetDlGem ? '内网文件服务 (dl.gem.io)' : '')
    setSlug(presetDlGem ? 'dl-gem-io' : '')
    setDriver('dufs')
    setBaseUrl(presetDlGem ? 'http://dl.gem.io/' : '')
    setHost('')
    setPort('22')
    setUsername('')
    setSecret('')
    setRootPath('/')
    setPublicUrlPrefix(presetDlGem ? 'http://dl.gem.io' : '')
    setAllowWrite(true)
    setAllowDelete(true)
    setIsDefault((sourcesQuery.data ?? []).length === 0)
    setEnabled(true)
    setDescription(presetDlGem ? '局域网 dufs 文件服务器，支持浏览与自动化测试产物直传。' : '')
    setDialogOpen(true)
  }

  const openEdit = (source: FileSourceItem) => {
    setEditing(source)
    setName(source.name)
    setSlug(source.slug)
    setDriver(source.driver)
    setBaseUrl(source.base_url)
    setHost(source.host)
    setPort(String(source.port || 22))
    setUsername(source.username)
    setSecret('')
    setRootPath(source.root_path || '/')
    setPublicUrlPrefix(source.public_url_prefix)
    setAllowWrite(source.allow_write)
    setAllowDelete(source.allow_delete)
    setIsDefault(source.is_default)
    setEnabled(source.enabled)
    setDescription(source.description)
    setDialogOpen(true)
  }

  const saveMutation = useMutation({
    mutationFn: () => {
      const payload = {
        name: name.trim(),
        slug: slug.trim(),
        driver,
        base_url: driver === 'dufs' ? baseUrl.trim() : '',
        host: driver === 'sftp' ? host.trim() : '',
        port: driver === 'sftp' ? Number(port) || 22 : 22,
        username: username.trim(),
        ...(secret ? { secret } : {}),
        root_path: rootPath.trim() || '/',
        public_url_prefix: publicUrlPrefix.trim(),
        allow_write: allowWrite,
        allow_delete: allowDelete,
        is_default: isDefault,
        enabled,
        description: description.trim(),
      }
      return editing
        ? fileCenterApi.updateSource(editing.id, payload)
        : fileCenterApi.createSource(payload)
    },
    onSuccess: () => {
      toast.success(editing ? '文件源已更新' : '文件源已创建')
      setDialogOpen(false)
      void queryClient.invalidateQueries({ queryKey: fileCenterKeys.sources() })
    },
    onError: (error) => toast.error(errorMessage(error, '保存文件源失败')),
  })

  const seedMutation = useMutation({
    mutationFn: () => fileCenterApi.seedDefaultSource(),
    onSuccess: (result) => {
      toast.success(result.created ? '已初始化 dl.gem.io 文件源' : 'dl.gem.io 文件源已存在')
      void queryClient.invalidateQueries({ queryKey: fileCenterKeys.sources() })
    },
    onError: (error) => toast.error(errorMessage(error, '初始化默认文件源失败')),
  })

  const testMutation = useMutation({
    mutationFn: (sourceId: number) => fileCenterApi.testSource(sourceId),
    onSuccess: (result) => {
      toast.success(`连接正常（根目录共 ${result.item_count} 项）`)
    },
    onError: (error) => toast.error(errorMessage(error, '连接测试失败')),
  })

  const deleteMutation = useMutation({
    mutationFn: (sourceId: number) => fileCenterApi.deleteSource(sourceId),
    onSuccess: () => {
      toast.success('文件源已删除')
      void queryClient.invalidateQueries({ queryKey: fileCenterKeys.sources() })
    },
    onError: (error) => toast.error(errorMessage(error, '删除文件源失败')),
  })

  if (sourcesQuery.isLoading) {
    return <Loading label="加载文件源配置..." />
  }

  const sources = sourcesQuery.data ?? []

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-text-secondary system-xs-regular">
          已配置 {sources.length} 个局域网文件源，可同时供「文件中心」与「自动化测试产物存储」使用。
        </span>
        <div className="flex items-center gap-2">
          <Button size="small" variant="secondary" disabled={seedMutation.isPending} onClick={() => seedMutation.mutate()}>
            一键初始化 dl.gem.io
          </Button>
          <Button size="small" variant="primary" onClick={() => openCreate(false)}>
            新增文件源
          </Button>
        </div>
      </div>

      {sources.length === 0 ? (
        <Card className="p-8">
          <EmptyState
            icon="icon-[ri--folder-cloud-line]"
            title="尚未配置局域网文件源"
            description="点击「一键初始化 dl.gem.io」即可快速接入 http://dl.gem.io/，或手动添加 SFTP / 本地文件源。"
          />
        </Card>
      ) : (
        <div className="flex flex-col gap-3">
          {sources.map((source) => (
            <Card key={source.id} className="flex flex-wrap items-center justify-between gap-3 p-4">
              <div className="flex min-w-0 flex-col gap-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-text-primary system-sm-semibold">{source.name}</span>
                  <span className="system-xs-regular text-text-tertiary">{source.slug}</span>
                  <Badge tone="blue">{source.driver.toUpperCase()}</Badge>
                  {source.is_default && <Badge tone="green">默认源</Badge>}
                  {!source.enabled && <Badge tone="gray">已停用</Badge>}
                  {source.allow_write && <Badge>可写</Badge>}
                  {source.allow_delete && <Badge>可删</Badge>}
                </div>
                <div className="flex flex-wrap items-center gap-2 text-text-tertiary system-xs-regular">
                  <span className="system-xs-regular text-text-secondary">
                    {source.driver === 'dufs'
                      ? source.base_url
                      : source.driver === 'sftp'
                        ? `sftp://${source.username ? `${source.username}@` : ''}${source.host}:${source.port}${source.root_path}`
                        : source.root_path}
                  </span>
                  {source.public_url_prefix && (
                    <span>
                      直链前缀：<span className="system-xs-regular">{source.public_url_prefix}</span>
                    </span>
                  )}
                </div>
              </div>
              <div className="flex items-center gap-2">
                <Button
                  size="small"
                  variant="secondary"
                  disabled={testMutation.isPending}
                  onClick={() => testMutation.mutate(source.id)}
                >
                  测试连接
                </Button>
                <Button size="small" variant="ghost" onClick={() => openEdit(source)}>
                  编辑
                </Button>
                <Button
                  size="small"
                  variant="ghost"
                  tone="destructive"
                  onClick={async () => {
                    const ok = await confirm({
                      title: `删除文件源「${source.name}」`,
                      description: '删除仅移除平台配置，不会删除远端服务器上的文件。',
                      confirmText: '确认删除',
                      destructive: true,
                    })
                    if (ok) deleteMutation.mutate(source.id)
                  }}
                >
                  删除
                </Button>
              </div>
            </Card>
          ))}
        </div>
      )}

      <Dialog
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        width={640}
        title={editing ? `编辑文件源：${editing.name}` : '新增文件源'}
        footer={
          <>
            <Button size="small" variant="ghost" onClick={() => setDialogOpen(false)}>
              取消
            </Button>
            <Button
              size="small"
              variant="primary"
              disabled={!name.trim() || !slug.trim() || saveMutation.isPending}
              onClick={() => saveMutation.mutate()}
            >
              保存
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="显示名称">
              <Input value={name} onChange={(event) => setName(event.target.value)} placeholder="内网文件服务 (dl.gem.io)" />
            </Field>
            <Field label="唯一标识（slug）">
              <Input value={slug} onChange={(event) => setSlug(event.target.value)} placeholder="dl-gem-io" />
            </Field>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="驱动协议">
              <Select
                value={driver}
                options={[
                  { value: 'dufs', label: 'dufs / WebDAV（推荐，支持局域网直传）' },
                  { value: 'sftp', label: 'SFTP（SSH 服务器目录）' },
                  { value: 'local', label: 'Local（宿主机/容器挂载目录）' },
                ]}
                onChange={(value) => setDriver(value as FileDriverType)}
              />
            </Field>
            <Field label="根目录路径">
              <Input value={rootPath} onChange={(event) => setRootPath(event.target.value)} placeholder="/" />
            </Field>
          </div>

          {driver === 'dufs' && (
            <Field label="dufs 服务地址">
              <Input value={baseUrl} onChange={(event) => setBaseUrl(event.target.value)} placeholder="http://dl.gem.io/" />
            </Field>
          )}

          {driver === 'sftp' && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label="SFTP 主机地址">
                <Input value={host} onChange={(event) => setHost(event.target.value)} placeholder="192.168.x.x" />
              </Field>
              <Field label="端口">
                <Input type="number" value={port} onChange={(event) => setPort(event.target.value)} />
              </Field>
            </div>
          )}

          {driver !== 'local' && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label="用户名（可选）">
                <Input value={username} onChange={(event) => setUsername(event.target.value)} />
              </Field>
              <Field label={`密码 / 密钥（${editing?.has_secret ? '已配置，留空保持不变' : '可选'}）`}>
                <Input type="password" value={secret} onChange={(event) => setSecret(event.target.value)} />
              </Field>
            </div>
          )}

          <Field label="内网直链前缀（可选，如 http://dl.gem.io）">
            <Input
              value={publicUrlPrefix}
              onChange={(event) => setPublicUrlPrefix(event.target.value)}
              placeholder="http://dl.gem.io"
            />
          </Field>

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Field label="允许写入">
              <Switch checked={allowWrite} onChange={setAllowWrite} />
            </Field>
            <Field label="允许删除">
              <Switch checked={allowDelete} onChange={setAllowDelete} />
            </Field>
            <Field label="设为默认源">
              <Switch checked={isDefault} onChange={setIsDefault} />
            </Field>
            <Field label="启用">
              <Switch checked={enabled} onChange={setEnabled} />
            </Field>
          </div>

          <Field label="备注说明">
            <Textarea rows={2} value={description} onChange={(event) => setDescription(event.target.value)} />
          </Field>
        </div>
      </Dialog>
    </div>
  )
}
