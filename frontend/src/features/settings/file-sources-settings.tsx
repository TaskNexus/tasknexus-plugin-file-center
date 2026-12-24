import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Badge,
  Button,
  Drawer,
  EmptyState,
  Field,
  Input,
  Panel,
  ResourceToolbar,
  SecretField,
  Select,
  SettingSwitch,
  SettingsQueryGuard,
  StatusDot,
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

type DriverFilter = 'all' | FileDriverType

function formatSourceUri(source: FileSourceItem): string {
  if (source.driver === 'dufs') {
    return source.base_url
  }
  if (source.driver === 'sftp') {
    return `sftp://${source.username ? `${source.username}@` : ''}${source.host}:${source.port}${source.root_path}`
  }
  return source.root_path
}

export function FileSourcesSettingsPanel(_props: PluginGeneralSettingsSectionProps) {
  const { t } = useTranslation('fileCenterSettings')
  const queryClient = useQueryClient()
  const sourcesQuery = useQuery({
    queryKey: fileCenterKeys.sources(),
    queryFn: () => fileCenterApi.listSources(),
  })

  const [search, setSearch] = useState('')
  const [driverFilter, setDriverFilter] = useState<DriverFilter>('all')
  const [testingId, setTestingId] = useState<number | null>(null)

  const [drawerOpen, setDrawerOpen] = useState(false)
  const [editing, setEditing] = useState<FileSourceItem | null>(null)
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [driver, setDriver] = useState<FileDriverType>('dufs')
  const [baseUrl, setBaseUrl] = useState('')
  const [host, setHost] = useState('')
  const [port, setPort] = useState('22')
  const [username, setUsername] = useState('')
  const [secret, setSecret] = useState('')
  const [rootPath, setRootPath] = useState('/')
  const [publicUrlPrefix, setPublicUrlPrefix] = useState('')
  const [allowWrite, setAllowWrite] = useState(true)
  const [allowDelete, setAllowDelete] = useState(true)
  const [isDefault, setIsDefault] = useState(true)
  const [enabled, setEnabled] = useState(true)
  const [description, setDescription] = useState('')

  const openCreate = () => {
    setEditing(null)
    setName('')
    setSlug('')
    setDriver('dufs')
    setBaseUrl('')
    setHost('')
    setPort('22')
    setUsername('')
    setSecret('')
    setRootPath('/')
    setPublicUrlPrefix('')
    setAllowWrite(true)
    setAllowDelete(true)
    setIsDefault((sourcesQuery.data ?? []).length === 0)
    setEnabled(true)
    setDescription('')
    setDrawerOpen(true)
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
    setDrawerOpen(true)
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
      toast.success(editing ? t('sources.updated') : t('sources.created'))
      setDrawerOpen(false)
      void queryClient.invalidateQueries({ queryKey: fileCenterKeys.sources() })
    },
    onError: (error) => toast.error(errorMessage(error, t('sources.saveFailed'))),
  })

  const seedMutation = useMutation({
    mutationFn: () => fileCenterApi.seedDefaultSource(),
    onSuccess: (result) => {
      toast.success(result.created ? t('sources.seedCreated') : t('sources.seedExists'))
      void queryClient.invalidateQueries({ queryKey: fileCenterKeys.sources() })
    },
    onError: (error) => toast.error(errorMessage(error, t('sources.seedFailed'))),
  })

  const testMutation = useMutation({
    mutationFn: (sourceId: number) => fileCenterApi.testSource(sourceId),
    onMutate: (sourceId) => {
      setTestingId(sourceId)
    },
    onSuccess: (result) => {
      toast.success(t('sources.testSuccess', { count: result.item_count }))
    },
    onError: (error) => toast.error(errorMessage(error, t('sources.testFailed'))),
    onSettled: () => {
      setTestingId(null)
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (sourceId: number) => fileCenterApi.deleteSource(sourceId),
    onSuccess: () => {
      toast.success(t('sources.deleted'))
      void queryClient.invalidateQueries({ queryKey: fileCenterKeys.sources() })
    },
    onError: (error) => toast.error(errorMessage(error, t('sources.deleteFailed'))),
  })

  const sources = sourcesQuery.data ?? []

  const filteredSources = useMemo(() => {
    const keyword = search.trim().toLowerCase()
    return sources.filter((source) => {
      if (driverFilter !== 'all' && source.driver !== driverFilter) {
        return false
      }
      if (!keyword) {
        return true
      }
      const uri = formatSourceUri(source).toLowerCase()
      return (
        source.name.toLowerCase().includes(keyword) ||
        source.slug.toLowerCase().includes(keyword) ||
        uri.includes(keyword) ||
        source.public_url_prefix.toLowerCase().includes(keyword)
      )
    })
  }, [sources, search, driverFilter])

  const parsedPort = Number(port)
  const canSave =
    Boolean(name.trim()) &&
    Boolean(slug.trim()) &&
    (driver !== 'dufs' || Boolean(baseUrl.trim())) &&
    (driver !== 'sftp' || (Boolean(host.trim()) && Number.isInteger(parsedPort) && parsedPort > 0 && parsedPort <= 65535))

  const summaryText =
    filteredSources.length === sources.length
      ? t('sources.totalSummary', { count: sources.length })
      : t('sources.filteredSummary', { shown: filteredSources.length, total: sources.length })

  const handleDeleteSource = async (source: FileSourceItem) => {
    const confirmed = await confirm({
      title: t('sources.deleteConfirmTitle', { name: source.name }),
      description: t('sources.deleteConfirmDescription'),
      confirmText: t('sources.deleteConfirmAction'),
      destructive: true,
    })
    if (confirmed) {
      deleteMutation.mutate(source.id)
    }
  }

  return (
    <SettingsQueryGuard
      isLoading={sourcesQuery.isLoading}
      isError={sourcesQuery.isError}
      error={sourcesQuery.error}
      errorTitle={t('common.loadFailed')}
      onRetry={() => {
        void sourcesQuery.refetch()
      }}
    >
      <div className="flex flex-col gap-4">
        <ResourceToolbar
          search={search}
          onSearchChange={setSearch}
          searchPlaceholder={t('sources.searchPlaceholder')}
          filters={
            <div className="w-36">
              <Select
                size="small"
                value={driverFilter}
                onChange={(value) => setDriverFilter(value as DriverFilter)}
                options={[
                  { value: 'all', label: t('sources.driverFilterAll') },
                  { value: 'dufs', label: 'DUFS' },
                  { value: 'sftp', label: 'SFTP' },
                  { value: 'local', label: 'LOCAL' },
                ]}
              />
            </div>
          }
          summary={summaryText}
          actions={
            <>
              <Button
                size="small"
                variant="secondary"
                loading={seedMutation.isPending}
                onClick={() => seedMutation.mutate()}
              >
                <span className="icon-[ri--magic-line] size-3.5" />
                {t('sources.seedAction')}
              </Button>
              <Button size="small" variant="primary" onClick={openCreate}>
                <span className="icon-[ri--add-line] size-3.5" />
                {t('sources.addAction')}
              </Button>
            </>
          }
        />

        {sources.length === 0 ? (
          <Panel className="p-8">
            <EmptyState
              icon="icon-[ri--folder-cloud-line]"
              title={t('sources.emptyTitle')}
              description={t('sources.emptyDescription')}
              action={
                <div className="flex flex-wrap items-center justify-center gap-2">
                  <Button
                    size="small"
                    variant="secondary"
                    loading={seedMutation.isPending}
                    onClick={() => seedMutation.mutate()}
                  >
                    <span className="icon-[ri--magic-line] size-3.5" />
                    {t('sources.seedAction')}
                  </Button>
                  <Button size="small" variant="primary" onClick={openCreate}>
                    <span className="icon-[ri--add-line] size-3.5" />
                    {t('sources.addAction')}
                  </Button>
                </div>
              }
            />
          </Panel>
        ) : filteredSources.length === 0 ? (
          <Panel className="p-8">
            <EmptyState
              icon="icon-[ri--search-line]"
              title={t('sources.noMatchTitle')}
              description={t('sources.noMatchDescription')}
              action={
                <Button
                  size="small"
                  variant="secondary"
                  onClick={() => {
                    setSearch('')
                    setDriverFilter('all')
                  }}
                >
                  {t('common.clearFilters')}
                </Button>
              }
            />
          </Panel>
        ) : (
          <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2 2xl:grid-cols-3">
            {filteredSources.map((source) => (
              <Panel key={source.id} className="flex flex-col justify-between gap-3.5 p-4">
                <div className="flex flex-col gap-2">
                  <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                    <StatusDot tone={source.enabled ? 'success' : 'disabled'} />
                    <span className="truncate text-text-primary system-md-semibold">
                      {source.name}
                    </span>
                    <Badge tone="gray" size="small">
                      {source.slug}
                    </Badge>
                    <Badge tone="blue" size="small" uppercase>
                      {source.driver}
                    </Badge>
                    {source.is_default ? (
                      <Badge tone="accent" size="small">
                        {t('sources.defaultBadge')}
                      </Badge>
                    ) : null}
                    {!source.enabled ? (
                      <Badge tone="gray" size="small">
                        {t('sources.disabledBadge')}
                      </Badge>
                    ) : null}
                  </div>

                  <div className="flex flex-col gap-1 text-text-secondary system-xs-regular tabular-nums">
                    <div className="flex items-center gap-1.5 truncate">
                      <span className="icon-[ri--server-line] size-3.5 shrink-0 text-text-quaternary" />
                      <span className="truncate">{formatSourceUri(source)}</span>
                    </div>
                    {source.public_url_prefix ? (
                      <div className="flex items-center gap-1.5 truncate text-text-tertiary">
                        <span className="icon-[ri--link] size-3.5 shrink-0 text-text-quaternary" />
                        <span className="truncate">
                          {t('sources.publicUrlPrefixMeta', { value: source.public_url_prefix })}
                        </span>
                      </div>
                    ) : null}
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    {source.allow_write ? (
                      <Badge tone="gray" size="small">
                        {t('sources.writableBadge')}
                      </Badge>
                    ) : null}
                    {source.allow_delete ? (
                      <Badge tone="gray" size="small">
                        {t('sources.deletableBadge')}
                      </Badge>
                    ) : null}
                  </div>

                  {source.description ? (
                    <p className="line-clamp-2 text-text-tertiary system-xs-regular">
                      {source.description}
                    </p>
                  ) : null}
                </div>

                <div className="flex items-center justify-end gap-1.5 border-t-[0.5px] border-divider-subtle pt-3">
                  <Button
                    size="small"
                    variant="secondary"
                    loading={testingId === source.id}
                    disabled={testingId !== null && testingId !== source.id}
                    onClick={() => testMutation.mutate(source.id)}
                  >
                    <span className="icon-[ri--plug-line] size-3.5" />
                    {t('sources.testConnection')}
                  </Button>
                  <Button size="small" variant="ghost" onClick={() => openEdit(source)}>
                    {t('common.edit')}
                  </Button>
                  <Button
                    size="small"
                    variant="ghost"
                    tone="destructive"
                    onClick={() => void handleDeleteSource(source)}
                  >
                    {t('common.delete')}
                  </Button>
                </div>
              </Panel>
            ))}
          </div>
        )}

        <Drawer
          open={drawerOpen}
          onOpenChange={setDrawerOpen}
          width={560}
          title={
            editing
              ? t('sourceForm.editTitle', { name: editing.name })
              : t('sourceForm.createTitle')
          }
          description={
            editing ? t('sourceForm.editDescription') : t('sourceForm.createDescription')
          }
          footer={
            <>
              <Button size="small" variant="secondary" onClick={() => setDrawerOpen(false)}>
                {t('common.cancel')}
              </Button>
              <Button
                size="small"
                variant="primary"
                disabled={!canSave || saveMutation.isPending}
                loading={saveMutation.isPending}
                onClick={() => saveMutation.mutate()}
              >
                {t('common.save')}
              </Button>
            </>
          }
        >
          <div className="flex flex-col gap-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label={t('sourceForm.name')} required>
                <Input
                  value={name}
                  onChange={(event) => setName(event.target.value)}
                  placeholder={t('sourceForm.namePlaceholder')}
                />
              </Field>
              <Field label={t('sourceForm.slug')} required>
                <Input
                  value={slug}
                  onChange={(event) => setSlug(event.target.value)}
                  placeholder={t('sourceForm.slugPlaceholder')}
                />
              </Field>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label={t('sourceForm.driver')} required>
                <Select
                  value={driver}
                  options={[
                    { value: 'dufs', label: t('sourceForm.driverDufs') },
                    { value: 'sftp', label: t('sourceForm.driverSftp') },
                    { value: 'local', label: t('sourceForm.driverLocal') },
                  ]}
                  onChange={(value) => setDriver(value as FileDriverType)}
                />
              </Field>
              <Field label={t('sourceForm.rootPath')}>
                <Input
                  value={rootPath}
                  onChange={(event) => setRootPath(event.target.value)}
                  placeholder={t('sourceForm.rootPathPlaceholder')}
                />
              </Field>
            </div>

            {driver === 'dufs' ? (
              <Field label={t('sourceForm.baseUrl')} required>
                <Input
                  value={baseUrl}
                  onChange={(event) => setBaseUrl(event.target.value)}
                  placeholder={t('sourceForm.baseUrlPlaceholder')}
                />
              </Field>
            ) : null}

            {driver === 'sftp' ? (
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-[minmax(0,1fr)_120px]">
                <Field label={t('sourceForm.host')} required>
                  <Input
                    value={host}
                    onChange={(event) => setHost(event.target.value)}
                    placeholder={t('sourceForm.hostPlaceholder')}
                  />
                </Field>
                <Field label={t('sourceForm.port')} required>
                  <Input
                    type="number"
                    className="tabular-nums"
                    value={port}
                    onChange={(event) => setPort(event.target.value)}
                    placeholder={t('sourceForm.portPlaceholder')}
                  />
                </Field>
              </div>
            ) : null}

            {driver !== 'local' ? (
              <>
                <Field label={t('sourceForm.username')}>
                  <Input
                    value={username}
                    onChange={(event) => setUsername(event.target.value)}
                    placeholder={t('sourceForm.usernamePlaceholder')}
                  />
                </Field>
                <SecretField
                  label={t('sourceForm.secret')}
                  value={secret}
                  configured={Boolean(editing?.has_secret)}
                  placeholder={t('sourceForm.secretPlaceholder')}
                  hint={editing?.has_secret ? t('sourceForm.secretKeepHint') : undefined}
                  onChange={setSecret}
                />
              </>
            ) : null}

            <Field
              label={t('sourceForm.publicUrlPrefix')}
              hint={t('sourceForm.publicUrlPrefixHint')}
            >
              <Input
                value={publicUrlPrefix}
                onChange={(event) => setPublicUrlPrefix(event.target.value)}
                placeholder={t('sourceForm.publicUrlPrefixPlaceholder')}
              />
            </Field>

            <div className="flex flex-col gap-2">
              <SettingSwitch
                compact
                title={t('sourceForm.allowWriteTitle')}
                description={t('sourceForm.allowWriteDescription')}
                checked={allowWrite}
                onChange={setAllowWrite}
              />
              <SettingSwitch
                compact
                title={t('sourceForm.allowDeleteTitle')}
                description={t('sourceForm.allowDeleteDescription')}
                checked={allowDelete}
                onChange={setAllowDelete}
              />
              <SettingSwitch
                compact
                title={t('sourceForm.isDefaultTitle')}
                description={t('sourceForm.isDefaultDescription')}
                checked={isDefault}
                onChange={setIsDefault}
              />
              <SettingSwitch
                compact
                title={t('sourceForm.enabledTitle')}
                description={t('sourceForm.enabledDescription')}
                checked={enabled}
                onChange={setEnabled}
              />
            </div>

            <Field label={t('sourceForm.description')}>
              <Textarea
                rows={2}
                value={description}
                onChange={(event) => setDescription(event.target.value)}
                placeholder={t('sourceForm.descriptionPlaceholder')}
              />
            </Field>
          </div>
        </Drawer>
      </div>
    </SettingsQueryGuard>
  )
}
