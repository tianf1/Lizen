import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Check,
  Copy,
  KeyRound,
  Package,
  Plus,
  Settings2,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  type ApplicationDto,
  type AuthMode,
  type ConcurrencyPolicy,
  type TransportMode,
  adminApi,
  parseHwidMode,
} from '@/lib/api'
import { type MessageKey, useI18n } from '@/context/i18n-provider'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Separator } from '@/components/ui/separator'
import {
  Sheet,
  SheetContent,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { Textarea } from '@/components/ui/textarea'
import { ConsoleHeader } from '@/components/console-header'
import { Main } from '@/components/layout/main'
import { StatusBadge } from '@/components/status-badge'

export function Apps() {
  const { t } = useI18n()
  const queryClient = useQueryClient()
  const [searchTerm, setSearchTerm] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  const [keysApp, setKeysApp] = useState<ApplicationDto | null>(null)
  const [policyApp, setPolicyApp] = useState<ApplicationDto | null>(null)

  const appsQuery = useQuery({
    queryKey: ['admin', 'apps'],
    queryFn: () => adminApi.listApps(),
  })

  const apps = (appsQuery.data ?? []).filter(
    (app) =>
      app.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
      app.slug.toLowerCase().includes(searchTerm.toLowerCase())
  )

  return (
    <>
      <ConsoleHeader />
      <Main fixed>
        <div className='flex items-center justify-between'>
          <h1 className='text-2xl font-bold tracking-tight'>
            {t('apps.title')}
          </h1>
          <Button size='sm' onClick={() => setCreateOpen(true)}>
            <Plus />
            {t('apps.create')}
          </Button>
        </div>

        <div className='my-4 flex items-center gap-3'>
          <Input
            placeholder={t('action.search')}
            className='h-9 w-56 lg:w-72'
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
          />
        </div>

        <Separator className='shadow-sm' />

        {appsQuery.isLoading ? (
          <div className='py-12 text-center text-sm text-muted-foreground'>
            {t('common.loading')}
          </div>
        ) : apps.length === 0 ? (
          <div className='py-12 text-center text-sm text-muted-foreground'>
            {t('common.empty')}
          </div>
        ) : (
          <ul className='faded-bottom no-scrollbar grid gap-4 overflow-auto pt-4 pb-16 md:grid-cols-2 lg:grid-cols-3'>
            {apps.map((app) => (
              <li
                key={app.id}
                className='flex flex-col justify-between rounded-lg border p-4 transition-shadow hover:shadow-md'
              >
                <div>
                  <div className='mb-4 flex items-center justify-between'>
                    <div className='flex size-10 items-center justify-center rounded-lg bg-muted'>
                      <Package className='size-5' />
                    </div>
                    <StatusBadge status={app.status} />
                  </div>
                  <h2 className='font-semibold'>{app.name}</h2>
                  <p className='font-mono text-xs text-muted-foreground'>
                    {app.slug}
                  </p>
                  <div className='mt-3 flex flex-wrap gap-1.5'>
                    <Badge variant='outline'>
                      {t(`mode.${app.auth_mode}` as MessageKey)}
                    </Badge>
                    <Badge variant='outline'>
                      {t(`transport.${app.heartbeat_mode}` as MessageKey)}
                    </Badge>
                    <Badge variant='outline'>
                      {t(
                        `hwid.${parseHwidMode(app.hwid_match_mode).kind}` as MessageKey
                      )}
                    </Badge>
                  </div>
                </div>
                <div className='mt-5 flex items-center gap-2'>
                  <Button
                    variant='outline'
                    size='sm'
                    className='flex-1'
                    onClick={() => setKeysApp(app)}
                  >
                    <KeyRound className='size-3.5' />
                    {t('apps.keys')}
                  </Button>
                  <Button
                    variant='outline'
                    size='sm'
                    className='flex-1'
                    onClick={() => setPolicyApp(app)}
                  >
                    <Settings2 className='size-3.5' />
                    {t('apps.policy')}
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Main>

      <CreateAppDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        onCreated={() => {
          queryClient.invalidateQueries({ queryKey: ['admin', 'apps'] })
          queryClient.invalidateQueries({ queryKey: ['admin', 'overview'] })
        }}
      />

      <PublicKeysDialog
        app={keysApp}
        onOpenChange={(open) => !open && setKeysApp(null)}
      />

      <PolicySheet
        app={policyApp}
        onOpenChange={(open) => !open && setPolicyApp(null)}
        onUpdated={() => {
          queryClient.invalidateQueries({ queryKey: ['admin', 'apps'] })
        }}
      />
    </>
  )
}

function CreateAppDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onCreated: () => void
}) {
  const { t } = useI18n()
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [authMode, setAuthMode] = useState<AuthMode>('license_key')
  const [heartbeatMode, setHeartbeatMode] =
    useState<TransportMode>('http_heartbeat')
  const [concurrency, setConcurrency] =
    useState<ConcurrencyPolicy>('reject_new')

  const mutation = useMutation({
    mutationFn: () =>
      adminApi.createApp({
        name: name.trim(),
        slug: slug.trim(),
        auth_mode: authMode,
        heartbeat_mode: heartbeatMode,
        concurrency_policy: concurrency,
      }),
    onSuccess: () => {
      toast.success(t('apps.created'))
      setName('')
      setSlug('')
      onCreated()
      onOpenChange(false)
    },
  })

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='sm:max-w-md'>
        <DialogHeader>
          <DialogTitle>{t('apps.create')}</DialogTitle>
        </DialogHeader>
        <form
          className='grid gap-4'
          onSubmit={(e) => {
            e.preventDefault()
            mutation.mutate()
          }}
        >
          <div className='grid gap-2'>
            <Label htmlFor='app-name'>{t('apps.name')}</Label>
            <Input
              id='app-name'
              required
              value={name}
              onChange={(e) => {
                setName(e.target.value)
                if (!slug) {
                  setSlug(
                    e.target.value
                      .toLowerCase()
                      .replace(/[^a-z0-9]+/g, '-')
                      .replace(/^-|-$/g, '')
                  )
                }
              }}
            />
          </div>
          <div className='grid gap-2'>
            <Label htmlFor='app-slug'>{t('apps.slug')}</Label>
            <Input
              id='app-slug'
              required
              spellCheck={false}
              value={slug}
              onChange={(e) => setSlug(e.target.value)}
            />
          </div>
          <div className='grid grid-cols-2 gap-3'>
            <div className='grid gap-2'>
              <Label>{t('apps.authMode')}</Label>
              <Select
                value={authMode}
                onValueChange={(v) => setAuthMode(v as AuthMode)}
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='license_key'>
                    {t('mode.license_key')}
                  </SelectItem>
                  <SelectItem value='account'>{t('mode.account')}</SelectItem>
                  <SelectItem value='hybrid'>{t('mode.hybrid')}</SelectItem>
                  <SelectItem value='offline_lease'>
                    {t('mode.offline_lease')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className='grid gap-2'>
              <Label>{t('apps.heartbeatMode')}</Label>
              <Select
                value={heartbeatMode}
                onValueChange={(v) => setHeartbeatMode(v as TransportMode)}
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='http_heartbeat'>
                    {t('transport.http_heartbeat')}
                  </SelectItem>
                  <SelectItem value='websocket'>
                    {t('transport.websocket')}
                  </SelectItem>
                  <SelectItem value='hybrid'>
                    {t('transport.hybrid')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className='grid gap-2'>
            <Label>{t('apps.concurrency')}</Label>
            <Select
              value={concurrency}
              onValueChange={(v) => setConcurrency(v as ConcurrencyPolicy)}
            >
              <SelectTrigger className='w-full'>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value='reject_new'>
                  {t('policy.reject_new')}
                </SelectItem>
                <SelectItem value='evict_oldest'>
                  {t('policy.evict_oldest')}
                </SelectItem>
              </SelectContent>
            </Select>
          </div>
          <DialogFooter>
            <Button
              type='button'
              variant='outline'
              onClick={() => onOpenChange(false)}
            >
              {t('action.cancel')}
            </Button>
            <Button type='submit' disabled={mutation.isPending}>
              {t('action.create')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function PublicKeysDialog({
  app,
  onOpenChange,
}: {
  app: ApplicationDto | null
  onOpenChange: (open: boolean) => void
}) {
  const { t } = useI18n()
  const [copiedField, setCopiedField] = useState<string | null>(null)

  const copy = async (field: string, value: string) => {
    await navigator.clipboard.writeText(value)
    setCopiedField(field)
    toast.success(t('action.copied'))
    setTimeout(() => setCopiedField(null), 1500)
  }

  return (
    <Dialog open={!!app} onOpenChange={onOpenChange}>
      <DialogContent className='sm:max-w-lg'>
        <DialogHeader>
          <DialogTitle>
            {app?.name} · {t('apps.keys')}
          </DialogTitle>
        </DialogHeader>
        {app && (
          <div className='space-y-3'>
            {[
              { key: 'id', label: t('apps.appId'), value: app.id },
              {
                key: 'sign',
                label: t('apps.signPub'),
                value: app.sign_pub_key,
              },
              { key: 'kex', label: t('apps.kexPub'), value: app.kex_pub_key },
            ].map((item) => (
              <div key={item.key} className='grid gap-1.5'>
                <Label className='text-xs text-muted-foreground'>
                  {item.label}
                </Label>
                <div className='flex items-center gap-2'>
                  <Input
                    readOnly
                    value={item.value}
                    className='font-mono text-xs'
                  />
                  <Button
                    type='button'
                    variant='outline'
                    size='icon'
                    onClick={() => copy(item.key, item.value)}
                    aria-label={t('action.copy')}
                  >
                    {copiedField === item.key ? (
                      <Check className='size-4' />
                    ) : (
                      <Copy className='size-4' />
                    )}
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
        <DialogFooter>
          <Button variant='outline' onClick={() => onOpenChange(false)}>
            {t('action.close')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function PolicySheet({
  app,
  onOpenChange,
  onUpdated,
}: {
  app: ApplicationDto | null
  onOpenChange: (open: boolean) => void
  onUpdated: () => void
}) {
  const { t } = useI18n()
  return (
    <Sheet open={!!app} onOpenChange={onOpenChange}>
      <SheetContent className='flex flex-col overflow-y-auto sm:max-w-md'>
        <SheetHeader>
          <SheetTitle>
            {app?.name} · {t('apps.policy')}
          </SheetTitle>
        </SheetHeader>
        {app && (
          <PolicyForm
            key={app.id}
            app={app}
            onClose={() => onOpenChange(false)}
            onUpdated={onUpdated}
          />
        )}
      </SheetContent>
    </Sheet>
  )
}

function PolicyForm({
  app,
  onClose,
  onUpdated,
}: {
  app: ApplicationDto
  onClose: () => void
  onUpdated: () => void
}) {
  const { t } = useI18n()
  const initialHwid = parseHwidMode(app.hwid_match_mode)
  const [authMode, setAuthMode] = useState<AuthMode>(app.auth_mode)
  const [heartbeatMode, setHeartbeatMode] = useState<TransportMode>(
    app.heartbeat_mode
  )
  const [interval, setInterval] = useState(String(app.heartbeat_interval_sec))
  const [hwidKind, setHwidKind] = useState<'strict' | 'fuzzy'>(initialHwid.kind)
  const [threshold, setThreshold] = useState(String(app.hwid_fuzzy_threshold))
  const [concurrency, setConcurrency] = useState<ConcurrencyPolicy>(
    app.concurrency_policy
  )
  const [unbindMax, setUnbindMax] = useState(String(app.unbind_max_count))
  const [unbindDeduct, setUnbindDeduct] = useState(
    String(app.unbind_deduct_sec)
  )
  const [offlineLeaseMax, setOfflineLeaseMax] = useState(
    String(app.offline_lease_max_sec)
  )
  const [latestVersion, setLatestVersion] = useState(app.latest_version ?? '')
  const [minVersion, setMinVersion] = useState(app.min_supported_version ?? '')
  const [downloadUrl, setDownloadUrl] = useState(app.download_url ?? '')
  const [announcement, setAnnouncement] = useState(app.announcement_md ?? '')

  const mutation = useMutation({
    mutationFn: () => {
      const pct = Math.min(100, Math.max(1, Number(threshold) || 70))
      return adminApi.updateAppPolicy(app.id, {
        auth_mode: authMode,
        heartbeat_mode: heartbeatMode,
        heartbeat_interval_sec: Number(interval) || 45,
        hwid_match_mode:
          hwidKind === 'fuzzy'
            ? { mode: 'fuzzy', threshold_pct: pct }
            : 'strict',
        hwid_fuzzy_threshold: pct,
        concurrency_policy: concurrency,
        unbind_max_count: Number(unbindMax) || 0,
        unbind_deduct_sec: Number(unbindDeduct) || 0,
        offline_lease_max_sec: Number(offlineLeaseMax) || 0,
        latest_version: latestVersion.trim() || null,
        min_supported_version: minVersion.trim() || null,
        download_url: downloadUrl.trim() || null,
        announcement_md: announcement.trim() || null,
      })
    },
    onSuccess: () => {
      toast.success(t('apps.updated'))
      onUpdated()
      onClose()
    },
  })

  return (
    <form
      className='flex flex-1 flex-col gap-4 px-4 pb-4'
      onSubmit={(e) => {
        e.preventDefault()
        mutation.mutate()
      }}
    >
      <div className='grid grid-cols-2 gap-3'>
        <div className='grid gap-1.5'>
          <Label>{t('apps.authMode')}</Label>
          <Select
            value={authMode}
            onValueChange={(v) => setAuthMode(v as AuthMode)}
          >
            <SelectTrigger className='w-full'>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value='license_key'>
                {t('mode.license_key')}
              </SelectItem>
              <SelectItem value='account'>{t('mode.account')}</SelectItem>
              <SelectItem value='hybrid'>{t('mode.hybrid')}</SelectItem>
              <SelectItem value='offline_lease'>
                {t('mode.offline_lease')}
              </SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className='grid gap-1.5'>
          <Label>{t('apps.heartbeatMode')}</Label>
          <Select
            value={heartbeatMode}
            onValueChange={(v) => setHeartbeatMode(v as TransportMode)}
          >
            <SelectTrigger className='w-full'>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value='http_heartbeat'>
                {t('transport.http_heartbeat')}
              </SelectItem>
              <SelectItem value='websocket'>
                {t('transport.websocket')}
              </SelectItem>
              <SelectItem value='hybrid'>{t('transport.hybrid')}</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>

      <div className='grid grid-cols-2 gap-3'>
        <div className='grid gap-1.5'>
          <Label>{t('apps.heartbeatInterval')}</Label>
          <Input
            type='number'
            min={15}
            max={300}
            value={interval}
            onChange={(e) => setInterval(e.target.value)}
          />
        </div>
        <div className='grid gap-1.5'>
          <Label>{t('apps.concurrency')}</Label>
          <Select
            value={concurrency}
            onValueChange={(v) => setConcurrency(v as ConcurrencyPolicy)}
          >
            <SelectTrigger className='w-full'>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value='reject_new'>
                {t('policy.reject_new')}
              </SelectItem>
              <SelectItem value='evict_oldest'>
                {t('policy.evict_oldest')}
              </SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>

      <div className='grid grid-cols-2 gap-3'>
        <div className='grid gap-1.5'>
          <Label>{t('apps.hwidMode')}</Label>
          <Select
            value={hwidKind}
            onValueChange={(v) => setHwidKind(v as 'strict' | 'fuzzy')}
          >
            <SelectTrigger className='w-full'>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value='strict'>{t('hwid.strict')}</SelectItem>
              <SelectItem value='fuzzy'>{t('hwid.fuzzy')}</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className='grid gap-1.5'>
          <Label>{t('apps.hwidThreshold')}</Label>
          <Input
            type='number'
            min={1}
            max={100}
            value={threshold}
            onChange={(e) => setThreshold(e.target.value)}
          />
        </div>
      </div>

      <div className='grid grid-cols-3 gap-3'>
        <div className='grid gap-1.5'>
          <Label>{t('apps.unbindMax')}</Label>
          <Input
            type='number'
            min={0}
            value={unbindMax}
            onChange={(e) => setUnbindMax(e.target.value)}
          />
        </div>
        <div className='grid gap-1.5'>
          <Label>{t('apps.unbindDeduct')}</Label>
          <Input
            type='number'
            min={0}
            value={unbindDeduct}
            onChange={(e) => setUnbindDeduct(e.target.value)}
          />
        </div>
        <div className='grid gap-1.5'>
          <Label>{t('apps.offlineLeaseMax')}</Label>
          <Input
            type='number'
            min={0}
            value={offlineLeaseMax}
            onChange={(e) => setOfflineLeaseMax(e.target.value)}
          />
        </div>
      </div>

      <div className='grid grid-cols-2 gap-3'>
        <div className='grid gap-1.5'>
          <Label>{t('apps.latestVersion')}</Label>
          <Input
            value={latestVersion}
            onChange={(e) => setLatestVersion(e.target.value)}
            placeholder='1.0.0'
          />
        </div>
        <div className='grid gap-1.5'>
          <Label>{t('apps.minVersion')}</Label>
          <Input
            value={minVersion}
            onChange={(e) => setMinVersion(e.target.value)}
            placeholder='1.0.0'
          />
        </div>
      </div>

      <div className='grid gap-1.5'>
        <Label>{t('apps.downloadUrl')}</Label>
        <Input
          type='url'
          value={downloadUrl}
          onChange={(e) => setDownloadUrl(e.target.value)}
          placeholder='https://'
        />
      </div>

      <div className='grid gap-1.5'>
        <Label>{t('apps.announcement')}</Label>
        <Textarea
          rows={3}
          value={announcement}
          onChange={(e) => setAnnouncement(e.target.value)}
        />
      </div>

      <SheetFooter className='mt-auto px-0'>
        <Button type='button' variant='outline' onClick={onClose}>
          {t('action.cancel')}
        </Button>
        <Button type='submit' disabled={mutation.isPending}>
          {t('action.save')}
        </Button>
      </SheetFooter>
    </form>
  )
}
