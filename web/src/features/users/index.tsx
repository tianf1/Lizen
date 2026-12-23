import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Copy, FileKey2, Laptop, MoreHorizontal, Unlink } from 'lucide-react'
import { toast } from 'sonner'
import {
  type EntitlementDto,
  type SubjectDto,
  type SubjectStatus,
  adminApi,
} from '@/lib/api'
import { type MessageKey, useI18n } from '@/context/i18n-provider'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { ConsoleHeader } from '@/components/console-header'
import { Main } from '@/components/layout/main'
import { StatusBadge, formatTime, shortId } from '@/components/status-badge'

const PAGE_SIZE = 50

export function Users() {
  const { t, locale } = useI18n()
  const queryClient = useQueryClient()
  const [chosenAppId, setSelectedAppId] = useState('')
  const [offset, setOffset] = useState(0)
  const [statusTarget, setStatusTarget] = useState<{
    subject: SubjectDto
    nextStatus: SubjectStatus
  } | null>(null)
  const [banReason, setBanReason] = useState('')
  const [kickSessions, setKickSessions] = useState(true)
  const [devicesEnt, setDevicesEnt] = useState<EntitlementDto | null>(null)
  const [leaseEnt, setLeaseEnt] = useState<EntitlementDto | null>(null)

  const appsQuery = useQuery({
    queryKey: ['admin', 'apps'],
    queryFn: () => adminApi.listApps(),
  })

  const apps = appsQuery.data ?? []
  const selectedAppId = chosenAppId || apps[0]?.id || ''

  const subjectsQuery = useQuery({
    queryKey: ['admin', 'subjects', selectedAppId, offset],
    queryFn: () =>
      adminApi.listSubjects(selectedAppId, { limit: PAGE_SIZE, offset }),
    enabled: Boolean(selectedAppId),
  })

  const statusMutation = useMutation({
    mutationFn: () => {
      if (!statusTarget) throw new Error('missing target')
      return adminApi.updateSubjectStatus(
        selectedAppId,
        statusTarget.subject.id,
        {
          status: statusTarget.nextStatus,
          ban_reason: banReason.trim() || null,
          kick_sessions:
            statusTarget.nextStatus !== 'active' ? kickSessions : false,
        }
      )
    },
    onSuccess: () => {
      toast.success(t('subjects.updated'))
      setStatusTarget(null)
      setBanReason('')
      queryClient.invalidateQueries({ queryKey: ['admin', 'subjects'] })
      queryClient.invalidateQueries({ queryKey: ['admin', 'sessions'] })
      queryClient.invalidateQueries({ queryKey: ['admin', 'overview'] })
    },
  })

  const subjects = subjectsQuery.data?.subjects ?? []

  return (
    <>
      <ConsoleHeader />
      <Main className='flex flex-1 flex-col gap-4'>
        <div className='flex items-center justify-between'>
          <h1 className='text-2xl font-bold tracking-tight'>
            {t('subjects.title')}
          </h1>
        </div>

        <div className='flex flex-wrap items-center gap-3'>
          <Select
            value={selectedAppId}
            onValueChange={(value) => {
              setSelectedAppId(value)
              setOffset(0)
            }}
          >
            <SelectTrigger className='w-56'>
              <SelectValue placeholder={t('common.selectApp')} />
            </SelectTrigger>
            <SelectContent>
              {apps.map((app) => (
                <SelectItem key={app.id} value={app.id}>
                  {app.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        <div
          tabIndex={0}
          role='region'
          aria-label={t('subjects.title')}
          className='overflow-auto rounded-md border'
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead scope='col'>{t('subjects.identity')}</TableHead>
                <TableHead scope='col'>{t('subjects.type')}</TableHead>
                <TableHead scope='col'>{t('common.status')}</TableHead>
                <TableHead scope='col'>{t('subjects.entitlements')}</TableHead>
                <TableHead scope='col'>{t('subjects.lastLogin')}</TableHead>
                <TableHead scope='col' className='text-end'>
                  {t('common.actions')}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {!selectedAppId ? (
                <TableRow>
                  <TableCell
                    colSpan={6}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('common.noApps')}
                  </TableCell>
                </TableRow>
              ) : subjectsQuery.isLoading ? (
                <TableRow>
                  <TableCell
                    colSpan={6}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('common.loading')}
                  </TableCell>
                </TableRow>
              ) : subjects.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={6}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('common.empty')}
                  </TableCell>
                </TableRow>
              ) : (
                subjects.map((subject) => (
                  <TableRow key={subject.id}>
                    <TableCell>
                      <div className='font-medium'>
                        {subject.username ??
                          subject.email ??
                          shortId(subject.id)}
                      </div>
                      <div className='font-mono text-xs text-muted-foreground'>
                        {shortId(subject.id)}
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge variant='outline'>
                        {t(
                          `subjects.type.${subject.subject_type}` as MessageKey
                        )}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <StatusBadge status={subject.status} />
                    </TableCell>
                    <TableCell>
                      <div className='flex flex-wrap gap-1.5'>
                        {subject.entitlements.length === 0 ? (
                          <span className='text-xs text-muted-foreground'>
                            —
                          </span>
                        ) : (
                          subject.entitlements.map((ent) => (
                            <div
                              key={ent.id}
                              className='inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs'
                            >
                              <span>{ent.plan_code}</span>
                              <StatusBadge status={ent.status} />
                              <Button
                                type='button'
                                variant='ghost'
                                size='icon'
                                className='size-5'
                                title={t('subjects.devices')}
                                aria-label={t('subjects.devices')}
                                onClick={() => setDevicesEnt(ent)}
                              >
                                <Laptop className='size-3' />
                              </Button>
                              <Button
                                type='button'
                                variant='ghost'
                                size='icon'
                                className='size-5'
                                title={t('subjects.issueLease')}
                                aria-label={t('subjects.issueLease')}
                                onClick={() => setLeaseEnt(ent)}
                              >
                                <FileKey2 className='size-3' />
                              </Button>
                            </div>
                          ))
                        )}
                      </div>
                    </TableCell>
                    <TableCell className='text-xs text-muted-foreground'>
                      {formatTime(subject.last_login_at_ms, locale)}
                    </TableCell>
                    <TableCell className='text-end'>
                      <DropdownMenu modal={false}>
                        <DropdownMenuTrigger asChild>
                          <Button
                            variant='ghost'
                            size='icon'
                            className='size-8'
                            aria-label={t('common.actions')}
                          >
                            <MoreHorizontal className='size-4' />
                          </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align='end'>
                          {subject.status !== 'active' && (
                            <DropdownMenuItem
                              onClick={() => {
                                setBanReason('')
                                setKickSessions(false)
                                setStatusTarget({
                                  subject,
                                  nextStatus: 'active',
                                })
                              }}
                            >
                              {t('subjects.activate')}
                            </DropdownMenuItem>
                          )}
                          {subject.status !== 'frozen' && (
                            <DropdownMenuItem
                              onClick={() => {
                                setBanReason(subject.ban_reason ?? '')
                                setKickSessions(true)
                                setStatusTarget({
                                  subject,
                                  nextStatus: 'frozen',
                                })
                              }}
                            >
                              {t('subjects.freeze')}
                            </DropdownMenuItem>
                          )}
                          {subject.status !== 'banned' && (
                            <DropdownMenuItem
                              variant='destructive'
                              onClick={() => {
                                setBanReason(subject.ban_reason ?? '')
                                setKickSessions(true)
                                setStatusTarget({
                                  subject,
                                  nextStatus: 'banned',
                                })
                              }}
                            >
                              {t('subjects.ban')}
                            </DropdownMenuItem>
                          )}
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </div>

        <div className='flex items-center justify-end gap-2'>
          <Button
            variant='outline'
            size='sm'
            disabled={offset === 0}
            onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
          >
            {t('action.prev')}
          </Button>
          <Button
            variant='outline'
            size='sm'
            disabled={subjects.length < PAGE_SIZE}
            onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
          >
            {t('action.next')}
          </Button>
        </div>
      </Main>

      <Dialog
        open={!!statusTarget}
        onOpenChange={(open) => !open && setStatusTarget(null)}
      >
        <DialogContent className='sm:max-w-sm'>
          <DialogHeader>
            <DialogTitle>
              {statusTarget?.nextStatus === 'banned'
                ? t('subjects.ban')
                : statusTarget?.nextStatus === 'frozen'
                  ? t('subjects.freeze')
                  : t('subjects.activate')}
            </DialogTitle>
          </DialogHeader>
          <div className='grid gap-3'>
            {statusTarget?.nextStatus !== 'active' && (
              <>
                <div className='grid gap-1.5'>
                  <Label>{t('subjects.reason')}</Label>
                  <Input
                    value={banReason}
                    onChange={(e) => setBanReason(e.target.value)}
                  />
                </div>
                <div className='flex items-center gap-2'>
                  <Checkbox
                    id='kick-subj-sessions'
                    checked={kickSessions}
                    onCheckedChange={(v) => setKickSessions(v === true)}
                  />
                  <Label htmlFor='kick-subj-sessions'>
                    {t('subjects.kickSessions')}
                  </Label>
                </div>
              </>
            )}
          </div>
          <DialogFooter>
            <Button
              type='button'
              variant='outline'
              onClick={() => setStatusTarget(null)}
            >
              {t('action.cancel')}
            </Button>
            <Button
              type='button'
              variant={
                statusTarget?.nextStatus === 'banned'
                  ? 'destructive'
                  : 'default'
              }
              disabled={statusMutation.isPending}
              onClick={() => statusMutation.mutate()}
            >
              {t('action.confirm')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <DevicesSheet
        appId={selectedAppId}
        entitlement={devicesEnt}
        onOpenChange={(open) => !open && setDevicesEnt(null)}
      />

      <OfflineLeaseDialog
        appId={selectedAppId}
        entitlement={leaseEnt}
        onOpenChange={(open) => !open && setLeaseEnt(null)}
      />
    </>
  )
}

function DevicesSheet({
  appId,
  entitlement,
  onOpenChange,
}: {
  appId: string
  entitlement: EntitlementDto | null
  onOpenChange: (open: boolean) => void
}) {
  const { t, locale } = useI18n()
  const queryClient = useQueryClient()

  const devicesQuery = useQuery({
    queryKey: ['admin', 'devices', appId, entitlement?.id],
    queryFn: () => adminApi.listDevices(appId, entitlement!.id),
    enabled: Boolean(appId && entitlement),
  })

  const unbindMutation = useMutation({
    mutationFn: (deviceId: string) => adminApi.unbindDevice(appId, deviceId),
    onSuccess: () => {
      toast.success(t('subjects.unbound'))
      queryClient.invalidateQueries({ queryKey: ['admin', 'devices'] })
      queryClient.invalidateQueries({ queryKey: ['admin', 'sessions'] })
    },
  })

  const devices = devicesQuery.data ?? []

  return (
    <Sheet open={!!entitlement} onOpenChange={onOpenChange}>
      <SheetContent className='overflow-y-auto sm:max-w-md'>
        <SheetHeader>
          <SheetTitle>{t('subjects.devices')}</SheetTitle>
        </SheetHeader>
        <div className='space-y-3 px-4 pb-4'>
          {devicesQuery.isLoading ? (
            <div className='py-8 text-center text-sm text-muted-foreground'>
              {t('common.loading')}
            </div>
          ) : devices.length === 0 ? (
            <div className='py-8 text-center text-sm text-muted-foreground'>
              {t('common.empty')}
            </div>
          ) : (
            devices.map((device) => (
              <div
                key={device.id}
                className='flex items-center justify-between gap-2 rounded-lg border p-3'
              >
                <div className='min-w-0'>
                  <div className='truncate text-sm font-medium'>
                    {device.device_label ?? shortId(device.id)}
                  </div>
                  <div className='text-xs text-muted-foreground'>
                    {device.last_ip ?? '—'} ·{' '}
                    {formatTime(device.last_seen_at_ms, locale)}
                  </div>
                </div>
                <Button
                  size='sm'
                  variant='outline'
                  disabled={unbindMutation.isPending}
                  onClick={() => unbindMutation.mutate(device.id)}
                >
                  <Unlink className='size-3.5' />
                  {t('subjects.unbind')}
                </Button>
              </div>
            ))
          )}
        </div>
      </SheetContent>
    </Sheet>
  )
}

function OfflineLeaseDialog({
  appId,
  entitlement,
  onOpenChange,
}: {
  appId: string
  entitlement: EntitlementDto | null
  onOpenChange: (open: boolean) => void
}) {
  const { t } = useI18n()
  const [durationSec, setDurationSec] = useState('3600')
  const [allowPerpetual, setAllowPerpetual] = useState(false)
  const [hwidJson, setHwidJson] = useState('{\n  "board_uuid": ""\n}')
  const [featuresText, setFeaturesText] = useState('')
  const [issuedLease, setIssuedLease] = useState('')

  const mutation = useMutation({
    mutationFn: () => {
      if (!entitlement) throw new Error('missing entitlement')
      const parsed = JSON.parse(hwidJson) as Record<string, string>
      const features = featuresText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
      return adminApi.issueOfflineLease(appId, entitlement.id, {
        hwid_factors: parsed,
        duration_sec: allowPerpetual ? null : Number(durationSec) || 3600,
        allow_perpetual: allowPerpetual,
        features,
      })
    },
    onSuccess: (data) => {
      setIssuedLease(data.lease)
      toast.success(t('subjects.leaseIssued'))
    },
  })

  return (
    <Dialog
      open={!!entitlement}
      onOpenChange={(open) => {
        if (!open) {
          setIssuedLease('')
          onOpenChange(false)
        }
      }}
    >
      <DialogContent className='sm:max-w-lg'>
        <DialogHeader>
          <DialogTitle>{t('subjects.issueLease')}</DialogTitle>
        </DialogHeader>
        {issuedLease ? (
          <div className='space-y-3'>
            <Textarea
              readOnly
              rows={5}
              className='font-mono text-xs'
              value={issuedLease}
            />
            <DialogFooter>
              <Button
                type='button'
                variant='outline'
                onClick={async () => {
                  await navigator.clipboard.writeText(issuedLease)
                  toast.success(t('action.copied'))
                }}
              >
                <Copy />
                {t('action.copy')}
              </Button>
              <Button
                type='button'
                onClick={() => {
                  setIssuedLease('')
                  onOpenChange(false)
                }}
              >
                {t('action.close')}
              </Button>
            </DialogFooter>
          </div>
        ) : (
          <form
            className='grid gap-3'
            onSubmit={(e) => {
              e.preventDefault()
              mutation.mutate()
            }}
          >
            <div className='flex items-center gap-2'>
              <Checkbox
                id='lease-perpetual'
                checked={allowPerpetual}
                onCheckedChange={(v) => setAllowPerpetual(v === true)}
              />
              <Label htmlFor='lease-perpetual'>
                {t('subjects.leasePerpetual')}
              </Label>
            </div>
            {!allowPerpetual && (
              <div className='grid gap-1.5'>
                <Label>{t('subjects.leaseDuration')}</Label>
                <Input
                  type='number'
                  min={1}
                  value={durationSec}
                  onChange={(e) => setDurationSec(e.target.value)}
                />
              </div>
            )}
            <div className='grid gap-1.5'>
              <Label>{t('subjects.leaseHwid')}</Label>
              <Textarea
                rows={4}
                className='font-mono text-xs'
                value={hwidJson}
                onChange={(e) => setHwidJson(e.target.value)}
              />
            </div>
            <div className='grid gap-1.5'>
              <Label>{t('subjects.leaseFeatures')}</Label>
              <Input
                value={featuresText}
                onChange={(e) => setFeaturesText(e.target.value)}
                placeholder='pro, export'
              />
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
                {t('action.confirm')}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
