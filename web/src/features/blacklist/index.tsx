import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import {
  type BlacklistEntryDto,
  type BlacklistTargetType,
  adminApi,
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { ConsoleHeader } from '@/components/console-header'
import { Main } from '@/components/layout/main'
import { formatTime } from '@/components/status-badge'

export function BlacklistPage() {
  const { t, locale } = useI18n()
  const queryClient = useQueryClient()
  const [scopeAppId, setScopeAppId] = useState<string>('all')
  const [addOpen, setAddOpen] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<BlacklistEntryDto | null>(
    null
  )

  const appsQuery = useQuery({
    queryKey: ['admin', 'apps'],
    queryFn: () => adminApi.listApps(),
  })
  const apps = appsQuery.data ?? []
  const appNameMap = new Map(apps.map((app) => [app.id, app.name]))

  const blacklistQuery = useQuery({
    queryKey: ['admin', 'blacklist', scopeAppId],
    queryFn: () =>
      adminApi.listBlacklist({
        app_id: scopeAppId === 'all' ? undefined : scopeAppId,
        include_global: true,
      }),
  })

  const removeMutation = useMutation({
    mutationFn: (entryId: string) => adminApi.removeBlacklist(entryId),
    onSuccess: () => {
      toast.success(t('blacklist.removed'))
      setDeleteTarget(null)
      queryClient.invalidateQueries({ queryKey: ['admin', 'blacklist'] })
    },
  })

  const entries = blacklistQuery.data ?? []

  return (
    <>
      <ConsoleHeader />
      <Main className='flex flex-1 flex-col gap-4'>
        <div className='flex flex-wrap items-center justify-between gap-2'>
          <h1 className='text-2xl font-bold tracking-tight'>
            {t('blacklist.title')}
          </h1>
          <Button size='sm' onClick={() => setAddOpen(true)}>
            <Plus />
            {t('blacklist.add')}
          </Button>
        </div>

        <div className='flex items-center gap-3'>
          <Select value={scopeAppId} onValueChange={setScopeAppId}>
            <SelectTrigger className='w-56'>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value='all'>{t('common.all')}</SelectItem>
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
          aria-label={t('blacklist.title')}
          className='overflow-auto rounded-md border'
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead scope='col'>{t('blacklist.targetType')}</TableHead>
                <TableHead scope='col'>{t('blacklist.targetValue')}</TableHead>
                <TableHead scope='col'>{t('blacklist.scope')}</TableHead>
                <TableHead scope='col'>{t('blacklist.reason')}</TableHead>
                <TableHead scope='col'>{t('common.createdAt')}</TableHead>
                <TableHead scope='col' className='text-end'>
                  {t('common.actions')}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {blacklistQuery.isLoading ? (
                <TableRow>
                  <TableCell
                    colSpan={6}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('common.loading')}
                  </TableCell>
                </TableRow>
              ) : entries.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={6}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('common.empty')}
                  </TableCell>
                </TableRow>
              ) : (
                entries.map((entry) => (
                  <TableRow key={entry.id}>
                    <TableCell>
                      <Badge variant='outline'>
                        {t(`blacklist.${entry.target_type}` as MessageKey)}
                      </Badge>
                    </TableCell>
                    <TableCell className='font-mono text-xs'>
                      {entry.target_value}
                    </TableCell>
                    <TableCell className='text-xs'>
                      {entry.app_id
                        ? (appNameMap.get(entry.app_id) ?? entry.app_id)
                        : t('common.global')}
                    </TableCell>
                    <TableCell className='text-xs text-muted-foreground'>
                      {entry.reason ?? '—'}
                    </TableCell>
                    <TableCell className='text-xs text-muted-foreground'>
                      {formatTime(entry.created_at_ms, locale)}
                    </TableCell>
                    <TableCell className='text-end'>
                      <Button
                        variant='ghost'
                        size='icon'
                        className='size-8 text-destructive'
                        aria-label={t('action.delete')}
                        onClick={() => setDeleteTarget(entry)}
                      >
                        <Trash2 className='size-4' />
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </div>
      </Main>

      <AddBlacklistDialog
        open={addOpen}
        apps={apps.map((a) => ({ id: a.id, name: a.name }))}
        onOpenChange={setAddOpen}
        onAdded={() =>
          queryClient.invalidateQueries({ queryKey: ['admin', 'blacklist'] })
        }
      />

      <ConfirmDialog
        open={!!deleteTarget}
        onOpenChange={(open) => !open && setDeleteTarget(null)}
        title={t('action.delete')}
        desc={deleteTarget?.target_value ?? ''}
        confirmText={t('action.delete')}
        cancelBtnText={t('action.cancel')}
        destructive
        isLoading={removeMutation.isPending}
        handleConfirm={() => {
          if (deleteTarget) removeMutation.mutate(deleteTarget.id)
        }}
        className='sm:max-w-sm'
      />
    </>
  )
}

function AddBlacklistDialog({
  open,
  apps,
  onOpenChange,
  onAdded,
}: {
  open: boolean
  apps: { id: string; name: string }[]
  onOpenChange: (open: boolean) => void
  onAdded: () => void
}) {
  const { t } = useI18n()
  const [scope, setScope] = useState('global')
  const [targetType, setTargetType] = useState<BlacklistTargetType>('ip')
  const [targetValue, setTargetValue] = useState('')
  const [reason, setReason] = useState('')

  const mutation = useMutation({
    mutationFn: () =>
      adminApi.addBlacklist({
        app_id: scope === 'global' ? null : scope,
        target_type: targetType,
        target_value: targetValue.trim(),
        reason: reason.trim() || null,
        expires_at_ms: null,
      }),
    onSuccess: () => {
      toast.success(t('blacklist.added'))
      setTargetValue('')
      setReason('')
      onAdded()
      onOpenChange(false)
    },
  })

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='sm:max-w-md'>
        <DialogHeader>
          <DialogTitle>{t('blacklist.add')}</DialogTitle>
        </DialogHeader>
        <form
          className='grid gap-3'
          onSubmit={(e) => {
            e.preventDefault()
            mutation.mutate()
          }}
        >
          <div className='grid grid-cols-2 gap-3'>
            <div className='grid gap-1.5'>
              <Label>{t('blacklist.scope')}</Label>
              <Select value={scope} onValueChange={setScope}>
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='global'>{t('common.global')}</SelectItem>
                  {apps.map((app) => (
                    <SelectItem key={app.id} value={app.id}>
                      {app.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className='grid gap-1.5'>
              <Label>{t('blacklist.targetType')}</Label>
              <Select
                value={targetType}
                onValueChange={(v) => setTargetType(v as BlacklistTargetType)}
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='ip'>{t('blacklist.ip')}</SelectItem>
                  <SelectItem value='cidr'>{t('blacklist.cidr')}</SelectItem>
                  <SelectItem value='hwid_factor'>
                    {t('blacklist.hwid_factor')}
                  </SelectItem>
                  <SelectItem value='subject'>
                    {t('blacklist.subject')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className='grid gap-1.5'>
            <Label>{t('blacklist.targetValue')}</Label>
            <Input
              required
              spellCheck={false}
              value={targetValue}
              onChange={(e) => setTargetValue(e.target.value)}
            />
          </div>

          <div className='grid gap-1.5'>
            <Label>{t('blacklist.reason')}</Label>
            <Input
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </div>

          <DialogFooter className='mt-2'>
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
      </DialogContent>
    </Dialog>
  )
}
