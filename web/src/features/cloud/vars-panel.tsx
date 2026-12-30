import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Lock, Pencil, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { type RemoteVarDto, adminApi } from '@/lib/api'
import { useI18n } from '@/context/i18n-provider'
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
import { Switch } from '@/components/ui/switch'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { formatTime } from '@/components/status-badge'

interface VarsPanelProps {
  appId: string
  createOpen: boolean
  onCreateOpenChange: (open: boolean) => void
}

export function VarsPanel({
  appId,
  createOpen,
  onCreateOpenChange,
}: VarsPanelProps) {
  const { t, locale } = useI18n()
  const queryClient = useQueryClient()
  const [editTarget, setEditTarget] = useState<RemoteVarDto | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<RemoteVarDto | null>(null)

  const varsQuery = useQuery({
    queryKey: ['admin', 'cloud', 'vars', appId],
    queryFn: () => adminApi.listRemoteVars(appId),
    enabled: Boolean(appId),
  })

  const deleteMutation = useMutation({
    mutationFn: (varKey: string) => adminApi.deleteRemoteVar(appId, varKey),
    onSuccess: () => {
      toast.success(t('cloud.var.deleted'))
      setDeleteTarget(null)
      queryClient.invalidateQueries({
        queryKey: ['admin', 'cloud', 'vars', appId],
      })
    },
  })

  const vars = varsQuery.data ?? []

  return (
    <>
      <div
        tabIndex={0}
        role='region'
        aria-label={t('cloud.tab.vars')}
        className='overflow-auto rounded-md border'
      >
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead scope='col'>{t('cloud.var.key')}</TableHead>
              <TableHead scope='col'>{t('cloud.var.visibility')}</TableHead>
              <TableHead scope='col'>{t('cloud.var.value')}</TableHead>
              <TableHead scope='col'>{t('cloud.fn.description')}</TableHead>
              <TableHead scope='col'>{t('cloud.fn.updatedAt')}</TableHead>
              <TableHead scope='col' className='text-end'>
                {t('common.actions')}
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {!appId ? (
              <TableRow>
                <TableCell
                  colSpan={6}
                  className='h-24 text-center text-muted-foreground'
                >
                  {t('common.noApps')}
                </TableCell>
              </TableRow>
            ) : varsQuery.isLoading ? (
              <TableRow>
                <TableCell
                  colSpan={6}
                  className='h-24 text-center text-muted-foreground'
                >
                  {t('common.loading')}
                </TableCell>
              </TableRow>
            ) : vars.length === 0 ? (
              <TableRow>
                <TableCell
                  colSpan={6}
                  className='h-24 text-center text-muted-foreground'
                >
                  {t('common.empty')}
                </TableCell>
              </TableRow>
            ) : (
              vars.map((v) => (
                <TableRow key={v.id}>
                  <TableCell className='font-mono text-sm font-medium'>
                    {v.var_key}
                  </TableCell>
                  <TableCell>
                    <div className='flex flex-wrap items-center gap-1'>
                      {v.server_only ? (
                        <Badge variant='secondary'>
                          {t('cloud.var.server')}
                        </Badge>
                      ) : v.require_auth ? (
                        <Badge variant='outline'>{t('cloud.var.auth')}</Badge>
                      ) : (
                        <Badge variant='outline'>
                          {t('cloud.var.public')}
                        </Badge>
                      )}
                      {v.is_secret ? (
                        <Badge variant='outline' className='gap-1'>
                          <Lock className='size-3' aria-hidden='true' />
                          {t('cloud.var.secret')}
                        </Badge>
                      ) : null}
                    </div>
                  </TableCell>
                  <TableCell className='max-w-xs font-mono text-xs'>
                    {v.is_secret ? (
                      <span className='text-muted-foreground'>••••••</span>
                    ) : (
                      <span className='block truncate'>{v.value ?? '—'}</span>
                    )}
                  </TableCell>
                  <TableCell className='max-w-xs truncate text-xs text-muted-foreground'>
                    {v.description ?? '—'}
                  </TableCell>
                  <TableCell className='text-xs text-muted-foreground'>
                    {formatTime(v.updated_at_ms, locale)}
                  </TableCell>
                  <TableCell className='text-end'>
                    <div className='inline-flex items-center gap-1'>
                      <Button
                        variant='ghost'
                        size='icon'
                        className='size-8'
                        aria-label={`${t('cloud.var.edit')} ${v.var_key}`}
                        onClick={() => setEditTarget(v)}
                      >
                        <Pencil aria-hidden='true' />
                      </Button>
                      <Button
                        variant='ghost'
                        size='icon'
                        className='size-8 text-destructive hover:text-destructive'
                        aria-label={`${t('action.delete')} ${v.var_key}`}
                        onClick={() => setDeleteTarget(v)}
                      >
                        <Trash2 aria-hidden='true' />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>

      <UpsertVarDialog
        appId={appId}
        open={createOpen}
        existing={null}
        onOpenChange={onCreateOpenChange}
        onSaved={() => {
          queryClient.invalidateQueries({
            queryKey: ['admin', 'cloud', 'vars', appId],
          })
        }}
      />

      <UpsertVarDialog
        appId={appId}
        open={Boolean(editTarget)}
        existing={editTarget}
        onOpenChange={(open) => {
          if (!open) setEditTarget(null)
        }}
        onSaved={() => {
          queryClient.invalidateQueries({
            queryKey: ['admin', 'cloud', 'vars', appId],
          })
        }}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null)
        }}
        title={t('action.delete')}
        desc={
          deleteTarget
            ? `${t('cloud.var.deleteConfirm')} (${deleteTarget.var_key})`
            : ''
        }
        cancelBtnText={t('action.cancel')}
        confirmText={t('action.delete')}
        destructive
        isLoading={deleteMutation.isPending}
        handleConfirm={() => {
          if (deleteTarget) deleteMutation.mutate(deleteTarget.var_key)
        }}
      />
    </>
  )
}

function UpsertVarDialog({
  appId,
  open,
  existing,
  onOpenChange,
  onSaved,
}: {
  appId: string
  open: boolean
  existing: RemoteVarDto | null
  onOpenChange: (open: boolean) => void
  onSaved: () => void
}) {
  const { t } = useI18n()
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='sm:max-w-md' aria-describedby={undefined}>
        <DialogHeader>
          <DialogTitle>
            {existing ? t('cloud.var.edit') : t('cloud.var.create')}
          </DialogTitle>
        </DialogHeader>
        {open ? (
          <UpsertVarForm
            key={existing ? `${existing.id}-${existing.updated_at_ms}` : 'new'}
            appId={appId}
            existing={existing}
            onClose={() => onOpenChange(false)}
            onSaved={onSaved}
          />
        ) : null}
      </DialogContent>
    </Dialog>
  )
}

function UpsertVarForm({
  appId,
  existing,
  onClose,
  onSaved,
}: {
  appId: string
  existing: RemoteVarDto | null
  onClose: () => void
  onSaved: () => void
}) {
  const { t } = useI18n()
  const [varKey, setVarKey] = useState(existing?.var_key ?? '')
  const [value, setValue] = useState(
    existing && !existing.is_secret ? (existing.value ?? '') : ''
  )
  const [isSecret, setIsSecret] = useState(existing?.is_secret ?? false)
  const [requireAuth, setRequireAuth] = useState(existing?.require_auth ?? true)
  const [serverOnly, setServerOnly] = useState(existing?.server_only ?? false)
  const [description, setDescription] = useState(existing?.description ?? '')

  const mutation = useMutation({
    mutationFn: () =>
      adminApi.upsertRemoteVar(appId, existing ? existing.var_key : varKey.trim(), {
        value,
        is_secret: isSecret,
        require_auth: isSecret ? true : requireAuth,
        server_only: serverOnly,
        description: description.trim() || null,
      }),
    onSuccess: () => {
      toast.success(t('cloud.var.saved'))
      onSaved()
      onClose()
    },
  })

  const idPrefix = existing ? `edit-var-${existing.id}` : 'create-var'

  return (
    <form
      className='grid gap-4'
      onSubmit={(e) => {
        e.preventDefault()
        mutation.mutate()
      }}
    >
      <div className='grid gap-1.5'>
        <Label htmlFor={`${idPrefix}-key`}>{t('cloud.var.key')}</Label>
        <Input
          id={`${idPrefix}-key`}
          required
          disabled={Boolean(existing)}
          spellCheck={false}
          placeholder='API_SIGNING_SECRET'
          value={varKey}
          onChange={(e) => setVarKey(e.target.value)}
        />
      </div>

      <div className='grid gap-1.5'>
        <Label htmlFor={`${idPrefix}-value`}>{t('cloud.var.value')}</Label>
        {isSecret ? (
          <Input
            id={`${idPrefix}-value`}
            type='password'
            required
            autoComplete='off'
            placeholder={
              existing?.is_secret ? t('cloud.var.secretPlaceholder') : undefined
            }
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
        ) : (
          <Textarea
            id={`${idPrefix}-value`}
            rows={3}
            spellCheck={false}
            className='font-mono text-xs'
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
        )}
      </div>

      <div className='grid gap-2'>
        <div className='flex items-center justify-between rounded-md border px-3 py-2'>
          <Label htmlFor={`${idPrefix}-secret`} className='cursor-pointer'>
            {t('cloud.var.secret')}
          </Label>
          <Switch
            id={`${idPrefix}-secret`}
            checked={isSecret}
            onCheckedChange={(checked) => {
              setIsSecret(checked)
              if (checked) setRequireAuth(true)
            }}
          />
        </div>

        <div className='flex items-center justify-between rounded-md border px-3 py-2'>
          <Label htmlFor={`${idPrefix}-auth`} className='cursor-pointer'>
            {t('cloud.var.requireAuth')}
          </Label>
          <Switch
            id={`${idPrefix}-auth`}
            checked={isSecret ? true : requireAuth}
            disabled={isSecret}
            onCheckedChange={setRequireAuth}
          />
        </div>

        <div className='flex items-center justify-between rounded-md border px-3 py-2'>
          <Label htmlFor={`${idPrefix}-server`} className='cursor-pointer'>
            {t('cloud.var.serverOnly')}
          </Label>
          <Switch
            id={`${idPrefix}-server`}
            checked={serverOnly}
            onCheckedChange={setServerOnly}
          />
        </div>
      </div>

      <div className='grid gap-1.5'>
        <Label htmlFor={`${idPrefix}-desc`}>{t('cloud.fn.description')}</Label>
        <Input
          id={`${idPrefix}-desc`}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
        />
      </div>

      <DialogFooter>
        <Button type='button' variant='outline' onClick={onClose}>
          {t('action.cancel')}
        </Button>
        <Button type='submit' disabled={mutation.isPending}>
          {t('action.save')}
        </Button>
      </DialogFooter>
    </form>
  )
}
