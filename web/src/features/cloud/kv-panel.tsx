import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { type CloudKvEntryDto, adminApi } from '@/lib/api'
import { useI18n } from '@/context/i18n-provider'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { formatTime } from '@/components/status-badge'

export function KvPanel({ appId }: { appId: string }) {
  const { t, locale } = useI18n()
  const queryClient = useQueryClient()
  const [deleteTarget, setDeleteTarget] = useState<CloudKvEntryDto | null>(null)

  const kvQuery = useQuery({
    queryKey: ['admin', 'cloud', 'kv', appId],
    queryFn: () => adminApi.listCloudKv(appId),
    enabled: Boolean(appId),
  })

  const deleteMutation = useMutation({
    mutationFn: (kvKey: string) => adminApi.deleteCloudKv(appId, kvKey),
    onSuccess: () => {
      toast.success(t('cloud.kv.deleted'))
      setDeleteTarget(null)
      queryClient.invalidateQueries({
        queryKey: ['admin', 'cloud', 'kv', appId],
      })
    },
  })

  const entries = kvQuery.data?.entries ?? []
  const count = kvQuery.data?.count ?? 0
  const maxKeys = kvQuery.data?.max_keys ?? 500

  return (
    <>
      <div className='mb-3 flex items-center justify-end'>
        <Badge variant='outline' className='font-mono'>
          {t('cloud.kv.quota')}: {count} / {maxKeys}
        </Badge>
      </div>

      <div
        tabIndex={0}
        role='region'
        aria-label={t('cloud.tab.kv')}
        className='overflow-auto rounded-md border'
      >
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead scope='col'>{t('cloud.kv.key')}</TableHead>
              <TableHead scope='col'>{t('cloud.kv.value')}</TableHead>
              <TableHead scope='col'>{t('common.expiresAt')}</TableHead>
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
                  colSpan={5}
                  className='h-24 text-center text-muted-foreground'
                >
                  {t('common.noApps')}
                </TableCell>
              </TableRow>
            ) : kvQuery.isLoading ? (
              <TableRow>
                <TableCell
                  colSpan={5}
                  className='h-24 text-center text-muted-foreground'
                >
                  {t('common.loading')}
                </TableCell>
              </TableRow>
            ) : entries.length === 0 ? (
              <TableRow>
                <TableCell
                  colSpan={5}
                  className='h-24 text-center text-muted-foreground'
                >
                  {t('common.empty')}
                </TableCell>
              </TableRow>
            ) : (
              entries.map((entry) => (
                <TableRow key={entry.kv_key}>
                  <TableCell className='font-mono text-sm font-medium'>
                    {entry.kv_key}
                  </TableCell>
                  <TableCell className='max-w-md font-mono text-xs'>
                    <span className='block truncate'>
                      {entry.kv_value_json}
                    </span>
                  </TableCell>
                  <TableCell className='text-xs text-muted-foreground'>
                    {entry.expires_at_ms
                      ? formatTime(entry.expires_at_ms, locale)
                      : t('common.permanent')}
                  </TableCell>
                  <TableCell className='text-xs text-muted-foreground'>
                    {formatTime(entry.updated_at_ms, locale)}
                  </TableCell>
                  <TableCell className='text-end'>
                    <Button
                      variant='ghost'
                      size='icon'
                      className='size-8 text-destructive hover:text-destructive'
                      aria-label={`${t('action.delete')} ${entry.kv_key}`}
                      onClick={() => setDeleteTarget(entry)}
                    >
                      <Trash2 aria-hidden='true' />
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null)
        }}
        title={t('action.delete')}
        desc={
          deleteTarget
            ? `${t('cloud.kv.deleteConfirm')} (${deleteTarget.kv_key})`
            : ''
        }
        cancelBtnText={t('action.cancel')}
        confirmText={t('action.delete')}
        destructive
        isLoading={deleteMutation.isPending}
        handleConfirm={() => {
          if (deleteTarget) deleteMutation.mutate(deleteTarget.kv_key)
        }}
      />
    </>
  )
}
