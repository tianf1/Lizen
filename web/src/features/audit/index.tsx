import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { RefreshCw } from 'lucide-react'
import { adminApi } from '@/lib/api'
import { useI18n } from '@/context/i18n-provider'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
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
import { ConsoleHeader } from '@/components/console-header'
import { Main } from '@/components/layout/main'
import { formatTime, shortId } from '@/components/status-badge'

const PAGE_SIZE = 50

export function AuditPage() {
  const { t, locale } = useI18n()
  const [selectedAppId, setSelectedAppId] = useState('all')
  const [offset, setOffset] = useState(0)

  const appsQuery = useQuery({
    queryKey: ['admin', 'apps'],
    queryFn: () => adminApi.listApps(),
  })
  const apps = appsQuery.data ?? []

  const auditQuery = useQuery({
    queryKey: ['admin', 'audit-logs', selectedAppId, offset],
    queryFn: () =>
      adminApi.listAuditLogs({
        app_id: selectedAppId === 'all' ? undefined : selectedAppId,
        limit: PAGE_SIZE,
        offset,
      }),
  })

  const logs = auditQuery.data?.audit_logs ?? []

  return (
    <>
      <ConsoleHeader />
      <Main className='flex flex-1 flex-col gap-4'>
        <div className='flex flex-wrap items-center justify-between gap-2'>
          <h1 className='text-2xl font-bold tracking-tight'>
            {t('audit.title')}
          </h1>
          <Button
            variant='outline'
            size='sm'
            disabled={auditQuery.isFetching}
            onClick={() => auditQuery.refetch()}
          >
            <RefreshCw
              className={auditQuery.isFetching ? 'animate-spin' : ''}
            />
            {t('action.refresh')}
          </Button>
        </div>

        <div className='flex items-center gap-3'>
          <Select
            value={selectedAppId}
            onValueChange={(value) => {
              setSelectedAppId(value)
              setOffset(0)
            }}
          >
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
          aria-label={t('audit.title')}
          className='overflow-auto rounded-md border'
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead scope='col'>{t('audit.event')}</TableHead>
                <TableHead scope='col'>{t('audit.actor')}</TableHead>
                <TableHead scope='col'>{t('audit.ip')}</TableHead>
                <TableHead scope='col'>{t('audit.detail')}</TableHead>
                <TableHead scope='col'>{t('audit.time')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {auditQuery.isLoading ? (
                <TableRow>
                  <TableCell
                    colSpan={5}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('common.loading')}
                  </TableCell>
                </TableRow>
              ) : logs.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={5}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('common.empty')}
                  </TableCell>
                </TableRow>
              ) : (
                logs.map((log) => (
                  <TableRow key={log.id}>
                    <TableCell className='font-mono text-xs font-medium'>
                      {log.event_type}
                    </TableCell>
                    <TableCell>
                      <div className='flex items-center gap-1.5'>
                        <Badge variant='outline'>{log.actor_type}</Badge>
                        <span className='font-mono text-xs text-muted-foreground'>
                          {shortId(log.actor_id)}
                        </span>
                      </div>
                    </TableCell>
                    <TableCell className='font-mono text-xs'>
                      {log.ip ?? '—'}
                    </TableCell>
                    <TableCell className='font-mono text-xs text-muted-foreground'>
                      <div
                        className='max-w-72 truncate'
                        title={log.detail_json ?? undefined}
                      >
                        {log.detail_json ?? '—'}
                      </div>
                    </TableCell>
                    <TableCell className='whitespace-nowrap text-xs text-muted-foreground'>
                      {formatTime(log.created_at_ms, locale)}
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
            disabled={logs.length < PAGE_SIZE}
            onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
          >
            {t('action.next')}
          </Button>
        </div>
      </Main>
    </>
  )
}
