import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Power, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { type ActiveSessionDto, adminApi } from '@/lib/api'
import { type MessageKey, useI18n } from '@/context/i18n-provider'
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
import { ConfirmDialog } from '@/components/confirm-dialog'
import { ConsoleHeader } from '@/components/console-header'
import { Main } from '@/components/layout/main'
import { StatusBadge, formatTime, shortId } from '@/components/status-badge'

export function SessionsPage() {
  const { t, locale } = useI18n()
  const queryClient = useQueryClient()
  const [chosenAppId, setSelectedAppId] = useState('')
  const [kickTarget, setKickTarget] = useState<ActiveSessionDto | null>(null)

  const appsQuery = useQuery({
    queryKey: ['admin', 'apps'],
    queryFn: () => adminApi.listApps(),
  })

  const apps = appsQuery.data ?? []
  const selectedAppId = chosenAppId || apps[0]?.id || ''

  const sessionsQuery = useQuery({
    queryKey: ['admin', 'sessions', selectedAppId],
    queryFn: () => adminApi.listSessions(selectedAppId),
    enabled: Boolean(selectedAppId),
  })

  const kickMutation = useMutation({
    mutationFn: (sessionId: string) =>
      adminApi.kickSession(selectedAppId, sessionId),
    onSuccess: () => {
      toast.success(t('sessions.kicked'))
      setKickTarget(null)
      queryClient.invalidateQueries({ queryKey: ['admin', 'sessions'] })
      queryClient.invalidateQueries({ queryKey: ['admin', 'overview'] })
    },
  })

  const sessions = sessionsQuery.data ?? []

  return (
    <>
      <ConsoleHeader />
      <Main className='flex flex-1 flex-col gap-4'>
        <div className='flex flex-wrap items-center justify-between gap-2'>
          <h1 className='text-2xl font-bold tracking-tight'>
            {t('sessions.title')}
          </h1>
          <Button
            variant='outline'
            size='sm'
            disabled={!selectedAppId || sessionsQuery.isFetching}
            onClick={() => sessionsQuery.refetch()}
          >
            <RefreshCw
              className={sessionsQuery.isFetching ? 'animate-spin' : ''}
            />
            {t('action.refresh')}
          </Button>
        </div>

        <div className='flex items-center gap-3'>
          <Select value={selectedAppId} onValueChange={setSelectedAppId}>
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
          aria-label={t('sessions.title')}
          className='overflow-auto rounded-md border'
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead scope='col'>ID</TableHead>
                <TableHead scope='col'>{t('sessions.ip')}</TableHead>
                <TableHead scope='col'>{t('sessions.version')}</TableHead>
                <TableHead scope='col'>{t('sessions.transport')}</TableHead>
                <TableHead scope='col'>{t('sessions.seq')}</TableHead>
                <TableHead scope='col'>{t('common.status')}</TableHead>
                <TableHead scope='col'>{t('sessions.lastBeat')}</TableHead>
                <TableHead scope='col' className='text-end'>
                  {t('common.actions')}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {!selectedAppId ? (
                <TableRow>
                  <TableCell
                    colSpan={8}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('common.noApps')}
                  </TableCell>
                </TableRow>
              ) : sessionsQuery.isLoading ? (
                <TableRow>
                  <TableCell
                    colSpan={8}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('common.loading')}
                  </TableCell>
                </TableRow>
              ) : sessions.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={8}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('common.empty')}
                  </TableCell>
                </TableRow>
              ) : (
                sessions.map((session) => (
                  <TableRow key={session.id}>
                    <TableCell className='font-mono text-xs'>
                      {shortId(session.id)}
                    </TableCell>
                    <TableCell className='font-mono text-xs'>
                      {session.client_ip ?? '—'}
                    </TableCell>
                    <TableCell className='font-mono text-xs'>
                      {session.client_version ?? '—'}
                    </TableCell>
                    <TableCell>
                      <Badge variant='outline'>
                        {t(`transport.${session.transport}` as MessageKey)}
                      </Badge>
                    </TableCell>
                    <TableCell className='font-mono text-xs'>
                      {session.rotation_seq}
                    </TableCell>
                    <TableCell>
                      <StatusBadge status={session.state} />
                    </TableCell>
                    <TableCell className='text-xs text-muted-foreground'>
                      {formatTime(session.last_heartbeat_at_ms, locale)}
                    </TableCell>
                    <TableCell className='text-end'>
                      <Button
                        variant='outline'
                        size='sm'
                        onClick={() => setKickTarget(session)}
                      >
                        <Power className='size-3.5' />
                        {t('sessions.kick')}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </div>
      </Main>

      <ConfirmDialog
        open={!!kickTarget}
        onOpenChange={(open) => !open && setKickTarget(null)}
        title={t('sessions.kick')}
        desc={t('sessions.kickConfirm')}
        confirmText={t('sessions.kick')}
        cancelBtnText={t('action.cancel')}
        destructive
        isLoading={kickMutation.isPending}
        handleConfirm={() => {
          if (kickTarget) kickMutation.mutate(kickTarget.id)
        }}
        className='sm:max-w-sm'
      />
    </>
  )
}
