import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { Activity, KeyRound, Package, RefreshCw, Users } from 'lucide-react'
import { adminApi } from '@/lib/api'
import { useI18n } from '@/context/i18n-provider'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { ConsoleHeader } from '@/components/console-header'
import { Main } from '@/components/layout/main'
import { StatusBadge, formatTime } from '@/components/status-badge'

export function Dashboard() {
  const { t, locale } = useI18n()

  const overviewQuery = useQuery({
    queryKey: ['admin', 'overview'],
    queryFn: () => adminApi.overview(),
  })

  const appsQuery = useQuery({
    queryKey: ['admin', 'apps'],
    queryFn: () => adminApi.listApps(),
  })

  const counts = overviewQuery.data?.counts
  const recentLogs = overviewQuery.data?.recent_audit_logs ?? []
  const apps = appsQuery.data ?? []

  return (
    <>
      <ConsoleHeader />
      <Main>
        <div className='mb-4 flex items-center justify-between'>
          <h1 className='text-2xl font-bold tracking-tight'>
            {t('overview.title')}
          </h1>
          <Button
            variant='outline'
            size='sm'
            onClick={() => {
              overviewQuery.refetch()
              appsQuery.refetch()
            }}
            disabled={overviewQuery.isFetching}
          >
            <RefreshCw
              className={overviewQuery.isFetching ? 'animate-spin' : ''}
            />
            {t('action.refresh')}
          </Button>
        </div>

        <div className='space-y-4'>
          <div className='grid gap-4 sm:grid-cols-2 lg:grid-cols-4'>
            <Card>
              <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-2'>
                <CardTitle className='text-sm font-medium'>
                  {t('overview.apps')}
                </CardTitle>
                <Package className='size-4 text-muted-foreground' />
              </CardHeader>
              <CardContent>
                <div className='text-2xl font-bold'>
                  {counts?.total_apps ?? 0}
                </div>
                <p className='text-xs text-muted-foreground'>
                  {t('overview.activeApps')}: {counts?.active_apps ?? 0}
                </p>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-2'>
                <CardTitle className='text-sm font-medium'>
                  {t('overview.onlineSessions')}
                </CardTitle>
                <Activity className='size-4 text-muted-foreground' />
              </CardHeader>
              <CardContent>
                <div className='text-2xl font-bold'>
                  {counts?.online_sessions ?? 0}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-2'>
                <CardTitle className='text-sm font-medium'>
                  {t('overview.keysUnused')}
                </CardTitle>
                <KeyRound className='size-4 text-muted-foreground' />
              </CardHeader>
              <CardContent>
                <div className='text-2xl font-bold'>
                  {counts?.unused_keys ?? 0}
                </div>
                <p className='text-xs text-muted-foreground'>
                  {t('overview.keysRedeemed')}: {counts?.redeemed_keys ?? 0}
                </p>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className='flex flex-row items-center justify-between space-y-0 pb-2'>
                <CardTitle className='text-sm font-medium'>
                  {t('overview.subjects')}
                </CardTitle>
                <Users className='size-4 text-muted-foreground' />
              </CardHeader>
              <CardContent>
                <div className='text-2xl font-bold'>
                  {counts?.total_subjects ?? 0}
                </div>
              </CardContent>
            </Card>
          </div>

          <div className='grid grid-cols-1 gap-4 lg:grid-cols-7'>
            <Card className='col-span-1 lg:col-span-4'>
              <CardHeader className='flex flex-row items-center justify-between'>
                <CardTitle>{t('overview.quickApps')}</CardTitle>
                <Button variant='ghost' size='sm' asChild>
                  <Link to='/apps'>{t('nav.apps')}</Link>
                </Button>
              </CardHeader>
              <CardContent>
                {apps.length === 0 ? (
                  <div className='py-8 text-center text-sm text-muted-foreground'>
                    {t('common.empty')}
                  </div>
                ) : (
                  <div className='divide-y'>
                    {apps.slice(0, 6).map((app) => (
                      <div
                        key={app.id}
                        className='flex items-center justify-between py-3 first:pt-0 last:pb-0'
                      >
                        <div className='min-w-0'>
                          <div className='truncate text-sm font-medium'>
                            {app.name}
                          </div>
                          <div className='truncate font-mono text-xs text-muted-foreground'>
                            {app.slug}
                          </div>
                        </div>
                        <div className='flex items-center gap-2'>
                          <StatusBadge status={app.status} />
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            <Card className='col-span-1 lg:col-span-3'>
              <CardHeader className='flex flex-row items-center justify-between'>
                <CardTitle>{t('overview.recentAudit')}</CardTitle>
                <Button variant='ghost' size='sm' asChild>
                  <Link to='/audit'>{t('nav.audit')}</Link>
                </Button>
              </CardHeader>
              <CardContent>
                {recentLogs.length === 0 ? (
                  <div className='py-8 text-center text-sm text-muted-foreground'>
                    {t('common.empty')}
                  </div>
                ) : (
                  <div className='divide-y'>
                    {recentLogs.map((log) => (
                      <div
                        key={log.id}
                        className='flex items-center justify-between gap-2 py-2.5 first:pt-0 last:pb-0'
                      >
                        <div className='min-w-0'>
                          <div className='truncate font-mono text-xs font-medium'>
                            {log.event_type}
                          </div>
                          <div className='truncate text-xs text-muted-foreground'>
                            {log.ip ?? '—'}
                          </div>
                        </div>
                        <span className='shrink-0 text-xs text-muted-foreground'>
                          {formatTime(log.created_at_ms, locale)}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </div>
      </Main>
    </>
  )
}
