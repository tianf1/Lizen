import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, RefreshCw } from 'lucide-react'
import { adminApi } from '@/lib/api'
import { useI18n } from '@/context/i18n-provider'
import { Button } from '@/components/ui/button'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { ConsoleHeader } from '@/components/console-header'
import { Main } from '@/components/layout/main'
import { FunctionsPanel } from './functions-panel'
import { KvPanel } from './kv-panel'
import { VarsPanel } from './vars-panel'

type CloudTab = 'functions' | 'vars' | 'kv'

export function CloudPage() {
  const { t } = useI18n()
  const queryClient = useQueryClient()
  const [chosenAppId, setChosenAppId] = useState('')
  const [activeTab, setActiveTab] = useState<CloudTab>('functions')
  const [createFnOpen, setCreateFnOpen] = useState(false)
  const [createVarOpen, setCreateVarOpen] = useState(false)

  const appsQuery = useQuery({
    queryKey: ['admin', 'apps'],
    queryFn: () => adminApi.listApps(),
  })

  const apps = appsQuery.data ?? []
  const selectedAppId = chosenAppId || apps[0]?.id || ''

  const handleRefresh = () => {
    if (!selectedAppId) return
    queryClient.invalidateQueries({
      queryKey: ['admin', 'cloud', activeTab, selectedAppId],
    })
  }

  return (
    <>
      <ConsoleHeader />
      <Main className='flex flex-1 flex-col gap-4'>
        <div className='flex flex-wrap items-center justify-between gap-2'>
          <h1 className='text-2xl font-bold tracking-tight'>
            {t('cloud.title')}
          </h1>
          <div className='flex items-center gap-2'>
            <Button
              variant='outline'
              size='sm'
              disabled={!selectedAppId}
              onClick={handleRefresh}
            >
              <RefreshCw aria-hidden='true' />
              {t('action.refresh')}
            </Button>
            {activeTab === 'functions' ? (
              <Button
                size='sm'
                disabled={!selectedAppId}
                onClick={() => setCreateFnOpen(true)}
              >
                <Plus aria-hidden='true' />
                {t('cloud.fn.create')}
              </Button>
            ) : activeTab === 'vars' ? (
              <Button
                size='sm'
                disabled={!selectedAppId}
                onClick={() => setCreateVarOpen(true)}
              >
                <Plus aria-hidden='true' />
                {t('cloud.var.create')}
              </Button>
            ) : null}
          </div>
        </div>

        <div className='flex flex-wrap items-center gap-3'>
          <Select value={selectedAppId} onValueChange={setChosenAppId}>
            <SelectTrigger
              className='w-56'
              aria-label={t('common.selectApp')}
            >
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

        <Tabs
          value={activeTab}
          onValueChange={(value) => setActiveTab(value as CloudTab)}
          className='flex flex-1 flex-col gap-4'
        >
          <TabsList aria-label={t('cloud.title')}>
            <TabsTrigger value='functions'>
              {t('cloud.tab.functions')}
            </TabsTrigger>
            <TabsTrigger value='vars'>{t('cloud.tab.vars')}</TabsTrigger>
            <TabsTrigger value='kv'>{t('cloud.tab.kv')}</TabsTrigger>
          </TabsList>

          <TabsContent value='functions'>
            <FunctionsPanel
              appId={selectedAppId}
              createOpen={createFnOpen}
              onCreateOpenChange={setCreateFnOpen}
            />
          </TabsContent>

          <TabsContent value='vars'>
            <VarsPanel
              appId={selectedAppId}
              createOpen={createVarOpen}
              onCreateOpenChange={setCreateVarOpen}
            />
          </TabsContent>

          <TabsContent value='kv'>
            <KvPanel appId={selectedAppId} />
          </TabsContent>
        </Tabs>
      </Main>
    </>
  )
}
