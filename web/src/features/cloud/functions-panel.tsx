import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  History,
  Pencil,
  Play,
  RotateCcw,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import {
  type CloudFunctionDto,
  type CloudFunctionSummaryDto,
  type TestCloudFunctionResult,
  adminApi,
  extractApiError,
} from '@/lib/api'
import { translateErrorCode, useI18n } from '@/context/i18n-provider'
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
  Sheet,
  SheetContent,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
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

const STARTER_CODE = `function main(args) {
  return { ok: true, args };
}
`

interface FunctionsPanelProps {
  appId: string
  createOpen: boolean
  onCreateOpenChange: (open: boolean) => void
}

export function FunctionsPanel({
  appId,
  createOpen,
  onCreateOpenChange,
}: FunctionsPanelProps) {
  const { t, locale } = useI18n()
  const queryClient = useQueryClient()
  const [editId, setEditId] = useState<string | null>(null)
  const [testTarget, setTestTarget] = useState<CloudFunctionSummaryDto | null>(
    null
  )
  const [revisionsTarget, setRevisionsTarget] =
    useState<CloudFunctionSummaryDto | null>(null)
  const [deleteTarget, setDeleteTarget] =
    useState<CloudFunctionSummaryDto | null>(null)

  const functionsQuery = useQuery({
    queryKey: ['admin', 'cloud', 'functions', appId],
    queryFn: () => adminApi.listCloudFunctions(appId),
    enabled: Boolean(appId),
  })

  const editDetailQuery = useQuery({
    queryKey: ['admin', 'cloud', 'function', appId, editId],
    queryFn: () => adminApi.getCloudFunction(appId, editId!),
    enabled: Boolean(appId && editId),
  })

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      adminApi.updateCloudFunction(appId, id, { enabled }),
    onSuccess: (_data, variables) => {
      toast.success(t('cloud.fn.updated'))
      queryClient.invalidateQueries({
        queryKey: ['admin', 'cloud', 'functions', appId],
      })
      queryClient.invalidateQueries({
        queryKey: ['admin', 'cloud', 'function', appId, variables.id],
      })
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (functionId: string) =>
      adminApi.deleteCloudFunction(appId, functionId),
    onSuccess: (_data, functionId) => {
      toast.success(t('cloud.fn.deleted'))
      setDeleteTarget(null)
      queryClient.invalidateQueries({
        queryKey: ['admin', 'cloud', 'functions', appId],
      })
      queryClient.removeQueries({
        queryKey: ['admin', 'cloud', 'function', appId, functionId],
      })
    },
  })

  const functions = functionsQuery.data ?? []

  return (
    <>
      <div
        tabIndex={0}
        role='region'
        aria-label={t('cloud.tab.functions')}
        className='overflow-auto rounded-md border'
      >
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead scope='col'>{t('cloud.fn.name')}</TableHead>
              <TableHead scope='col'>{t('cloud.fn.version')}</TableHead>
              <TableHead scope='col'>{t('cloud.fn.limits')}</TableHead>
              <TableHead scope='col'>{t('common.status')}</TableHead>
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
            ) : functionsQuery.isLoading ? (
              <TableRow>
                <TableCell
                  colSpan={6}
                  className='h-24 text-center text-muted-foreground'
                >
                  {t('common.loading')}
                </TableCell>
              </TableRow>
            ) : functions.length === 0 ? (
              <TableRow>
                <TableCell
                  colSpan={6}
                  className='h-24 text-center text-muted-foreground'
                >
                  {t('common.empty')}
                </TableCell>
              </TableRow>
            ) : (
              functions.map((fn) => (
                <TableRow key={fn.id}>
                  <TableCell>
                    <div className='font-mono text-sm font-medium'>
                      {fn.name}
                    </div>
                    {fn.description ? (
                      <div className='max-w-xs truncate text-xs text-muted-foreground'>
                        {fn.description}
                      </div>
                    ) : null}
                  </TableCell>
                  <TableCell>
                    <Badge variant='outline' className='font-mono'>
                      v{fn.version}
                    </Badge>
                  </TableCell>
                  <TableCell className='font-mono text-xs text-muted-foreground'>
                    {fn.memory_limit_mb} MiB / {fn.timeout_ms} ms
                  </TableCell>
                  <TableCell>
                    <div className='flex items-center gap-2'>
                      <Switch
                        checked={fn.enabled}
                        disabled={toggleMutation.isPending}
                        aria-label={`${t('cloud.fn.enabled')} ${fn.name}`}
                        onCheckedChange={(checked) =>
                          toggleMutation.mutate({ id: fn.id, enabled: checked })
                        }
                      />
                      <span className='text-xs text-muted-foreground'>
                        {fn.enabled
                          ? t('cloud.fn.enabled')
                          : t('cloud.fn.disabled')}
                      </span>
                    </div>
                  </TableCell>
                  <TableCell className='text-xs text-muted-foreground'>
                    {formatTime(fn.updated_at_ms, locale)}
                  </TableCell>
                  <TableCell className='text-end'>
                    <div className='inline-flex items-center gap-1'>
                      <Button
                        variant='ghost'
                        size='sm'
                        aria-label={`${t('cloud.fn.test')} ${fn.name}`}
                        onClick={() => setTestTarget(fn)}
                      >
                        <Play aria-hidden='true' />
                        {t('cloud.fn.test')}
                      </Button>
                      <Button
                        variant='ghost'
                        size='icon'
                        className='size-8'
                        aria-label={`${t('cloud.fn.edit')} ${fn.name}`}
                        onClick={() => setEditId(fn.id)}
                      >
                        <Pencil aria-hidden='true' />
                      </Button>
                      <Button
                        variant='ghost'
                        size='icon'
                        className='size-8'
                        aria-label={`${t('cloud.fn.revisions')} ${fn.name}`}
                        onClick={() => setRevisionsTarget(fn)}
                      >
                        <History aria-hidden='true' />
                      </Button>
                      <Button
                        variant='ghost'
                        size='icon'
                        className='size-8 text-destructive hover:text-destructive'
                        aria-label={`${t('action.delete')} ${fn.name}`}
                        onClick={() => setDeleteTarget(fn)}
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

      <FunctionEditorSheet
        appId={appId}
        open={createOpen}
        existing={null}
        onOpenChange={onCreateOpenChange}
        onSaved={() => {
          queryClient.invalidateQueries({
            queryKey: ['admin', 'cloud', 'functions', appId],
          })
        }}
      />

      <Sheet
        open={Boolean(editId)}
        onOpenChange={(open) => {
          if (!open) setEditId(null)
        }}
      >
        <SheetContent
          className='flex flex-col overflow-auto sm:max-w-xl'
          aria-describedby={undefined}
        >
          <SheetHeader>
            <SheetTitle>
              {t('cloud.fn.edit')}
              {editDetailQuery.data ? ` · ${editDetailQuery.data.name}` : ''}
            </SheetTitle>
          </SheetHeader>
          {editDetailQuery.isLoading || !editDetailQuery.data ? (
            <div className='py-12 text-center text-sm text-muted-foreground'>
              {t('common.loading')}
            </div>
          ) : (
            <FunctionFormBody
              key={`${editDetailQuery.data.id}-${editDetailQuery.data.version}-${editDetailQuery.data.updated_at_ms}`}
              appId={appId}
              existing={editDetailQuery.data}
              onClose={() => setEditId(null)}
              onSaved={() => {
                queryClient.invalidateQueries({
                  queryKey: ['admin', 'cloud', 'functions', appId],
                })
                queryClient.invalidateQueries({
                  queryKey: ['admin', 'cloud', 'function', appId, editId],
                })
                queryClient.invalidateQueries({
                  queryKey: ['admin', 'cloud', 'revisions', appId, editId],
                })
              }}
            />
          )}
        </SheetContent>
      </Sheet>

      <TestFunctionDialog
        appId={appId}
        fn={testTarget}
        onOpenChange={(open) => {
          if (!open) setTestTarget(null)
        }}
      />

      <RevisionsSheet
        appId={appId}
        fn={revisionsTarget}
        onOpenChange={(open) => {
          if (!open) setRevisionsTarget(null)
        }}
        onRolledBack={() => {
          queryClient.invalidateQueries({
            queryKey: ['admin', 'cloud', 'functions', appId],
          })
          if (revisionsTarget) {
            queryClient.invalidateQueries({
              queryKey: ['admin', 'cloud', 'function', appId, revisionsTarget.id],
            })
            queryClient.invalidateQueries({
              queryKey: [
                'admin',
                'cloud',
                'revisions',
                appId,
                revisionsTarget.id,
              ],
            })
          }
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
            ? `${t('cloud.fn.deleteConfirm')} (${deleteTarget.name})`
            : ''
        }
        cancelBtnText={t('action.cancel')}
        confirmText={t('action.delete')}
        destructive
        isLoading={deleteMutation.isPending}
        handleConfirm={() => {
          if (deleteTarget) deleteMutation.mutate(deleteTarget.id)
        }}
      />
    </>
  )
}

function FunctionEditorSheet({
  appId,
  open,
  existing,
  onOpenChange,
  onSaved,
}: {
  appId: string
  open: boolean
  existing: CloudFunctionDto | null
  onOpenChange: (open: boolean) => void
  onSaved: () => void
}) {
  const { t } = useI18n()
  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        className='flex flex-col overflow-auto sm:max-w-xl'
        aria-describedby={undefined}
      >
        <SheetHeader>
          <SheetTitle>{t('cloud.fn.create')}</SheetTitle>
        </SheetHeader>
        {open ? (
          <FunctionFormBody
            key='create'
            appId={appId}
            existing={existing}
            onClose={() => onOpenChange(false)}
            onSaved={onSaved}
          />
        ) : null}
      </SheetContent>
    </Sheet>
  )
}

function FunctionFormBody({
  appId,
  existing,
  onClose,
  onSaved,
}: {
  appId: string
  existing: CloudFunctionDto | null
  onClose: () => void
  onSaved: () => void
}) {
  const { t } = useI18n()
  const [name, setName] = useState(existing?.name ?? '')
  const [description, setDescription] = useState(existing?.description ?? '')
  const [codeJs, setCodeJs] = useState(existing?.code_js ?? STARTER_CODE)
  const [memoryMb, setMemoryMb] = useState(
    String(existing?.memory_limit_mb ?? 8)
  )
  const [timeoutMs, setTimeoutMs] = useState(
    String(existing?.timeout_ms ?? 100)
  )
  const [enabled, setEnabled] = useState(existing?.enabled ?? true)

  const mutation = useMutation({
    mutationFn: async () => {
      const parsedMemory = Number(memoryMb) || 8
      const parsedTimeout = Number(timeoutMs) || 100
      if (existing) {
        return adminApi.updateCloudFunction(appId, existing.id, {
          code_js: codeJs,
          description: description.trim(),
          memory_limit_mb: parsedMemory,
          timeout_ms: parsedTimeout,
          enabled,
        })
      }
      return adminApi.createCloudFunction(appId, {
        name: name.trim(),
        description: description.trim() || null,
        code_js: codeJs,
        memory_limit_mb: parsedMemory,
        timeout_ms: parsedTimeout,
        enabled,
      })
    },
    onSuccess: () => {
      toast.success(existing ? t('cloud.fn.updated') : t('cloud.fn.created'))
      onSaved()
      onClose()
    },
  })

  const idPrefix = existing ? `edit-fn-${existing.id}` : 'create-fn'

  return (
    <form
      className='flex flex-1 flex-col gap-4 px-4 pb-4'
      onSubmit={(e) => {
        e.preventDefault()
        mutation.mutate()
      }}
    >
      {!existing ? (
        <div className='grid gap-1.5'>
          <Label htmlFor={`${idPrefix}-name`}>{t('cloud.fn.name')}</Label>
          <Input
            id={`${idPrefix}-name`}
            required
            spellCheck={false}
            placeholder='sign_payload'
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
      ) : null}

      <div className='grid gap-1.5'>
        <Label htmlFor={`${idPrefix}-desc`}>{t('cloud.fn.description')}</Label>
        <Input
          id={`${idPrefix}-desc`}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
        />
      </div>

      <div className='grid grid-cols-2 gap-3'>
        <div className='grid gap-1.5'>
          <Label htmlFor={`${idPrefix}-mem`}>{t('cloud.fn.memory')}</Label>
          <Input
            id={`${idPrefix}-mem`}
            type='number'
            min={1}
            max={32}
            required
            value={memoryMb}
            onChange={(e) => setMemoryMb(e.target.value)}
          />
        </div>
        <div className='grid gap-1.5'>
          <Label htmlFor={`${idPrefix}-timeout`}>
            {t('cloud.fn.timeout')}
          </Label>
          <Input
            id={`${idPrefix}-timeout`}
            type='number'
            min={10}
            max={2000}
            required
            value={timeoutMs}
            onChange={(e) => setTimeoutMs(e.target.value)}
          />
        </div>
      </div>

      <div className='flex items-center justify-between rounded-md border px-3 py-2'>
        <Label htmlFor={`${idPrefix}-enabled`} className='cursor-pointer'>
          {t('cloud.fn.enabled')}
        </Label>
        <Switch
          id={`${idPrefix}-enabled`}
          checked={enabled}
          onCheckedChange={setEnabled}
        />
      </div>

      <div className='grid flex-1 gap-1.5'>
        <Label htmlFor={`${idPrefix}-code`}>{t('cloud.fn.code')}</Label>
        <Textarea
          id={`${idPrefix}-code`}
          required
          spellCheck={false}
          rows={14}
          className='min-h-60 font-mono text-xs'
          value={codeJs}
          onChange={(e) => setCodeJs(e.target.value)}
        />
      </div>

      <SheetFooter className='px-0'>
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

function TestFunctionDialog({
  appId,
  fn,
  onOpenChange,
}: {
  appId: string
  fn: CloudFunctionSummaryDto | null
  onOpenChange: (open: boolean) => void
}) {
  const { t } = useI18n()
  return (
    <Dialog open={Boolean(fn)} onOpenChange={onOpenChange}>
      <DialogContent className='sm:max-w-xl' aria-describedby={undefined}>
        <DialogHeader>
          <DialogTitle>
            {t('cloud.fn.test')}
            {fn ? ` · ${fn.name} (v${fn.version})` : ''}
          </DialogTitle>
        </DialogHeader>
        {fn ? (
          <TestFunctionForm
            key={fn.id}
            appId={appId}
            fn={fn}
            onClose={() => onOpenChange(false)}
          />
        ) : null}
      </DialogContent>
    </Dialog>
  )
}

function TestFunctionForm({
  appId,
  fn,
  onClose,
}: {
  appId: string
  fn: CloudFunctionSummaryDto
  onClose: () => void
}) {
  const { t, locale } = useI18n()
  const queryClient = useQueryClient()
  const [argsText, setArgsText] = useState('{}')
  const [dryRunKv, setDryRunKv] = useState(true)
  const [jsonError, setJsonError] = useState<string | null>(null)
  const [runError, setRunError] = useState<string | null>(null)
  const [output, setOutput] = useState<TestCloudFunctionResult | null>(null)
  const runIdRef = useRef(0)
  const mountedRef = useRef(true)

  useEffect(() => {
    mountedRef.current = true
    const currentRunRef = runIdRef
    return () => {
      mountedRef.current = false
      currentRunRef.current += 1
    }
  }, [])

  const mutation = useMutation({
    mutationFn: async ({
      runId,
      parsedArgs,
      dryRun,
    }: {
      runId: number
      parsedArgs: unknown
      dryRun: boolean
    }) => {
      const data = await adminApi.testCloudFunction(appId, fn.id, {
        args: parsedArgs,
        dry_run_kv: dryRun,
      })
      return { runId, dryRun, data }
    },
    onSuccess: ({ runId, dryRun, data }) => {
      if (!dryRun) {
        queryClient.invalidateQueries({
          queryKey: ['admin', 'cloud', 'kv', appId],
        })
      }
      if (!mountedRef.current || runIdRef.current !== runId) {
        return
      }
      setRunError(null)
      setOutput(data)
    },
    onError: (error, variables) => {
      if (!mountedRef.current || runIdRef.current !== variables.runId) {
        return
      }
      const { code, message } = extractApiError(error)
      setOutput(null)
      setRunError(translateErrorCode(code, message, locale))
    },
  })

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    let parsedArgs: unknown = null
    const trimmed = argsText.trim()
    if (trimmed.length > 0) {
      try {
        parsedArgs = JSON.parse(trimmed)
      } catch {
        setJsonError(t('cloud.fn.invalidJson'))
        return
      }
    }
    setJsonError(null)
    setRunError(null)
    runIdRef.current += 1
    mutation.mutate({
      runId: runIdRef.current,
      parsedArgs,
      dryRun: dryRunKv,
    })
  }

  return (
    <form className='grid gap-4' onSubmit={handleSubmit}>
      <div className='grid gap-1.5'>
        <Label htmlFor='test-fn-args'>{t('cloud.fn.args')}</Label>
        <Textarea
          id='test-fn-args'
          rows={4}
          spellCheck={false}
          className='font-mono text-xs'
          aria-invalid={Boolean(jsonError)}
          aria-describedby={jsonError ? 'test-fn-args-err' : undefined}
          value={argsText}
          onChange={(e) => {
            setArgsText(e.target.value)
            if (jsonError) setJsonError(null)
          }}
        />
        {jsonError ? (
          <p
            id='test-fn-args-err'
            role='alert'
            className='text-xs text-destructive'
          >
            {jsonError}
          </p>
        ) : null}
      </div>

      <div className='flex items-center justify-between rounded-md border px-3 py-2'>
        <Label htmlFor='test-fn-dry-run' className='cursor-pointer'>
          {t('cloud.fn.dryRunKv')}
        </Label>
        <Switch
          id='test-fn-dry-run'
          checked={dryRunKv}
          onCheckedChange={setDryRunKv}
        />
      </div>

      <div aria-live='polite' className='grid gap-3'>
        {runError ? (
          <div
            role='alert'
            className='rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 font-mono text-xs text-destructive'
          >
            {runError}
          </div>
        ) : null}

        {output ? (
          <>
            <div className='flex flex-wrap items-center gap-2'>
              <Badge variant='outline' className='font-mono'>
                {t('cloud.fn.duration')}: {output.duration_ms} ms
              </Badge>
              <Badge variant='outline' className='font-mono'>
                {t('cloud.fn.kvOps')}: {output.kv_ops}
              </Badge>
            </div>

            <div className='grid gap-1.5'>
              <span className='text-xs font-medium text-muted-foreground'>
                {t('cloud.fn.result')}
              </span>
              <pre className='max-h-48 overflow-auto rounded-md border bg-muted/40 p-3 font-mono text-xs'>
                {JSON.stringify(output.result, null, 2)}
              </pre>
            </div>

            <div className='grid gap-1.5'>
              <span className='text-xs font-medium text-muted-foreground'>
                {t('cloud.fn.logs')} ({output.logs.length})
              </span>
              <pre className='max-h-36 overflow-auto rounded-md border bg-muted/40 p-3 font-mono text-xs text-muted-foreground'>
                {output.logs.length > 0
                  ? output.logs.join('\n')
                  : t('cloud.fn.noLogs')}
              </pre>
            </div>
          </>
        ) : null}
      </div>

      <DialogFooter>
        <Button type='button' variant='outline' onClick={onClose}>
          {t('action.close')}
        </Button>
        <Button type='submit' disabled={mutation.isPending}>
          <Play aria-hidden='true' />
          {mutation.isPending ? t('cloud.fn.running') : t('cloud.fn.run')}
        </Button>
      </DialogFooter>
    </form>
  )
}

function RevisionsSheet({
  appId,
  fn,
  onOpenChange,
  onRolledBack,
}: {
  appId: string
  fn: CloudFunctionSummaryDto | null
  onOpenChange: (open: boolean) => void
  onRolledBack: () => void
}) {
  const { t, locale } = useI18n()
  const revisionsQuery = useQuery({
    queryKey: ['admin', 'cloud', 'revisions', appId, fn?.id],
    queryFn: () => adminApi.listCloudFunctionRevisions(appId, fn!.id),
    enabled: Boolean(appId && fn),
  })

  const rollbackMutation = useMutation({
    mutationFn: (version: number) =>
      adminApi.rollbackCloudFunction(appId, fn!.id, version),
    onSuccess: () => {
      toast.success(t('cloud.fn.rolledBack'))
      onRolledBack()
    },
  })

  const revisions = revisionsQuery.data ?? []

  return (
    <Sheet open={Boolean(fn)} onOpenChange={onOpenChange}>
      <SheetContent
        className='flex flex-col overflow-auto sm:max-w-xl'
        aria-describedby={undefined}
      >
        <SheetHeader>
          <SheetTitle>
            {t('cloud.fn.revisions')}
            {fn ? ` · ${fn.name}` : ''}
          </SheetTitle>
        </SheetHeader>

        <div className='flex flex-1 flex-col gap-3 px-4 pb-6'>
          {revisionsQuery.isLoading ? (
            <div className='py-12 text-center text-sm text-muted-foreground'>
              {t('common.loading')}
            </div>
          ) : revisions.length === 0 ? (
            <div className='py-12 text-center text-sm text-muted-foreground'>
              {t('common.empty')}
            </div>
          ) : (
            revisions.map((rev, index) => (
              <div
                key={rev.id}
                className='flex flex-col gap-2 rounded-md border p-3'
              >
                <div className='flex items-center justify-between gap-2'>
                  <div className='flex items-center gap-2'>
                    <Badge
                      variant={index === 0 ? 'secondary' : 'outline'}
                      className='font-mono'
                    >
                      v{rev.version}
                    </Badge>
                    {index === 0 ? (
                      <Badge variant='outline'>{t('cloud.fn.current')}</Badge>
                    ) : null}
                    <span className='font-mono text-xs text-muted-foreground'>
                      {rev.memory_limit_mb} MiB / {rev.timeout_ms} ms
                    </span>
                  </div>
                  <div className='flex items-center gap-2'>
                    <span className='text-xs text-muted-foreground'>
                      {formatTime(rev.created_at_ms, locale)}
                    </span>
                    {index > 0 ? (
                      <Button
                        size='sm'
                        variant='outline'
                        disabled={rollbackMutation.isPending}
                        onClick={() => rollbackMutation.mutate(rev.version)}
                      >
                        <RotateCcw aria-hidden='true' />
                        {t('cloud.fn.rollback')}
                      </Button>
                    ) : null}
                  </div>
                </div>
                <pre className='max-h-40 overflow-auto rounded bg-muted/40 p-2 font-mono text-xs'>
                  {rev.code_js}
                </pre>
              </div>
            ))
          )}
        </div>
      </SheetContent>
    </Sheet>
  )
}
