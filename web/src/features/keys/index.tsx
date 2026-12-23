import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Copy, Download, MoreHorizontal, Plus } from 'lucide-react'
import { toast } from 'sonner'
import {
  type EntitlementKind,
  type LicenseKeyDto,
  type LicenseKeyStatus,
  adminApi,
} from '@/lib/api'
import { type MessageKey, useI18n } from '@/context/i18n-provider'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Dialog,
  DialogContent,
  DialogDescription,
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

export function KeysPage() {
  const { t, locale } = useI18n()
  const queryClient = useQueryClient()
  const [chosenAppId, setSelectedAppId] = useState<string>('')
  const [statusFilter, setStatusFilter] = useState<string>('all')
  const [offset, setOffset] = useState(0)
  const [mintOpen, setMintOpen] = useState(false)
  const [plaintextKeys, setPlaintextKeys] = useState<string[] | null>(null)
  const [revokeTarget, setRevokeTarget] = useState<LicenseKeyDto | null>(null)
  const [revokeEntitlement, setRevokeEntitlement] = useState(true)

  const appsQuery = useQuery({
    queryKey: ['admin', 'apps'],
    queryFn: () => adminApi.listApps(),
  })

  const apps = appsQuery.data ?? []
  const selectedAppId = chosenAppId || apps[0]?.id || ''

  const keysQuery = useQuery({
    queryKey: ['admin', 'keys', selectedAppId, statusFilter, offset],
    queryFn: () =>
      adminApi.listKeys(selectedAppId, {
        status:
          statusFilter === 'all'
            ? undefined
            : (statusFilter as LicenseKeyStatus),
        limit: PAGE_SIZE,
        offset,
      }),
    enabled: Boolean(selectedAppId),
  })

  const statusMutation = useMutation({
    mutationFn: ({
      keyId,
      status,
      revokeEnt,
    }: {
      keyId: string
      status: LicenseKeyStatus
      revokeEnt: boolean
    }) => adminApi.updateKeyStatus(selectedAppId, keyId, status, revokeEnt),
    onSuccess: () => {
      toast.success(t('keys.updated'))
      setRevokeTarget(null)
      queryClient.invalidateQueries({ queryKey: ['admin', 'keys'] })
      queryClient.invalidateQueries({ queryKey: ['admin', 'overview'] })
      queryClient.invalidateQueries({ queryKey: ['admin', 'sessions'] })
    },
  })

  const keys = keysQuery.data?.keys ?? []

  const exportTxt = (lines: string[]) => {
    const blob = new Blob([`${lines.join('\n')}\n`], {
      type: 'text/plain;charset=utf-8',
    })
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = `lizen-keys-${Date.now()}.txt`
    anchor.click()
    URL.revokeObjectURL(url)
  }

  return (
    <>
      <ConsoleHeader />
      <Main className='flex flex-1 flex-col gap-4'>
        <div className='flex flex-wrap items-center justify-between gap-2'>
          <h1 className='text-2xl font-bold tracking-tight'>
            {t('keys.title')}
          </h1>
          <Button
            size='sm'
            disabled={!selectedAppId}
            onClick={() => setMintOpen(true)}
          >
            <Plus />
            {t('keys.mint')}
          </Button>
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

          <Select
            value={statusFilter}
            onValueChange={(value) => {
              setStatusFilter(value)
              setOffset(0)
            }}
          >
            <SelectTrigger className='w-36'>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value='all'>{t('common.all')}</SelectItem>
              <SelectItem value='unused'>{t('status.unused')}</SelectItem>
              <SelectItem value='redeemed'>{t('status.redeemed')}</SelectItem>
              <SelectItem value='frozen'>{t('status.frozen')}</SelectItem>
              <SelectItem value='revoked'>{t('status.revoked')}</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <div
          tabIndex={0}
          role='region'
          aria-label={t('keys.title')}
          className='overflow-auto rounded-md border'
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead scope='col'>{t('keys.keyPrefix')}</TableHead>
                <TableHead scope='col'>{t('keys.kind')}</TableHead>
                <TableHead scope='col'>{t('keys.plan')}</TableHead>
                <TableHead scope='col'>{t('common.status')}</TableHead>
                <TableHead scope='col'>{t('keys.batch')}</TableHead>
                <TableHead scope='col'>{t('common.createdAt')}</TableHead>
                <TableHead scope='col' className='text-end'>
                  {t('common.actions')}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {!selectedAppId ? (
                <TableRow>
                  <TableCell
                    colSpan={7}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('common.noApps')}
                  </TableCell>
                </TableRow>
              ) : keysQuery.isLoading ? (
                <TableRow>
                  <TableCell
                    colSpan={7}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('common.loading')}
                  </TableCell>
                </TableRow>
              ) : keys.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={7}
                    className='h-24 text-center text-muted-foreground'
                  >
                    {t('common.empty')}
                  </TableCell>
                </TableRow>
              ) : (
                keys.map((item) => (
                  <TableRow key={item.id}>
                    <TableCell className='font-mono text-xs'>
                      {item.key_prefix}
                    </TableCell>
                    <TableCell>
                      <Badge variant='outline'>
                        {t(`kind.${item.kind}` as MessageKey)}
                      </Badge>
                    </TableCell>
                    <TableCell>{item.plan_code}</TableCell>
                    <TableCell>
                      <StatusBadge status={item.status} />
                    </TableCell>
                    <TableCell className='font-mono text-xs text-muted-foreground'>
                      {shortId(item.batch_id)}
                    </TableCell>
                    <TableCell className='text-xs text-muted-foreground'>
                      {formatTime(item.created_at_ms, locale)}
                    </TableCell>
                    <TableCell className='text-end'>
                      {item.status !== 'revoked' && (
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
                            {item.status === 'unused' && (
                              <DropdownMenuItem
                                onClick={() =>
                                  statusMutation.mutate({
                                    keyId: item.id,
                                    status: 'frozen',
                                    revokeEnt: false,
                                  })
                                }
                              >
                                {t('keys.freeze')}
                              </DropdownMenuItem>
                            )}
                            {item.status === 'frozen' && (
                              <DropdownMenuItem
                                onClick={() =>
                                  statusMutation.mutate({
                                    keyId: item.id,
                                    status: 'unused',
                                    revokeEnt: false,
                                  })
                                }
                              >
                                {t('keys.unfreeze')}
                              </DropdownMenuItem>
                            )}
                            <DropdownMenuItem
                              variant='destructive'
                              onClick={() => {
                                setRevokeEntitlement(
                                  item.status === 'redeemed'
                                )
                                setRevokeTarget(item)
                              }}
                            >
                              {t('keys.revoke')}
                            </DropdownMenuItem>
                          </DropdownMenuContent>
                        </DropdownMenu>
                      )}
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
            disabled={keys.length < PAGE_SIZE}
            onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
          >
            {t('action.next')}
          </Button>
        </div>
      </Main>

      <MintKeysDialog
        open={mintOpen}
        appId={selectedAppId}
        onOpenChange={setMintOpen}
        onMinted={(plain) => {
          setMintOpen(false)
          setPlaintextKeys(plain)
          queryClient.invalidateQueries({ queryKey: ['admin', 'keys'] })
          queryClient.invalidateQueries({ queryKey: ['admin', 'overview'] })
        }}
      />

      <Dialog
        open={!!plaintextKeys}
        onOpenChange={(open) => !open && setPlaintextKeys(null)}
      >
        <DialogContent className='sm:max-w-lg'>
          <DialogHeader>
            <DialogTitle>{t('keys.plaintextTitle')}</DialogTitle>
            <DialogDescription>{t('keys.plaintextWarn')}</DialogDescription>
          </DialogHeader>
          <Textarea
            readOnly
            rows={8}
            className='font-mono text-xs'
            value={(plaintextKeys ?? []).join('\n')}
          />
          <DialogFooter>
            <Button
              type='button'
              variant='outline'
              onClick={async () => {
                await navigator.clipboard.writeText(
                  (plaintextKeys ?? []).join('\n')
                )
                toast.success(t('action.copied'))
              }}
            >
              <Copy />
              {t('keys.copyAll')}
            </Button>
            <Button
              type='button'
              variant='outline'
              onClick={() => exportTxt(plaintextKeys ?? [])}
            >
              <Download />
              {t('keys.exportTxt')}
            </Button>
            <Button type='button' onClick={() => setPlaintextKeys(null)}>
              {t('action.close')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={!!revokeTarget}
        onOpenChange={(open) => !open && setRevokeTarget(null)}
      >
        <DialogContent className='sm:max-w-sm'>
          <DialogHeader>
            <DialogTitle>{t('keys.revoke')}</DialogTitle>
            <DialogDescription className='font-mono'>
              {revokeTarget?.key_prefix}
            </DialogDescription>
          </DialogHeader>
          {revokeTarget?.status === 'redeemed' && (
            <div className='flex items-center gap-2'>
              <Checkbox
                id='revoke-ent'
                checked={revokeEntitlement}
                onCheckedChange={(checked) =>
                  setRevokeEntitlement(checked === true)
                }
              />
              <Label htmlFor='revoke-ent'>
                {t('keys.revokeWithEntitlement')}
              </Label>
            </div>
          )}
          <DialogFooter>
            <Button
              type='button'
              variant='outline'
              onClick={() => setRevokeTarget(null)}
            >
              {t('action.cancel')}
            </Button>
            <Button
              type='button'
              variant='destructive'
              disabled={statusMutation.isPending}
              onClick={() => {
                if (!revokeTarget) return
                statusMutation.mutate({
                  keyId: revokeTarget.id,
                  status: 'revoked',
                  revokeEnt: revokeEntitlement,
                })
              }}
            >
              {t('keys.revoke')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

function MintKeysDialog({
  open,
  appId,
  onOpenChange,
  onMinted,
}: {
  open: boolean
  appId: string
  onOpenChange: (open: boolean) => void
  onMinted: (plaintext: string[]) => void
}) {
  const { t } = useI18n()
  const [prefix, setPrefix] = useState('LZN')
  const [quantity, setQuantity] = useState('10')
  const [kind, setKind] = useState<EntitlementKind>('duration')
  const [planCode, setPlanCode] = useState('pro')
  const [durationSec, setDurationSec] = useState('2592000')
  const [uses, setUses] = useState('100')
  const [maxDevices, setMaxDevices] = useState('1')
  const [maxConcurrent, setMaxConcurrent] = useState('1')

  const mutation = useMutation({
    mutationFn: () =>
      adminApi.mintKeysBatch(appId, {
        prefix: prefix.trim().toUpperCase(),
        quantity: Number(quantity) || 1,
        kind,
        plan_code: planCode.trim() || 'default',
        grant_duration_sec:
          kind === 'duration' || kind === 'subscription'
            ? Number(durationSec) || 0
            : 0,
        grant_uses: kind === 'usage_count' ? Number(uses) || 0 : 0,
        max_devices: Number(maxDevices) || 1,
        max_concurrent: Number(maxConcurrent) || 1,
      }),
    onSuccess: (data) => {
      onOpenChange(false)
      onMinted(data.plaintext_keys)
    },
  })

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className='sm:max-w-md'>
        <DialogHeader>
          <DialogTitle>{t('keys.mint')}</DialogTitle>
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
              <Label>{t('keys.prefix')}</Label>
              <Input
                required
                maxLength={12}
                value={prefix}
                onChange={(e) => setPrefix(e.target.value.toUpperCase())}
              />
            </div>
            <div className='grid gap-1.5'>
              <Label>{t('keys.quantity')}</Label>
              <Input
                type='number'
                min={1}
                max={10000}
                required
                value={quantity}
                onChange={(e) => setQuantity(e.target.value)}
              />
            </div>
          </div>

          <div className='grid grid-cols-2 gap-3'>
            <div className='grid gap-1.5'>
              <Label>{t('keys.kind')}</Label>
              <Select
                value={kind}
                onValueChange={(v) => setKind(v as EntitlementKind)}
              >
                <SelectTrigger className='w-full'>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value='duration'>{t('kind.duration')}</SelectItem>
                  <SelectItem value='permanent'>
                    {t('kind.permanent')}
                  </SelectItem>
                  <SelectItem value='usage_count'>
                    {t('kind.usage_count')}
                  </SelectItem>
                  <SelectItem value='subscription'>
                    {t('kind.subscription')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className='grid gap-1.5'>
              <Label>{t('keys.plan')}</Label>
              <Input
                required
                value={planCode}
                onChange={(e) => setPlanCode(e.target.value)}
              />
            </div>
          </div>

          {(kind === 'duration' || kind === 'subscription') && (
            <div className='grid gap-1.5'>
              <Label>{t('keys.duration')}</Label>
              <Input
                type='number'
                min={1}
                required
                value={durationSec}
                onChange={(e) => setDurationSec(e.target.value)}
              />
            </div>
          )}

          {kind === 'usage_count' && (
            <div className='grid gap-1.5'>
              <Label>{t('keys.uses')}</Label>
              <Input
                type='number'
                min={1}
                required
                value={uses}
                onChange={(e) => setUses(e.target.value)}
              />
            </div>
          )}

          <div className='grid grid-cols-2 gap-3'>
            <div className='grid gap-1.5'>
              <Label>{t('keys.maxDevices')}</Label>
              <Input
                type='number'
                min={1}
                value={maxDevices}
                onChange={(e) => setMaxDevices(e.target.value)}
              />
            </div>
            <div className='grid gap-1.5'>
              <Label>{t('keys.maxConcurrent')}</Label>
              <Input
                type='number'
                min={1}
                value={maxConcurrent}
                onChange={(e) => setMaxConcurrent(e.target.value)}
              />
            </div>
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
              {t('keys.mint')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
