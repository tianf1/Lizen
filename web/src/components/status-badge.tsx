import { Badge } from '@/components/ui/badge'
import { type MessageKey, useI18n } from '@/context/i18n-provider'

export function StatusBadge({ status }: { status: string }) {
  const { t } = useI18n()
  const key = `status.${status}` as MessageKey
  const variant =
    status === 'active' || status === 'online' || status === 'unused'
      ? 'secondary'
      : status === 'revoked' || status === 'banned' || status === 'kicked' || status === 'blacklisted'
        ? 'destructive'
        : 'outline'

  return <Badge variant={variant}>{t(key)}</Badge>
}

// eslint-disable-next-line react-refresh/only-export-components
export function formatTime(ms: number | null | undefined, locale: 'zh' | 'en'): string {
  if (!ms) return '—'
  return new Intl.DateTimeFormat(locale === 'zh' ? 'zh-CN' : 'en-US', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  }).format(new Date(ms))
}

// eslint-disable-next-line react-refresh/only-export-components
export function shortId(id: string | null | undefined): string {
  if (!id) return '—'
  return id.length > 12 ? `${id.slice(0, 8)}…` : id
}
