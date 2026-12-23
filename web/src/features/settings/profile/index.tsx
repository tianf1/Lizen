import { useI18n } from '@/context/i18n-provider'
import { useAuthStore } from '@/stores/auth-store'
import { Badge } from '@/components/ui/badge'
import { ContentSection } from '../components/content-section'

export function SettingsProfile() {
  const { t } = useI18n()
  const admin = useAuthStore((s) => s.auth.admin)
  const workspace = useAuthStore((s) => s.auth.workspace)
  const serverMode = useAuthStore((s) => s.auth.serverMode)

  const rows = [
    { label: t('auth.email'), value: admin?.email ?? '-' },
    { label: t('settings.role'), value: admin?.role ?? '-' },
    { label: t('settings.workspace'), value: workspace?.name ?? '-' },
    { label: t('settings.mode'), value: serverMode },
    {
      label: t('auth.twoFactor'),
      value: admin?.has_totp ? t('common.yes') : t('common.no'),
    },
  ]

  return (
    <ContentSection title={t('settings.account')}>
      <dl className='divide-y rounded-lg border'>
        {rows.map((row) => (
          <div
            key={row.label}
            className='flex items-center justify-between gap-4 px-4 py-3 text-sm'
          >
            <dt className='text-muted-foreground'>{row.label}</dt>
            <dd className='font-medium'>
              {row.label === t('settings.role') ||
              row.label === t('settings.mode') ? (
                <Badge variant='secondary'>{row.value}</Badge>
              ) : (
                row.value
              )}
            </dd>
          </div>
        ))}
      </dl>
    </ContentSection>
  )
}
