import { Button } from '@/components/ui/button'
import { useI18n } from '@/context/i18n-provider'

export function LanguageSwitch() {
  const { locale, toggleLocale, t } = useI18n()

  return (
    <Button
      variant='ghost'
      size='icon'
      className='scale-95 rounded-full text-xs font-medium'
      onClick={toggleLocale}
      aria-label={t('lang.toggle')}
      title={t('lang.toggle')}
    >
      {locale === 'zh' ? 'EN' : '中'}
    </Button>
  )
}
