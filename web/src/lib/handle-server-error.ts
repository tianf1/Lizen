import { toast } from 'sonner'
import { extractApiError } from '@/lib/api'
import { type Locale, translateErrorCode } from '@/context/i18n-provider'

function currentLocale(): Locale {
  if (typeof window === 'undefined') return 'en'
  const saved = window.localStorage.getItem('lizen-locale')
  if (saved === 'zh' || saved === 'en') return saved
  return (window.navigator.language || '').toLowerCase().startsWith('zh')
    ? 'zh'
    : 'en'
}

export function handleServerError(error: unknown) {
  const { code, message } = extractApiError(error)
  toast.error(translateErrorCode(code, message, currentLocale()))
}
