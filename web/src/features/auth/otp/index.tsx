import { useEffect, useState } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { Check, Copy } from 'lucide-react'
import QRCode from 'qrcode'
import { toast } from 'sonner'
import { useI18n } from '@/context/i18n-provider'
import { useAuthStore } from '@/stores/auth-store'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { AuthLayout } from '../auth-layout'
import { OtpForm } from './components/otp-form'

export function Otp() {
  const navigate = useNavigate()
  const { t } = useI18n()
  const challenge = useAuthStore((s) => s.auth.pendingChallenge)
  const [qrDataUrl, setQrDataUrl] = useState<string>('')
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    if (!challenge) {
      navigate({ to: '/sign-in', replace: true })
      return
    }
    if (challenge.status === 'requires_2fa_enrollment' && challenge.otpauthUri) {
      QRCode.toDataURL(challenge.otpauthUri, {
        width: 196,
        margin: 1,
      })
        .then(setQrDataUrl)
        .catch(() => setQrDataUrl(''))
    }
  }, [challenge, navigate])

  if (!challenge) return null

  const isEnrollment = challenge.status === 'requires_2fa_enrollment'

  const copySecret = async () => {
    if (!challenge.totpSecret) return
    await navigator.clipboard.writeText(challenge.totpSecret)
    setCopied(true)
    toast.success(t('action.copied'))
    setTimeout(() => setCopied(false), 1500)
  }

  return (
    <AuthLayout>
      <Card className='w-full min-w-80 max-w-md gap-4'>
        <CardHeader>
          <CardTitle className='text-base tracking-tight'>
            {isEnrollment ? t('auth.enrollTitle') : t('auth.twoFactor')}
          </CardTitle>
          <CardDescription>
            {isEnrollment ? t('auth.enrollHint') : t('auth.verifyHint')}
          </CardDescription>
        </CardHeader>
        <CardContent className='space-y-4'>
          {isEnrollment && (
            <div className='flex flex-col items-center gap-3 rounded-lg border bg-muted/30 p-4'>
              {qrDataUrl && (
                <img
                  src={qrDataUrl}
                  alt='2FA QR'
                  width={196}
                  height={196}
                  className='rounded-md bg-white p-1.5'
                />
              )}
              {challenge.totpSecret && (
                <div className='flex w-full items-center justify-between gap-2 rounded-md border bg-background px-3 py-1.5'>
                  <div className='min-w-0'>
                    <div className='text-[11px] text-muted-foreground'>
                      {t('auth.secretKey')}
                    </div>
                    <code className='block truncate font-mono text-xs'>
                      {challenge.totpSecret}
                    </code>
                  </div>
                  <Button
                    type='button'
                    variant='ghost'
                    size='icon'
                    className='size-7 shrink-0'
                    onClick={copySecret}
                    aria-label={t('action.copy')}
                  >
                    {copied ? <Check className='size-3.5' /> : <Copy className='size-3.5' />}
                  </Button>
                </div>
              )}
            </div>
          )}
          <OtpForm />
        </CardContent>
        <CardFooter className='justify-center'>
          <Link
            to='/sign-in'
            className='text-sm text-muted-foreground underline underline-offset-4 hover:text-primary'
          >
            {t('auth.backToSignIn')}
          </Link>
        </CardFooter>
      </Card>
    </AuthLayout>
  )
}
