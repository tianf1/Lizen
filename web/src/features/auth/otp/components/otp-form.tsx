import { useState } from 'react'
import { z } from 'zod'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { authApi, extractApiError } from '@/lib/api'
import { handleServerError } from '@/lib/handle-server-error'
import { cn } from '@/lib/utils'
import { useI18n } from '@/context/i18n-provider'
import { useAuthStore } from '@/stores/auth-store'
import { Button } from '@/components/ui/button'
import {
  Form,
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form'
import {
  InputOTP,
  InputOTPGroup,
  InputOTPSlot,
  InputOTPSeparator,
} from '@/components/ui/input-otp'

const formSchema = z.object({
  otp: z.string().regex(/^\d{6}$/),
})

type OtpFormProps = React.HTMLAttributes<HTMLFormElement>

export function OtpForm({ className, ...props }: OtpFormProps) {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [isLoading, setIsLoading] = useState(false)
  const challenge = useAuthStore((s) => s.auth.pendingChallenge)
  const { auth } = useAuthStore()
  const { t } = useI18n()

  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: { otp: '' },
  })

  // eslint-disable-next-line react-hooks/incompatible-library
  const otp = form.watch('otp')

  async function onSubmit(data: z.infer<typeof formSchema>) {
    if (!challenge) {
      navigate({ to: '/sign-in', replace: true })
      return
    }
    setIsLoading(true)
    try {
      const isEnroll = challenge.status === 'requires_2fa_enrollment'
      const result = isEnroll
        ? await authApi.enroll2fa(
            challenge.challengeToken,
            challenge.totpSecret ?? '',
            data.otp
          )
        : await authApi.verify2fa(challenge.challengeToken, data.otp)

      auth.setSession({ admin: result.admin })
      await queryClient.invalidateQueries({ queryKey: ['admin', 'me'] })
      toast.success(isEnroll ? t('auth.enrolled') : t('auth.signedIn'))

      const target =
        challenge.redirect && challenge.redirect.startsWith('/')
          ? challenge.redirect
          : '/'
      navigate({ to: target, replace: true })
    } catch (error) {
      handleServerError(error)
      const { code } = extractApiError(error)
      // Challenge tokens are single-use on the server; return to password step
      // so the admin can cleanly initiate a fresh challenge.
      if (
        code === 'INVALID_CHALLENGE' ||
        code === 'INVALID_CHALLENGE_STAGE' ||
        code === 'INVALID_TWO_FACTOR_CODE' ||
        code === 'REPLAY_DETECTED'
      ) {
        auth.setPendingChallenge(null)
        navigate({ to: '/sign-in', replace: true })
      }
    } finally {
      setIsLoading(false)
    }
  }

  return (
    <Form {...form}>
      <form
        onSubmit={form.handleSubmit(onSubmit)}
        className={cn('grid gap-2', className)}
        {...props}
      >
        <FormField
          control={form.control}
          name='otp'
          render={({ field }) => (
            <FormItem>
              <FormLabel className='sr-only'>{t('auth.twoFactor')}</FormLabel>
              <FormControl>
                <InputOTP
                  maxLength={6}
                  inputMode='numeric'
                  autoComplete='one-time-code'
                  {...field}
                  containerClassName='justify-between sm:[&>[data-slot="input-otp-group"]>div]:w-12'
                >
                  <InputOTPGroup>
                    <InputOTPSlot index={0} />
                    <InputOTPSlot index={1} />
                  </InputOTPGroup>
                  <InputOTPSeparator />
                  <InputOTPGroup>
                    <InputOTPSlot index={2} />
                    <InputOTPSlot index={3} />
                  </InputOTPGroup>
                  <InputOTPSeparator />
                  <InputOTPGroup>
                    <InputOTPSlot index={4} />
                    <InputOTPSlot index={5} />
                  </InputOTPGroup>
                </InputOTP>
              </FormControl>
              <FormMessage />
            </FormItem>
          )}
        />
        <Button type='submit' className='mt-2' disabled={otp.length < 6 || isLoading}>
          {isLoading && <Loader2 className='animate-spin' />}
          {t('auth.verify')}
        </Button>
      </form>
    </Form>
  )
}
