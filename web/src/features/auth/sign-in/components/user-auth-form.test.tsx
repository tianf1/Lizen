import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, type RenderResult } from 'vitest-browser-react'
import { type Locator, userEvent } from 'vitest/browser'
import { I18nProvider } from '@/context/i18n-provider'
import { UserAuthForm } from './user-auth-form'

const navigate = vi.fn()
const setPendingChallengeMock = vi.fn()
const loginMock = vi.fn()

vi.mock('@/lib/api', () => ({
  authApi: {
    login: (...args: unknown[]) => loginMock(...args),
  },
  extractApiError: () => ({ message: 'failed' }),
}))

vi.mock('@/stores/auth-store', () => ({
  useAuthStore: () => ({
    auth: {
      setPendingChallenge: setPendingChallengeMock,
    },
  }),
}))

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@tanstack/react-router')>()
  return {
    ...actual,
    useNavigate: () => navigate,
  }
})

describe('UserAuthForm', () => {
  let screen: RenderResult
  let emailInput: Locator
  let passwordInput: Locator
  let signInButton: Locator

  beforeEach(async () => {
    vi.clearAllMocks()
    window.localStorage.setItem('lizen-locale', 'en')
    screen = await render(
      <I18nProvider>
        <UserAuthForm redirectTo='/apps' />
      </I18nProvider>
    )
    emailInput = screen.getByRole('textbox', { name: /^Email$/i })
    passwordInput = screen.getByLabelText(/^Password$/i)
    signInButton = screen.getByRole('button', { name: /^Sign in$/i })
  })

  it('stores 2FA enrollment challenge and navigates to /otp', async () => {
    loginMock.mockResolvedValueOnce({
      status: 'requires_2fa_enrollment',
      challenge_token: 'ch-1',
      totp_secret: 'JBSWY3DPEHPK3PXP',
      otpauth_uri: 'otpauth://totp/Lizen:admin@lizen.dev?secret=JBSWY3DPEHPK3PXP',
    })

    await userEvent.fill(emailInput, 'admin@lizen.dev')
    await userEvent.fill(passwordInput, 'AdminPass!234')
    await userEvent.click(signInButton)

    await vi.waitFor(() =>
      expect(setPendingChallengeMock).toHaveBeenCalledWith({
        status: 'requires_2fa_enrollment',
        challengeToken: 'ch-1',
        totpSecret: 'JBSWY3DPEHPK3PXP',
        otpauthUri:
          'otpauth://totp/Lizen:admin@lizen.dev?secret=JBSWY3DPEHPK3PXP',
        redirect: '/apps',
      })
    )
    expect(navigate).toHaveBeenCalledWith({ to: '/otp', replace: true })
  })
})
