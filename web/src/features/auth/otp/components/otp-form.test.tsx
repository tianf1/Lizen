import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, type RenderResult } from 'vitest-browser-react'
import { type Locator, userEvent } from 'vitest/browser'
import { I18nProvider } from '@/context/i18n-provider'
import { useAuthStore } from '@/stores/auth-store'
import { OtpForm } from './otp-form'

const navigate = vi.fn()
const verify2faMock = vi.fn()

vi.mock('@/lib/api', () => ({
  authApi: {
    verify2fa: (...args: unknown[]) => verify2faMock(...args),
    enroll2fa: vi.fn(),
  },
  extractApiError: () => ({ message: 'failed' }),
}))

vi.mock('@tanstack/react-router', async (orig) => {
  const actual = await orig<typeof import('@tanstack/react-router')>()
  return { ...actual, useNavigate: () => navigate }
})

describe('OtpForm', () => {
  let screen: RenderResult
  let otpInput: Locator
  let verifyButton: Locator

  beforeEach(async () => {
    vi.clearAllMocks()
    window.localStorage.setItem('lizen-locale', 'en')
    useAuthStore.getState().auth.setPendingChallenge({
      status: 'requires_2fa_verification',
      challengeToken: 'ch-verify-1',
      hasTotp: true,
      hasPasskey: false,
      redirect: '/keys',
    })

    const queryClient = new QueryClient()
    screen = await render(
      <QueryClientProvider client={queryClient}>
        <I18nProvider>
          <OtpForm />
        </I18nProvider>
      </QueryClientProvider>
    )
    otpInput = screen.getByLabelText(/^Two-Factor Auth$/i)
    verifyButton = screen.getByRole('button', { name: /^Verify$/i })
  })

  it('disables Verify until 6 digits are entered and verifies 2FA', async () => {
    verify2faMock.mockResolvedValueOnce({
      admin: {
        id: 'adm-1',
        workspace_id: 'ws-1',
        email: 'admin@lizen.dev',
        role: 'owner',
        status: 'active',
        has_totp: true,
        has_passkey: false,
        created_at_ms: 1735000000000,
      },
    })

    await expect.element(verifyButton).toBeDisabled()
    await userEvent.fill(otpInput, '123456')
    await expect.element(verifyButton).toBeEnabled()
    await userEvent.click(verifyButton)

    await vi.waitFor(() =>
      expect(verify2faMock).toHaveBeenCalledWith('ch-verify-1', '123456')
    )
    await vi.waitFor(() =>
      expect(navigate).toHaveBeenCalledWith({ to: '/keys', replace: true })
    )
  })
})
