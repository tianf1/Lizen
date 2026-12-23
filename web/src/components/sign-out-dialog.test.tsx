import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render } from 'vitest-browser-react'
import { userEvent } from 'vitest/browser'
import { I18nProvider } from '@/context/i18n-provider'
import { SignOutDialog } from './sign-out-dialog'

const navigate = vi.fn()
const reset = vi.fn()
const logoutMock = vi.fn(() => Promise.resolve())

const MOCK_HREF = '/apps'

vi.mock('@/lib/api', () => ({
  authApi: {
    logout: () => logoutMock(),
  },
}))

vi.mock('@/stores/auth-store', () => ({
  useAuthStore: () => ({
    auth: { reset },
  }),
}))

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@tanstack/react-router')>()
  return {
    ...actual,
    useNavigate: () => navigate,
    useLocation: () => ({ href: MOCK_HREF }),
  }
})

describe('SignOutDialog', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    window.localStorage.setItem('lizen-locale', 'en')
  })

  it('calls logout, resets auth, and navigates to sign-in', async () => {
    const queryClient = new QueryClient()
    const { getByRole } = await render(
      <QueryClientProvider client={queryClient}>
        <I18nProvider>
          <SignOutDialog open onOpenChange={vi.fn()} />
        </I18nProvider>
      </QueryClientProvider>
    )

    await userEvent.click(getByRole('button', { name: /^Sign out$/i }))

    await vi.waitFor(() => expect(logoutMock).toHaveBeenCalledOnce())
    expect(reset).toHaveBeenCalledOnce()
    expect(navigate).toHaveBeenCalledWith({
      to: '/sign-in',
      search: { redirect: MOCK_HREF },
      replace: true,
    })
  })

  it('does not call logout when Cancel is clicked', async () => {
    const queryClient = new QueryClient()
    const { getByRole } = await render(
      <QueryClientProvider client={queryClient}>
        <I18nProvider>
          <SignOutDialog open onOpenChange={vi.fn()} />
        </I18nProvider>
      </QueryClientProvider>
    )

    await userEvent.click(getByRole('button', { name: /^Cancel$/i }))

    expect(logoutMock).not.toHaveBeenCalled()
    expect(reset).not.toHaveBeenCalled()
    expect(navigate).not.toHaveBeenCalled()
  })
})
