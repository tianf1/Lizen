import { createFileRoute, redirect } from '@tanstack/react-router'
import { authApi } from '@/lib/api'
import { useAuthStore } from '@/stores/auth-store'
import { AuthenticatedLayout } from '@/components/layout/authenticated-layout'

export const Route = createFileRoute('/_authenticated')({
  beforeLoad: async ({ context, location }) => {
    try {
      const me = await context.queryClient.ensureQueryData({
        queryKey: ['admin', 'me'],
        queryFn: () => authApi.me(),
        staleTime: 60_000,
      })
      useAuthStore.getState().auth.setSession({
        admin: me.admin,
        workspace: me.workspace,
        serverMode: me.server_mode,
      })
    } catch {
      useAuthStore.getState().auth.reset()
      throw redirect({
        to: '/sign-in',
        search: { redirect: location.href },
      })
    }
  },
  component: AuthenticatedLayout,
})
