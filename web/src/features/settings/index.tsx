import { Outlet } from '@tanstack/react-router'
import { Palette, UserCog } from 'lucide-react'
import { useI18n } from '@/context/i18n-provider'
import { Separator } from '@/components/ui/separator'
import { ConsoleHeader } from '@/components/console-header'
import { Main } from '@/components/layout/main'
import { SidebarNav } from './components/sidebar-nav'

export function Settings() {
  const { t } = useI18n()

  const sidebarNavItems = [
    {
      title: t('nav.settings'),
      href: '/settings/appearance',
      icon: <Palette size={18} />,
    },
    {
      title: t('settings.account'),
      href: '/settings',
      icon: <UserCog size={18} />,
    },
  ]

  return (
    <>
      <ConsoleHeader />

      <Main fixed>
        <div className='space-y-0.5'>
          <h1 className='text-2xl font-bold tracking-tight md:text-3xl'>
            {t('settings.title')}
          </h1>
        </div>
        <Separator className='my-4 lg:my-6' />
        <div className='flex flex-1 flex-col space-y-2 overflow-hidden md:space-y-2 lg:flex-row lg:space-y-0 lg:space-x-12'>
          <aside className='top-0 lg:sticky lg:w-1/5'>
            <SidebarNav items={sidebarNavItems} />
          </aside>
          <div className='flex w-full overflow-y-hidden p-1'>
            <Outlet />
          </div>
        </div>
      </Main>
    </>
  )
}
