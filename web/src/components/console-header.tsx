import { Header } from '@/components/layout/header'
import { LanguageSwitch } from '@/components/language-switch'
import { ProfileDropdown } from '@/components/profile-dropdown'
import { Search } from '@/components/search'
import { ThemeSwitch } from '@/components/theme-switch'

export function ConsoleHeader({ fixed = true }: { fixed?: boolean }) {
  return (
    <Header fixed={fixed}>
      <Search className='me-auto' />
      <LanguageSwitch />
      <ThemeSwitch />
      <ProfileDropdown />
    </Header>
  )
}
