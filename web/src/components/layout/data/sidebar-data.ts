import {
  Activity,
  Cloud,
  FileClock,
  KeyRound,
  LayoutDashboard,
  Package,
  Palette,
  ShieldBan,
  Users,
} from 'lucide-react'
import { type MessageKey } from '@/context/i18n-provider'
import { type NavGroup } from '../types'

export function getNavGroups(t: (key: MessageKey) => string): NavGroup[] {
  return [
    {
      title: t('nav.general'),
      items: [
        {
          title: t('nav.overview'),
          url: '/',
          icon: LayoutDashboard,
        },
        {
          title: t('nav.apps'),
          url: '/apps',
          icon: Package,
        },
        {
          title: t('nav.keys'),
          url: '/keys',
          icon: KeyRound,
        },
        {
          title: t('nav.subjects'),
          url: '/users',
          icon: Users,
        },
        {
          title: t('nav.sessions'),
          url: '/sessions',
          icon: Activity,
        },
        {
          title: t('nav.cloud'),
          url: '/cloud',
          icon: Cloud,
        },
      ],
    },
    {
      title: t('nav.security'),
      items: [
        {
          title: t('nav.blacklist'),
          url: '/blacklist',
          icon: ShieldBan,
        },
        {
          title: t('nav.audit'),
          url: '/audit',
          icon: FileClock,
        },
      ],
    },
    {
      title: t('nav.system'),
      items: [
        {
          title: t('nav.settings'),
          url: '/settings/appearance',
          icon: Palette,
        },
      ],
    },
  ]
}
