import { createFileRoute } from '@tanstack/react-router'
import { CloudPage } from '@/features/cloud'

export const Route = createFileRoute('/_authenticated/cloud/')({
  component: CloudPage,
})
