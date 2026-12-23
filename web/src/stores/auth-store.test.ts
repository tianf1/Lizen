import { beforeEach, describe, expect, it, vi } from 'vitest'

async function importAuthStore() {
  const { useAuthStore } = await import('./auth-store')
  return useAuthStore
}

const sampleAdmin = {
  id: '01950000-0000-7000-8000-000000000001',
  workspace_id: '01950000-0000-7000-8000-000000000002',
  email: 'admin@lizen.dev',
  role: 'owner' as const,
  status: 'active' as const,
  has_totp: true,
  has_passkey: false,
  created_at_ms: 1735000000000,
}

const sampleWorkspace = {
  id: '01950000-0000-7000-8000-000000000002',
  name: 'Default',
  slug: 'default',
  plan_tier: 'self_hosted' as const,
  quota_json: '{}',
  status: 'active' as const,
  created_at_ms: 1735000000000,
}

describe('useAuthStore', () => {
  beforeEach(() => {
    vi.resetModules()
  })

  it('starts unauthenticated with no pending 2FA challenge', async () => {
    const useAuthStore = await importAuthStore()

    expect(useAuthStore.getState().auth.admin).toBeNull()
    expect(useAuthStore.getState().auth.workspace).toBeNull()
    expect(useAuthStore.getState().auth.pendingChallenge).toBeNull()
  })

  it('stores admin session in memory and clears pending challenge', async () => {
    const useAuthStore = await importAuthStore()

    useAuthStore.getState().auth.setPendingChallenge({
      status: 'requires_2fa_verification',
      challengeToken: 'tok-123',
      hasTotp: true,
      hasPasskey: false,
    })
    useAuthStore.getState().auth.setSession({
      admin: sampleAdmin,
      workspace: sampleWorkspace,
      serverMode: 'self_hosted',
    })

    expect(useAuthStore.getState().auth.admin).toEqual(sampleAdmin)
    expect(useAuthStore.getState().auth.workspace).toEqual(sampleWorkspace)
    expect(useAuthStore.getState().auth.pendingChallenge).toBeNull()
  })

  it('resets session and challenge cleanly', async () => {
    const useAuthStore = await importAuthStore()

    useAuthStore.getState().auth.setSession({
      admin: sampleAdmin,
      workspace: sampleWorkspace,
    })
    useAuthStore.getState().auth.reset()

    expect(useAuthStore.getState().auth.admin).toBeNull()
    expect(useAuthStore.getState().auth.workspace).toBeNull()
    expect(useAuthStore.getState().auth.pendingChallenge).toBeNull()
  })
})
