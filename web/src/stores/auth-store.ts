import { create } from 'zustand'
import {
  type AdminDto,
  type ServerMode,
  type WorkspaceDto,
} from '@/lib/api'

export interface PendingTwoFactorChallenge {
  status: 'requires_2fa_enrollment' | 'requires_2fa_verification'
  challengeToken: string
  totpSecret?: string
  otpauthUri?: string
  hasTotp?: boolean
  hasPasskey?: boolean
  redirect?: string
}

interface AuthState {
  auth: {
    admin: AdminDto | null
    workspace: WorkspaceDto | null
    serverMode: ServerMode
    pendingChallenge: PendingTwoFactorChallenge | null
    setSession: (payload: {
      admin: AdminDto
      workspace?: WorkspaceDto | null
      serverMode?: ServerMode
    }) => void
    setPendingChallenge: (challenge: PendingTwoFactorChallenge | null) => void
    reset: () => void
  }
}

export const useAuthStore = create<AuthState>()((set) => ({
  auth: {
    admin: null,
    workspace: null,
    serverMode: 'self_hosted',
    pendingChallenge: null,
    setSession: ({ admin, workspace, serverMode }) =>
      set((state) => ({
        auth: {
          ...state.auth,
          admin,
          workspace: workspace !== undefined ? workspace : state.auth.workspace,
          serverMode: serverMode ?? state.auth.serverMode,
          pendingChallenge: null,
        },
      })),
    setPendingChallenge: (pendingChallenge) =>
      set((state) => ({
        auth: { ...state.auth, pendingChallenge },
      })),
    reset: () =>
      set((state) => ({
        auth: {
          ...state.auth,
          admin: null,
          workspace: null,
          pendingChallenge: null,
        },
      })),
  },
}))
