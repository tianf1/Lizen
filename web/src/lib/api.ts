import axios, { AxiosError } from 'axios'

export const api = axios.create({
  baseURL: '',
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json',
  },
})

export interface ApiErrorPayload {
  error?: {
    code?: string
    message?: string
  }
}

export function extractApiError(error: unknown): {
  status?: number
  code?: string
  message?: string
} {
  if (error instanceof AxiosError) {
    const data = error.response?.data as ApiErrorPayload | undefined
    return {
      status: error.response?.status,
      code: data?.error?.code,
      message: data?.error?.message,
    }
  }
  if (error instanceof Error) {
    return { message: error.message }
  }
  return {}
}

// ---------------------------------------------------------------------------
// DTOs aligned with docs/tasks/T05-report.md §3
// ---------------------------------------------------------------------------

export type ServerMode = 'self_hosted' | 'platform'
export type RecordStatus = 'active' | 'paused' | 'suspended'
export type AuthMode = 'license_key' | 'account' | 'hybrid' | 'offline_lease'
export type TransportMode = 'http_heartbeat' | 'websocket' | 'hybrid'
export type ConcurrencyPolicy = 'reject_new' | 'evict_oldest'
export type EntitlementKind =
  | 'duration'
  | 'permanent'
  | 'usage_count'
  | 'subscription'
export type LicenseKeyStatus = 'unused' | 'redeemed' | 'frozen' | 'revoked'
export type SubjectType = 'anonymous_key' | 'registered_user'
export type SubjectStatus = 'active' | 'frozen' | 'banned'
export type EntitlementStatus = 'active' | 'frozen' | 'revoked' | 'expired'
export type SessionState = 'online' | 'kicked' | 'expired'
export type DeviceStatus = 'active' | 'unbound' | 'blacklisted'
export type BlacklistTargetType = 'ip' | 'cidr' | 'hwid_factor' | 'subject'

export type HwidMatchMode =
  | 'strict'
  | { mode: 'strict' }
  | { mode: 'fuzzy'; threshold_pct: number }

export function parseHwidMode(mode: HwidMatchMode): {
  kind: 'strict' | 'fuzzy'
  thresholdPct: number
} {
  if (typeof mode === 'string') {
    return { kind: 'strict', thresholdPct: 70 }
  }
  if (mode.mode === 'fuzzy') {
    return { kind: 'fuzzy', thresholdPct: mode.threshold_pct }
  }
  return { kind: 'strict', thresholdPct: 70 }
}

export interface AdminDto {
  id: string
  workspace_id: string | null
  email: string
  role: 'platform_admin' | 'owner' | 'developer' | 'agent'
  status: RecordStatus
  has_totp: boolean
  has_passkey: boolean
  created_at_ms: number
}

export interface WorkspaceDto {
  id: string
  slug: string
  name: string
  plan_tier: 'self_hosted' | 'free' | 'pro' | 'enterprise'
  quota_json: string
  status: RecordStatus
  created_at_ms: number
}

export interface AuthMeResponse {
  admin: AdminDto
  workspace: WorkspaceDto | null
  server_mode: ServerMode
}

export type LoginResponse =
  | {
      status: 'requires_2fa_enrollment'
      challenge_token: string
      totp_secret: string
      otpauth_uri: string
    }
  | {
      status: 'requires_2fa_verification'
      challenge_token: string
      has_totp: boolean
      has_passkey: boolean
    }

export interface AuthSessionResponse {
  admin: AdminDto
  session_token: string
}

export interface OverviewCounts {
  total_apps: number
  active_apps: number
  total_subjects: number
  unused_keys: number
  redeemed_keys: number
  online_sessions: number
}

export interface AuditLogDto {
  id: string
  workspace_id: string
  app_id: string | null
  actor_type: 'admin' | 'agent' | 'client' | 'system'
  actor_id: string | null
  event_type: string
  ip: string | null
  region: string | null
  detail_json: string | null
  created_at_ms: number
}

export interface OverviewResponse {
  counts: OverviewCounts
  recent_audit_logs: AuditLogDto[]
}

export interface ApplicationDto {
  id: string
  workspace_id: string
  name: string
  slug: string
  status: RecordStatus
  auth_mode: AuthMode
  heartbeat_mode: TransportMode
  heartbeat_interval_sec: number
  hwid_match_mode: HwidMatchMode
  hwid_fuzzy_threshold: number
  concurrency_policy: ConcurrencyPolicy
  unbind_max_count: number
  unbind_deduct_sec: number
  offline_lease_max_sec: number
  sign_pub_key: string
  kex_pub_key: string
  latest_version: string | null
  min_supported_version: string | null
  download_url: string | null
  announcement_md: string | null
  created_at_ms: number
  updated_at_ms: number
}

export interface CreateAppPayload {
  name: string
  slug: string
  auth_mode?: AuthMode
  heartbeat_mode?: TransportMode
  heartbeat_interval_sec?: number
  hwid_match_mode?: HwidMatchMode
  hwid_fuzzy_threshold?: number
  concurrency_policy?: ConcurrencyPolicy
  unbind_max_count?: number
  unbind_deduct_sec?: number
  offline_lease_max_sec?: number
  latest_version?: string | null
  min_supported_version?: string | null
  download_url?: string | null
  announcement_md?: string | null
}

export interface UpdateAppPolicyPayload {
  auth_mode?: AuthMode
  heartbeat_mode?: TransportMode
  heartbeat_interval_sec?: number
  hwid_match_mode?: HwidMatchMode
  hwid_fuzzy_threshold?: number
  concurrency_policy?: ConcurrencyPolicy
  unbind_max_count?: number
  unbind_deduct_sec?: number
  offline_lease_max_sec?: number
  latest_version?: string | null
  min_supported_version?: string | null
  download_url?: string | null
  announcement_md?: string | null
}

export interface LicenseKeyDto {
  id: string
  workspace_id: string
  app_id: string
  key_prefix: string
  batch_id: string
  kind: EntitlementKind
  grant_duration_sec: number
  grant_uses: number
  plan_code: string
  max_devices: number
  max_concurrent: number
  agent_id: string | null
  status: LicenseKeyStatus
  redeemed_by_subject_id: string | null
  redeemed_at_ms: number | null
  created_at_ms: number
}

export interface MintBatchPayload {
  prefix: string
  quantity: number
  kind: EntitlementKind
  grant_duration_sec: number
  grant_uses: number
  plan_code: string
  max_devices: number
  max_concurrent: number
}

export interface MintBatchResponse {
  batch_id: string
  keys: LicenseKeyDto[]
  plaintext_keys: string[]
}

export interface EntitlementDto {
  id: string
  workspace_id: string
  app_id: string
  subject_id: string
  plan_code: string
  kind: EntitlementKind
  expires_at_ms: number | null
  remaining_uses: number
  max_devices: number
  max_concurrent: number
  unbind_used_count: number
  status: EntitlementStatus
  custom_meta_json: string | null
  created_at_ms: number
  updated_at_ms: number
}

export interface SubjectDto {
  id: string
  workspace_id: string
  app_id: string
  subject_type: SubjectType
  username: string | null
  email: string | null
  status: SubjectStatus
  ban_reason: string | null
  created_at_ms: number
  last_login_at_ms: number | null
  entitlements: EntitlementDto[]
}

export interface ActiveSessionDto {
  id: string
  workspace_id: string
  app_id: string
  entitlement_id: string
  device_id: string
  transport: TransportMode
  rotation_seq: number
  client_ip: string | null
  client_version: string | null
  region_code: string | null
  state: SessionState
  last_heartbeat_at_ms: number
  expires_at_ms: number
}

export interface DeviceBindingDto {
  id: string
  workspace_id: string
  app_id: string
  entitlement_id: string
  factor_hashes: Record<string, string>
  device_label: string | null
  status: DeviceStatus
  first_seen_at_ms: number
  last_seen_at_ms: number
  last_ip: string | null
}

export interface BlacklistEntryDto {
  id: string
  workspace_id: string
  app_id: string | null
  target_type: BlacklistTargetType
  target_value: string
  reason: string | null
  expires_at_ms: number | null
  created_at_ms: number
}

export interface RemoteVarDto {
  id: string
  workspace_id: string
  app_id: string
  var_key: string
  is_secret: boolean
  value: string | null
  has_value: boolean
  require_auth: boolean
  server_only: boolean
  description: string | null
  created_at_ms: number
  updated_at_ms: number
}

export interface UpsertRemoteVarPayload {
  value: string
  is_secret: boolean
  require_auth: boolean
  server_only: boolean
  description: string | null
}

export interface CloudFunctionSummaryDto {
  id: string
  app_id: string
  name: string
  description: string | null
  memory_limit_mb: number
  timeout_ms: number
  enabled: boolean
  version: number
  updated_at_ms: number
}

export interface CloudFunctionDto {
  id: string
  workspace_id: string
  app_id: string
  name: string
  description: string | null
  code_js: string
  memory_limit_mb: number
  timeout_ms: number
  enabled: boolean
  version: number
  created_at_ms: number
  updated_at_ms: number
}

export interface CreateCloudFunctionPayload {
  name: string
  description: string | null
  code_js: string
  memory_limit_mb: number
  timeout_ms: number
  enabled: boolean
}

export interface UpdateCloudFunctionPayload {
  code_js?: string
  description?: string
  memory_limit_mb?: number
  timeout_ms?: number
  enabled?: boolean
}

export interface CloudFunctionRevisionDto {
  id: string
  workspace_id: string
  app_id: string
  function_id: string
  version: number
  code_js: string
  memory_limit_mb: number
  timeout_ms: number
  created_by_admin_id: string | null
  created_at_ms: number
}

export interface TestCloudFunctionPayload {
  args?: unknown
  code_override?: string
  dry_run_kv?: boolean
}

export interface TestCloudFunctionResult {
  result: unknown
  logs: string[]
  duration_ms: number
  kv_ops: number
}

export interface CloudKvEntryDto {
  workspace_id: string
  app_id: string
  kv_key: string
  kv_value_json: string
  expires_at_ms: number | null
  updated_at_ms: number
}

export interface CloudKvListResponse {
  entries: CloudKvEntryDto[]
  count: number
  max_keys: number
}

// ---------------------------------------------------------------------------
// API Methods
// ---------------------------------------------------------------------------

export const authApi = {
  async login(email: string, password: string): Promise<LoginResponse> {
    const { data } = await api.post<LoginResponse>('/api/v1/admin/auth/login', {
      email,
      password,
    })
    return data
  },
  async enroll2fa(
    challenge_token: string,
    totp_secret: string,
    code: string
  ): Promise<AuthSessionResponse> {
    const { data } = await api.post<AuthSessionResponse>(
      '/api/v1/admin/auth/2fa/enroll',
      { challenge_token, totp_secret, code }
    )
    return data
  },
  async verify2fa(
    challenge_token: string,
    code: string
  ): Promise<AuthSessionResponse> {
    const { data } = await api.post<AuthSessionResponse>(
      '/api/v1/admin/auth/2fa/verify',
      { challenge_token, code }
    )
    return data
  },
  async logout(): Promise<{ logged_out: boolean }> {
    const { data } = await api.post<{ logged_out: boolean }>(
      '/api/v1/admin/auth/logout'
    )
    return data
  },
  async me(): Promise<AuthMeResponse> {
    const { data } = await api.get<AuthMeResponse>('/api/v1/admin/auth/me')
    return data
  },
}

export const adminApi = {
  async overview(): Promise<OverviewResponse> {
    const { data } = await api.get<OverviewResponse>('/api/v1/admin/overview')
    return data
  },
  async listApps(): Promise<ApplicationDto[]> {
    const { data } = await api.get<{ apps: ApplicationDto[] }>(
      '/api/v1/admin/apps'
    )
    return data.apps
  },
  async createApp(payload: CreateAppPayload): Promise<ApplicationDto> {
    const { data } = await api.post<{ app: ApplicationDto }>(
      '/api/v1/admin/apps',
      payload
    )
    return data.app
  },
  async getApp(
    appId: string
  ): Promise<{ app: ApplicationDto; online_sessions: number }> {
    const { data } = await api.get<{
      app: ApplicationDto
      online_sessions: number
    }>(`/api/v1/admin/apps/${appId}`)
    return data
  },
  async updateAppPolicy(
    appId: string,
    payload: UpdateAppPolicyPayload
  ): Promise<ApplicationDto> {
    const { data } = await api.patch<{ app: ApplicationDto }>(
      `/api/v1/admin/apps/${appId}/policy`,
      payload
    )
    return data.app
  },
  async listKeys(
    appId: string,
    params: {
      batch_id?: string
      status?: LicenseKeyStatus
      limit?: number
      offset?: number
    } = {}
  ): Promise<{ keys: LicenseKeyDto[]; limit: number; offset: number }> {
    const { data } = await api.get<{
      keys: LicenseKeyDto[]
      limit: number
      offset: number
    }>(`/api/v1/admin/apps/${appId}/keys`, { params })
    return data
  },
  async mintKeysBatch(
    appId: string,
    payload: MintBatchPayload
  ): Promise<MintBatchResponse> {
    const { data } = await api.post<MintBatchResponse>(
      `/api/v1/admin/apps/${appId}/keys/batch`,
      payload
    )
    return data
  },
  async updateKeyStatus(
    appId: string,
    keyId: string,
    status: LicenseKeyStatus,
    revoke_entitlement: boolean
  ): Promise<LicenseKeyDto> {
    const { data } = await api.patch<{ key: LicenseKeyDto }>(
      `/api/v1/admin/apps/${appId}/keys/${keyId}/status`,
      { status, revoke_entitlement }
    )
    return data.key
  },
  async listSubjects(
    appId: string,
    params: { limit?: number; offset?: number } = {}
  ): Promise<{ subjects: SubjectDto[]; limit: number; offset: number }> {
    const { data } = await api.get<{
      subjects: SubjectDto[]
      limit: number
      offset: number
    }>(`/api/v1/admin/apps/${appId}/subjects`, { params })
    return data
  },
  async updateSubjectStatus(
    appId: string,
    subjectId: string,
    payload: {
      status: SubjectStatus
      ban_reason: string | null
      kick_sessions: boolean
    }
  ): Promise<SubjectDto> {
    const { data } = await api.patch<{ subject: SubjectDto }>(
      `/api/v1/admin/apps/${appId}/subjects/${subjectId}/status`,
      payload
    )
    return data.subject
  },
  async listDevices(
    appId: string,
    entitlementId: string
  ): Promise<DeviceBindingDto[]> {
    const { data } = await api.get<{ devices: DeviceBindingDto[] }>(
      `/api/v1/admin/apps/${appId}/entitlements/${entitlementId}/devices`
    )
    return data.devices
  },
  async unbindDevice(
    appId: string,
    deviceId: string
  ): Promise<DeviceBindingDto> {
    const { data } = await api.post<{ device: DeviceBindingDto }>(
      `/api/v1/admin/apps/${appId}/devices/${deviceId}/unbind`
    )
    return data.device
  },
  async issueOfflineLease(
    appId: string,
    entitlementId: string,
    payload: {
      hwid_factors: Record<string, string>
      duration_sec: number | null
      allow_perpetual: boolean
      features: string[]
    }
  ): Promise<{ lease: string }> {
    const { data } = await api.post<{ lease: string }>(
      `/api/v1/admin/apps/${appId}/entitlements/${entitlementId}/offline-lease`,
      payload
    )
    return data
  },
  async listSessions(appId: string): Promise<ActiveSessionDto[]> {
    const { data } = await api.get<{ sessions: ActiveSessionDto[] }>(
      `/api/v1/admin/apps/${appId}/sessions`
    )
    return data.sessions
  },
  async kickSession(
    appId: string,
    sessionId: string
  ): Promise<{ kicked: boolean; session_id: string }> {
    const { data } = await api.post<{ kicked: boolean; session_id: string }>(
      `/api/v1/admin/apps/${appId}/sessions/${sessionId}/kick`
    )
    return data
  },
  async listBlacklist(params: {
    app_id?: string
    include_global?: boolean
  } = {}): Promise<BlacklistEntryDto[]> {
    const { data } = await api.get<{ entries: BlacklistEntryDto[] }>(
      '/api/v1/admin/blacklist',
      { params }
    )
    return data.entries
  },
  async addBlacklist(payload: {
    app_id: string | null
    target_type: BlacklistTargetType
    target_value: string
    reason: string | null
    expires_at_ms: number | null
  }): Promise<BlacklistEntryDto> {
    const { data } = await api.post<{ entry: BlacklistEntryDto }>(
      '/api/v1/admin/blacklist',
      payload
    )
    return data.entry
  },
  async removeBlacklist(
    entryId: string
  ): Promise<{ removed: boolean; entry_id: string }> {
    const { data } = await api.delete<{ removed: boolean; entry_id: string }>(
      `/api/v1/admin/blacklist/${entryId}`
    )
    return data
  },
  async listAuditLogs(
    params: { app_id?: string; limit?: number; offset?: number } = {}
  ): Promise<{ audit_logs: AuditLogDto[]; limit: number; offset: number }> {
    const { data } = await api.get<{
      audit_logs: AuditLogDto[]
      limit: number
      offset: number
    }>('/api/v1/admin/audit-logs', { params })
    return data
  },
  async listRemoteVars(appId: string): Promise<RemoteVarDto[]> {
    const { data } = await api.get<{ vars: RemoteVarDto[] }>(
      `/api/v1/admin/apps/${appId}/vars`
    )
    return data.vars
  },
  async upsertRemoteVar(
    appId: string,
    varKey: string,
    payload: UpsertRemoteVarPayload
  ): Promise<RemoteVarDto> {
    const { data } = await api.put<{ var: RemoteVarDto }>(
      `/api/v1/admin/apps/${appId}/vars/${encodeURIComponent(varKey)}`,
      payload
    )
    return data.var
  },
  async deleteRemoteVar(
    appId: string,
    varKey: string
  ): Promise<{ deleted: boolean }> {
    const { data } = await api.delete<{ deleted: boolean }>(
      `/api/v1/admin/apps/${appId}/vars/${encodeURIComponent(varKey)}`
    )
    return data
  },
  async listCloudFunctions(appId: string): Promise<CloudFunctionSummaryDto[]> {
    const { data } = await api.get<{ functions: CloudFunctionSummaryDto[] }>(
      `/api/v1/admin/apps/${appId}/functions`
    )
    return data.functions
  },
  async getCloudFunction(
    appId: string,
    functionId: string
  ): Promise<CloudFunctionDto> {
    const { data } = await api.get<{ function: CloudFunctionDto }>(
      `/api/v1/admin/apps/${appId}/functions/${functionId}`
    )
    return data.function
  },
  async createCloudFunction(
    appId: string,
    payload: CreateCloudFunctionPayload
  ): Promise<CloudFunctionDto> {
    const { data } = await api.post<{ function: CloudFunctionDto }>(
      `/api/v1/admin/apps/${appId}/functions`,
      payload
    )
    return data.function
  },
  async updateCloudFunction(
    appId: string,
    functionId: string,
    payload: UpdateCloudFunctionPayload
  ): Promise<CloudFunctionDto> {
    const { data } = await api.patch<{ function: CloudFunctionDto }>(
      `/api/v1/admin/apps/${appId}/functions/${functionId}`,
      payload
    )
    return data.function
  },
  async deleteCloudFunction(
    appId: string,
    functionId: string
  ): Promise<{ deleted: boolean }> {
    const { data } = await api.delete<{ deleted: boolean }>(
      `/api/v1/admin/apps/${appId}/functions/${functionId}`
    )
    return data
  },
  async listCloudFunctionRevisions(
    appId: string,
    functionId: string
  ): Promise<CloudFunctionRevisionDto[]> {
    const { data } = await api.get<{ revisions: CloudFunctionRevisionDto[] }>(
      `/api/v1/admin/apps/${appId}/functions/${functionId}/revisions`
    )
    return data.revisions
  },
  async rollbackCloudFunction(
    appId: string,
    functionId: string,
    version: number
  ): Promise<CloudFunctionDto> {
    const { data } = await api.post<{ function: CloudFunctionDto }>(
      `/api/v1/admin/apps/${appId}/functions/${functionId}/rollback`,
      { version }
    )
    return data.function
  },
  async testCloudFunction(
    appId: string,
    functionId: string,
    payload: TestCloudFunctionPayload
  ): Promise<TestCloudFunctionResult> {
    const { data } = await api.post<TestCloudFunctionResult>(
      `/api/v1/admin/apps/${appId}/functions/${functionId}/test`,
      payload
    )
    return data
  },
  async listCloudKv(appId: string): Promise<CloudKvListResponse> {
    const { data } = await api.get<CloudKvListResponse>(
      `/api/v1/admin/apps/${appId}/kv`
    )
    return data
  },
  async deleteCloudKv(
    appId: string,
    kvKey: string
  ): Promise<{ deleted: boolean }> {
    const { data } = await api.delete<{ deleted: boolean }>(
      `/api/v1/admin/apps/${appId}/kv/${encodeURIComponent(kvKey)}`
    )
    return data
  },
}
