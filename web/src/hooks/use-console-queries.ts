import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import {
  checkGatewayHealth,
  type AuditQueryParams,
  type CreateProfileInput,
  type CreateScopedTokenRequest,
  type CreateVirtualKeyRequest,
  type CustomProviderManifestPayload,
  type McpServerSpec,
  type UpdateProfileInput,
  type UpsertSecretRequest,
} from "@/lib/api"
import { useAuth } from "@/lib/auth"

export const queryKeys = {
  health: ["gateway", "health"] as const,
  consoleContext: ["console", "context"] as const,
  customProviders: ["console", "custom-providers"] as const,
  profileDetail: (profile: string) => ["console", "profile", profile] as const,
  audit: (params: AuditQueryParams) => ["console", "audit", params] as const,
  auditRecent: (profile?: string) =>
    ["console", "audit", "recent", profile ?? "all"] as const,
  scopedTokens: ["console", "tokens"] as const,
  devices: (all: boolean) => ["console", "devices", all ? "all" : "mine"] as const,
  virtualKeys: (profile?: string) =>
    ["console", "virtual-keys", profile ?? "all"] as const,
}

export function useGatewayHealth() {
  return useQuery({
    queryKey: queryKeys.health,
    queryFn: ({ signal }) => checkGatewayHealth(signal),
    refetchInterval: 30_000,
    staleTime: 15_000,
    retry: false,
  })
}

export function useProfileDetailQuery(profile: string, enabled = true) {
  const { api } = useAuth()
  return useQuery({
    queryKey: queryKeys.profileDetail(profile),
    queryFn: ({ signal }) => api!.getProfileDetail(profile, signal),
    enabled: !!api && !!profile && enabled,
    staleTime: 10_000,
  })
}

export function useCreateProfileMutation() {
  const { api, refreshContext } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: CreateProfileInput) => api!.createProfile(payload),
    onSuccess: async (created) => {
      queryClient.setQueryData(queryKeys.profileDetail(created.name), created)
      await refreshContext()
    },
  })
}

export function useUpdateProfileMutation(profile: string) {
  const { api, refreshContext } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: UpdateProfileInput) =>
      api!.updateProfile(profile, payload),
    onSuccess: async (updated) => {
      queryClient.setQueryData(queryKeys.profileDetail(profile), updated)
      await refreshContext()
    },
  })
}

export function useDeleteProfileMutation() {
  const { api, refreshContext } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (profile: string) => api!.deleteProfile(profile),
    onSuccess: async (_, deletedName) => {
      queryClient.removeQueries({
        queryKey: queryKeys.profileDetail(deletedName),
      })
      await refreshContext()
    },
  })
}

export function useRecentAuditQuery(profile?: string) {
  const { api } = useAuth()
  return useQuery({
    queryKey: queryKeys.auditRecent(profile),
    queryFn: ({ signal }) =>
      api!.listAudit(profile ? { profile } : {}, signal),
    enabled: !!api && !!profile,
    staleTime: 10_000,
  })
}

export function useAuditPageQuery(
  params: AuditQueryParams,
  options?: { autoRefresh?: boolean; enabled?: boolean }
) {
  const { api } = useAuth()
  return useQuery({
    queryKey: queryKeys.audit(params),
    queryFn: ({ signal }) => api!.listAudit(params, signal),
    enabled: !!api && (options?.enabled ?? true),
    refetchInterval: options?.autoRefresh ? 10_000 : false,
  })
}

export function useUpsertSecretMutation() {
  const { api, refreshContext } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: UpsertSecretRequest) => api!.upsertSecret(payload),
    onSuccess: async () => {
      await refreshContext()
      await queryClient.invalidateQueries({ queryKey: ["console", "profile"] })
    },
  })
}

export function useVirtualKeysQuery(profile?: string, enabled = true) {
  const { api } = useAuth()
  return useQuery({
    queryKey: queryKeys.virtualKeys(profile),
    queryFn: ({ signal }) => api!.listVirtualKeys(profile, signal),
    enabled: !!api && enabled,
    staleTime: 10_000,
  })
}

export function useCreateVirtualKeyMutation() {
  const { api } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: CreateVirtualKeyRequest) =>
      api!.createVirtualKey(payload),
    onSuccess: async () => {
      await queryClient.invalidateQueries({
        queryKey: ["console", "virtual-keys"],
      })
    },
  })
}

export function useRevokeVirtualKeyMutation() {
  const { api } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api!.revokeVirtualKey(id),
    onSuccess: async () => {
      await queryClient.invalidateQueries({
        queryKey: ["console", "virtual-keys"],
      })
    },
  })
}

export function useScopedTokensQuery(enabled = true) {
  const { api } = useAuth()
  return useQuery({
    queryKey: queryKeys.scopedTokens,
    queryFn: ({ signal }) => api!.listScopedTokens(signal),
    enabled: !!api && enabled,
    staleTime: 10_000,
  })
}

export function useCreateScopedTokenMutation() {
  const { api } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: CreateScopedTokenRequest) =>
      api!.createScopedToken(payload),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: queryKeys.scopedTokens })
    },
  })
}

export function useRevokeScopedTokenMutation() {
  const { api } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api!.revokeScopedToken(id),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: queryKeys.scopedTokens })
    },
  })
}

export function useRevokeSessionMutation() {
  const { api } = useAuth()
  return useMutation({
    mutationFn: (sessionId: string) => api!.revokeSession(sessionId),
  })
}

export function useCustomProvidersQuery(enabled = true) {
  const { api } = useAuth()
  return useQuery({
    queryKey: queryKeys.customProviders,
    queryFn: ({ signal }) => api!.listCustomProviders(signal),
    enabled: !!api && enabled,
    staleTime: 10_000,
  })
}

export function useValidateCustomProviderMutation() {
  const { api } = useAuth()
  return useMutation({
    mutationFn: (payload: CustomProviderManifestPayload) =>
      api!.validateCustomProvider(payload),
  })
}

export function useCreateCustomProviderMutation() {
  const { api, refreshContext } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: CustomProviderManifestPayload) =>
      api!.createCustomProvider(payload),
    onSuccess: async () => {
      await refreshContext()
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.consoleContext }),
        queryClient.invalidateQueries({ queryKey: queryKeys.customProviders }),
      ])
    },
  })
}

export function useUpdateCustomProviderMutation() {
  const { api, refreshContext } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({
      id,
      manifest_toml,
    }: {
      id: string
      manifest_toml: string
    }) => api!.updateCustomProvider(id, { manifest_toml }),
    onSuccess: async () => {
      await refreshContext()
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.consoleContext }),
        queryClient.invalidateQueries({ queryKey: queryKeys.customProviders }),
        queryClient.invalidateQueries({ queryKey: ["console", "profile"] }),
      ])
    },
  })
}

export function useDeleteCustomProviderMutation() {
  const { api, refreshContext } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api!.deleteCustomProvider(id),
    onSuccess: async () => {
      await refreshContext()
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.consoleContext }),
        queryClient.invalidateQueries({ queryKey: queryKeys.customProviders }),
      ])
    },
  })
}

export function useCreateMcpServerMutation(profile: string) {
  const { api, refreshContext } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: McpServerSpec) =>
      api!.createMcpServer(profile, payload),
    onSuccess: async () => {
      await refreshContext()
      await queryClient.invalidateQueries({
        queryKey: queryKeys.profileDetail(profile),
      })
    },
  })
}

export function useUpdateMcpServerMutation(profile: string) {
  const { api, refreshContext } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ id, spec }: { id: string; spec: McpServerSpec }) =>
      api!.updateMcpServer(profile, id, spec),
    onSuccess: async () => {
      await refreshContext()
      await queryClient.invalidateQueries({
        queryKey: queryKeys.profileDetail(profile),
      })
    },
  })
}

export function useDeleteMcpServerMutation(profile: string) {
  const { api, refreshContext } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api!.deleteMcpServer(profile, id),
    onSuccess: async () => {
      await refreshContext()
      await queryClient.invalidateQueries({
        queryKey: queryKeys.profileDetail(profile),
      })
    },
  })
}

export function useDevicesQuery(all: boolean) {
  const { api } = useAuth()
  return useQuery({
    queryKey: queryKeys.devices(all),
    queryFn: ({ signal }) => api!.listDevices(all, signal),
    enabled: !!api,
    staleTime: 10_000,
  })
}

export function useRevokeDeviceMutation() {
  const { api } = useAuth()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api!.revokeDevice(id),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["console", "devices"] })
    },
  })
}
