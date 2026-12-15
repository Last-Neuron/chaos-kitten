import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { useApi } from "./apiContext";
import type { ScanListParams, ScanRequest, SpecPreviewRequest } from "./types";
import { isTerminalStatus } from "./types";

export const queryKeys = {
  info: ["info"] as const,
  defaults: ["config-defaults"] as const,
  scans: (params: ScanListParams) => ["scans", params] as const,
  allScans: ["scans"] as const,
  scan: (id: string) => ["scan", id] as const,
  profiles: ["profiles"] as const,
  profile: (id: string) => ["profile", id] as const,
};

export function useServerInfo() {
  const api = useApi();
  return useQuery({ queryKey: queryKeys.info, queryFn: ({ signal }) => api.info(signal), staleTime: 60_000 });
}

export function useConfigDefaults() {
  const api = useApi();
  return useQuery({ queryKey: queryKeys.defaults, queryFn: ({ signal }) => api.configDefaults(signal), staleTime: Infinity });
}

export function useScans(params: ScanListParams = {}) {
  const api = useApi();
  return useQuery({
    queryKey: queryKeys.scans(params),
    queryFn: ({ signal }) => api.listScans(params, signal),
    placeholderData: keepPreviousData,
    // Keep the list fresh while anything is running.
    refetchInterval: (query) =>
      query.state.data?.items.some((s) => !isTerminalStatus(s.status)) ? 2500 : false,
  });
}

export function useScan(id: string) {
  const api = useApi();
  return useQuery({
    queryKey: queryKeys.scan(id),
    queryFn: ({ signal }) => api.getScan(id, signal),
    // SSE drives live updates; polling is only a slow safety net.
    refetchInterval: (query) => (query.state.data && !isTerminalStatus(query.state.data.status) ? 8000 : false),
    retry: (count, error) => !(error as { isNotFound?: boolean }).isNotFound && count < 2,
  });
}

export function useProfiles() {
  const api = useApi();
  return useQuery({ queryKey: queryKeys.profiles, queryFn: ({ signal }) => api.listProfiles(signal), staleTime: 5 * 60_000 });
}

export function useProfile(id: string | null) {
  const api = useApi();
  return useQuery({
    queryKey: queryKeys.profile(id ?? ""),
    queryFn: ({ signal }) => api.getProfile(id ?? "", signal),
    enabled: id !== null,
    staleTime: 5 * 60_000,
  });
}

export function useCreateScan() {
  const api = useApi();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: ScanRequest) => api.createScan(body),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.allScans }),
  });
}

export function useDeleteScan() {
  const api = useApi();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.deleteScan(id),
    onSuccess: (_data, id) => {
      // Only drop the cached scan if nothing shows it: removing a query a
      // mounted page observes makes that page refetch it (a 404) before the
      // caller had a chance to navigate away. An observed entry is
      // garbage-collected once its page unmounts.
      qc.removeQueries({ queryKey: queryKeys.scan(id), type: "inactive" });
      return qc.invalidateQueries({ queryKey: queryKeys.allScans });
    },
  });
}

export function useCancelScan() {
  const api = useApi();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.cancelScan(id),
    onSuccess: (_data, id) =>
      Promise.all([
        qc.invalidateQueries({ queryKey: queryKeys.scan(id) }),
        qc.invalidateQueries({ queryKey: queryKeys.allScans }),
      ]),
  });
}

export function usePreviewSpec() {
  const api = useApi();
  return useMutation({ mutationFn: (body: SpecPreviewRequest) => api.previewSpec(body) });
}
