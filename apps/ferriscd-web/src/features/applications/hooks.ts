// Copyright 2026 FerrisCD Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiClientError } from "../../api/client";
import { queryKeys } from "../../api/queryKeys";
import { useAuth } from "../../auth/AuthContext";

export const APPLICATIONS_POLL_INTERVAL_MS = 10_000;
export const DETAIL_POLL_INTERVAL_MS = 10_000;
/** The `AppProject`/cluster catalogue is slow-moving: a minute is plenty, and it keeps a palette
 *  that is opened occasionally from polling like a dashboard. */
export const PLATFORM_POLL_INTERVAL_MS = 60_000;

/**
 * Poll every 10s, except once the server has definitively answered "you may not
 * see this" (403) or "this does not exist" (404): retrying those forever just
 * burns cluster reads and log volume.
 */
export function pollUnlessTerminalError(query: {
  state: { error: unknown };
}): number | false {
  const err = query.state.error;
  if (err instanceof ApiClientError && (err.isForbidden || err.isNotFound)) {
    return false;
  }
  return DETAIL_POLL_INTERVAL_MS;
}

export function useApplications(
  enabled = true,
  refetchInterval: number | false = APPLICATIONS_POLL_INTERVAL_MS,
) {
  const { apiClient } = useAuth();
  return useQuery({
    queryKey: queryKeys.applications(),
    queryFn: () => apiClient.listApplications(),
    enabled,
    refetchInterval,
  });
}

export function useApplicationDetail(namespace: string, name: string) {
  const { apiClient } = useAuth();
  return useQuery({
    queryKey: queryKeys.application(namespace, name),
    queryFn: () => apiClient.getApplication(namespace, name),
    enabled: Boolean(namespace && name),
    refetchInterval: pollUnlessTerminalError,
  });
}

export function useResources(
  namespace: string,
  name: string,
  enabled = true,
) {
  const { apiClient } = useAuth();
  return useQuery({
    queryKey: queryKeys.resources(namespace, name),
    queryFn: () => apiClient.getResources(namespace, name),
    enabled: Boolean(namespace && name && enabled),
    refetchInterval: pollUnlessTerminalError,
  });
}

export function useDiff(namespace: string, name: string, enabled = true) {
  const { apiClient } = useAuth();
  return useQuery({
    queryKey: queryKeys.diff(namespace, name),
    queryFn: () => apiClient.getDiff(namespace, name),
    enabled: Boolean(namespace && name && enabled),
  });
}

/**
 * The Kubernetes events timeline.
 *
 * Fetched only while its tab is open: the endpoint costs one namespaced `list` against the cluster,
 * so a background tab must not pay for it. A `403`/`404` stops the polling for the same reason the
 * detail query does (see `pollUnlessTerminalError`).
 */
export function useApplicationEvents(
  namespace: string,
  name: string,
  enabled = true,
) {
  const { apiClient } = useAuth();
  return useQuery({
    queryKey: queryKeys.events(namespace, name),
    queryFn: () => apiClient.getApplicationEvents(namespace, name),
    enabled: Boolean(namespace && name && enabled),
    refetchInterval: pollUnlessTerminalError,
  });
}

/**
 * Refetch everything a sync/rollback can change, in the order the operator
 * reads it: the detail header first, then its resources and diff, then the list
 * the operator came from.
 */
export function useInvalidateAfterOperation(
  namespace: string,
  name: string,
): () => void {
  const queryClient = useQueryClient();
  return () => {
    void queryClient.invalidateQueries({
      queryKey: queryKeys.application(namespace, name),
    });
    void queryClient.invalidateQueries({
      queryKey: queryKeys.resources(namespace, name),
    });
    void queryClient.invalidateQueries({
      queryKey: queryKeys.diff(namespace, name),
    });
    // A sync/rollback is exactly what produces the next `SyncSucceeded`/`SyncFailed` event.
    void queryClient.invalidateQueries({
      queryKey: queryKeys.events(namespace, name),
    });
    void queryClient.invalidateQueries({ queryKey: queryKeys.applications() });
  };
}
