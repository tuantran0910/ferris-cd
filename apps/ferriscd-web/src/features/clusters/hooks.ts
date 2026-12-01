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

import { useQuery } from "@tanstack/react-query";
import { useAuth } from "../../auth/AuthContext";
import { queryKeys } from "../../api/queryKeys";
import { PLATFORM_POLL_INTERVAL_MS } from "../applications/hooks";

/**
 * Data hook for the project-scoped cluster registry (`GET /api/v1/clusters`).
 *
 * The server already answers only the clusters the caller's visible `AppProject`s allow, so this
 * hook must never re-filter by cluster name: the response *is* the authorization boundary.
 */
export function useClusters(enabled = true) {
  const { apiClient } = useAuth();
  return useQuery({
    queryKey: queryKeys.clusters(),
    queryFn: () => apiClient.listClusters(),
    enabled,
    refetchInterval: PLATFORM_POLL_INTERVAL_MS,
  });
}
