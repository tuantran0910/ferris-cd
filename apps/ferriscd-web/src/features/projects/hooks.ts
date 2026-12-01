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
 * Data hooks for the `AppProject` catalogue (`GET /api/v1/projects`).
 *
 * The catalogue is slow-moving, so it polls once a minute instead of every ten seconds, and
 * `enabled` lets a surface that only needs it while open (the command palette) avoid the request
 * entirely. The query key is shared with the palette so both views read one cache entry.
 */
export function useProjects(enabled = true) {
  const { apiClient } = useAuth();
  return useQuery({
    queryKey: queryKeys.projects(),
    queryFn: () => apiClient.listProjects(),
    enabled,
    refetchInterval: PLATFORM_POLL_INTERVAL_MS,
  });
}
