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

export const queryKeys = {
  applications: () => ["applications"] as const,
  application: (namespace: string, name: string) =>
    ["application", namespace, name] as const,
  resources: (namespace: string, name: string) =>
    ["application-resources", namespace, name] as const,
  diff: (namespace: string, name: string) =>
    ["application-diff", namespace, name] as const,
  events: (namespace: string, name: string) =>
    ["application-events", namespace, name] as const,
  projects: () => ["projects"] as const,
  clusters: () => ["clusters"] as const,
};
