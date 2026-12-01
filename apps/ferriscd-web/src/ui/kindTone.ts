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

import type { BadgeTone } from "./Badge";

/** Bounded, semantic colour per Kubernetes kind (never a per-name colour). */
export function kindTone(kind: string | null | undefined): BadgeTone {
  switch ((kind ?? "").toLowerCase()) {
    case "namespace":
      return "violet";
    case "configmap":
      return "info";
    case "secret":
      return "danger";
    case "service":
      return "success";
    case "deployment":
    case "statefulset":
    case "daemonset":
    case "replicaset":
    case "pod":
      return "fuchsia";
    case "job":
    case "cronjob":
      return "orange";
    case "ingress":
    case "httproute":
      return "warning";
    default:
      return "neutral";
  }
}
