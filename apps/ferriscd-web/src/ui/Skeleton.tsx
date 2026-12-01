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

import { cx } from "../utils/cx";

export type SkeletonRadius = "sm" | "md" | "lg" | "xl" | "full";

const RADIUS_CLASSES: Record<SkeletonRadius, string> = {
  sm: "rounded-sm",
  md: "rounded-md",
  lg: "rounded-lg",
  xl: "rounded-xl",
  full: "rounded-full",
};

export interface SkeletonProps {
  className?: string;
  radius?: SkeletonRadius;
}

/**
 * Loading placeholder.
 *
 * Replaces the old `animate-pulse` blocks: a pulsing block (opacity 1 → 0.5)
 * reads as "flickering broken UI", whereas a slow horizontal shimmer reads as
 * "content is on its way". The sweep is painted by `.motion-shimmer::after`
 * (a translated pseudo-element) so no layout property is ever animated, and it
 * disappears entirely under `prefers-reduced-motion: reduce`.
 *
 * Always `aria-hidden`: the surrounding region owns the accessible
 * "loading" state, and a placeholder has nothing to announce.
 */
export function Skeleton({ className, radius = "xl" }: SkeletonProps) {
  return (
    <div
      aria-hidden="true"
      data-skeleton="true"
      className={cx(
        "motion-shimmer border border-line bg-elevated",
        RADIUS_CLASSES[radius],
        className,
      )}
    />
  );
}
