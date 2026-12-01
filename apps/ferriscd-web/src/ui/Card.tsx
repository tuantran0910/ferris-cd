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

import type { HTMLAttributes } from "react";
import { cx } from "../utils/cx";

/** Surface shared by every card in the UI. Exported for card-shaped callers
 *  that must render a different element (e.g. a router `Link`). */
export const CARD_SURFACE_CLASS =
  "rounded-xl border border-line bg-surface";

/** Hover treatment for cards that are themselves clickable. The 2px lift is
 *  CSS-only and is neutralised under `prefers-reduced-motion`. */
export const CARD_INTERACTIVE_CLASS =
  "motion-interactive motion-lift hover:-translate-y-0.5 hover:border-indigo-500/60 hover:bg-surface";

export interface CardProps extends HTMLAttributes<HTMLDivElement> {
  /** Adds the hover lift + border/background transition. */
  interactive?: boolean;
  /** Removes the default `p-4` when the caller manages its own padding. */
  disablePadding?: boolean;
}

export function Card({
  interactive = false,
  disablePadding = false,
  className,
  children,
  ...rest
}: CardProps) {
  return (
    <div
      {...rest}
      className={cx(
        CARD_SURFACE_CLASS,
        !disablePadding && "p-4",
        interactive && CARD_INTERACTIVE_CLASS,
        className,
      )}
    >
      {children}
    </div>
  );
}
