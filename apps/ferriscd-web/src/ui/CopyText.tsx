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

import { copyToClipboard } from "../utils/clipboard";
import { cx } from "../utils/cx";

export interface CopyTextProps {
  value: string;
  /** Text shown for long values; the full value is copied. */
  display?: string;
  label: string;
  className?: string;
  /** Allow long values (e.g. GKNN keys) to wrap; revisions stay on one line. */
  wrap?: boolean;
}

/**
 * Inline click-to-copy value. Hover changes the cursor and colour; a click
 * copies and raises the shared confirmation toast.
 */
export function CopyText({
  value,
  display,
  label,
  className,
  wrap = false,
}: CopyTextProps) {
  const copy = () => {
    void copyToClipboard(value, label);
  };

  return (
    <button
      type="button"
      onClick={(event) => {
        event.stopPropagation();
        copy();
      }}
      title={`Click to copy ${label}`}
      aria-label={`Copy ${label}`}
      className={cx(
        "relative inline-flex min-h-6 max-w-full cursor-pointer items-center text-left align-baseline hover:text-accent hover:underline",
        className,
      )}
    >
      <span className={wrap ? "min-w-0 break-all" : "min-w-0 whitespace-nowrap"}>
        {display ?? value}
      </span>
    </button>
  );
}
