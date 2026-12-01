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

export const COPY_EVENT = "ferriscd:copied";

/**
 * Copies a value with the async Clipboard API and falls back to the legacy
 * textarea command. Returns false when both paths fail so callers never claim a
 * copy that did not happen.
 */
export async function copyToClipboard(
  value: string,
  label: string,
): Promise<boolean> {
  let copied = true;
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    const area = document.createElement("textarea");
    area.value = value;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    copied =
      typeof document.execCommand === "function" && document.execCommand("copy");
    area.remove();
  }
  if (!copied) {
    return false;
  }
  window.dispatchEvent(new CustomEvent(COPY_EVENT, { detail: { label } }));
  return true;
}
