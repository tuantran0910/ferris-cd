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

/**
 * Browser navigation, in one function so it can be replaced in tests.
 *
 * jsdom implements no navigation: calling `window.location.assign` there logs "Not implemented" and
 * changes nothing, so a component test could not tell an SSO redirect from a no-op. Kept separate
 * (rather than inlined in `AuthContext`) so the test can mock *only* the redirect and still exercise
 * the real PKCE code.
 */

/** Sends the browser to `url` after refusing anything that is not an absolute http(s) URL. */
export function redirectTo(url: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error("Refusing to navigate to a URL that is not absolute.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Refusing to navigate to a non-http(s) URL.");
  }
  window.location.assign(parsed.toString());
}
