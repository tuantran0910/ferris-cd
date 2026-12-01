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

import { describe, expect, it } from "vitest";
import type { AuthConfigView } from "../api/types";
import {
  FALLBACK_AUTH_CONFIG,
  hidesTokenFormBehindDisclosure,
  normalizeAuthMode,
  supportsSso,
  supportsTokenLogin,
  usesBffSession,
} from "../auth/authConfig";

function config(overrides: Partial<AuthConfigView>): AuthConfigView {
  return { authMode: "token-review", scopes: [], bffEnabled: false, ...overrides };
}

const oidc = config({
  authMode: "oidc",
  issuer: "https://idp.example.com",
  clientId: "ferriscd-web",
  scopes: ["openid"],
});

describe("auth config interpretation", () => {
  it("falls back to token sign-in when discovery failed", () => {
    expect(normalizeAuthMode(FALLBACK_AUTH_CONFIG.authMode)).toBe("token-review");
    expect(supportsSso(FALLBACK_AUTH_CONFIG)).toBe(false);
    expect(supportsTokenLogin(FALLBACK_AUTH_CONFIG)).toBe(true);
    expect(usesBffSession(FALLBACK_AUTH_CONFIG)).toBe(false);
  });

  it("maps every documented mode and treats anything else as unknown", () => {
    for (const mode of [
      "token-review",
      "oidc",
      "token-review-or-oidc",
      "pass-through",
      "deny-all",
    ] as const) {
      expect(normalizeAuthMode(mode)).toBe(mode);
    }
    expect(normalizeAuthMode("something-new")).toBe("unknown");
    expect(normalizeAuthMode(undefined)).toBe("unknown");
  });

  it("offers SSO only when the server publishes both an issuer and a client id", () => {
    expect(supportsSso(oidc)).toBe(true);
    expect(supportsSso(config({ authMode: "oidc" }))).toBe(false);
    // An issuer alone cannot complete a PKCE authorize/token exchange: the client id is required.
    expect(supportsSso(config({ authMode: "oidc", issuer: "https://idp" }))).toBe(false);
    expect(supportsSso(config({ authMode: "oidc", clientId: "ferriscd-web" }))).toBe(false);
    expect(
      supportsSso(
        config({ authMode: "token-review-or-oidc", issuer: "https://idp", clientId: "ferriscd-web" }),
      ),
    ).toBe(true);
    expect(
      supportsSso(config({ authMode: "token-review", issuer: "https://idp", clientId: "ferriscd-web" })),
    ).toBe(false);
  });

  it("keeps the token form available exactly in the two token modes", () => {
    expect(supportsTokenLogin(config({ authMode: "token-review" }))).toBe(true);
    expect(supportsTokenLogin(config({ authMode: "pass-through" }))).toBe(true);
    expect(supportsTokenLogin(config({ authMode: "token-review-or-oidc" }))).toBe(true);
    expect(supportsTokenLogin(oidc)).toBe(false);
    expect(supportsTokenLogin(config({ authMode: "deny-all" }))).toBe(false);
  });

  it("only claims the BFF cookie mode when the server enables it", () => {
    expect(usesBffSession(oidc)).toBe(false);
    expect(usesBffSession({ ...oidc, bffEnabled: true })).toBe(true);
    // A `true` flag without OIDC cannot be a BFF session: there is nobody to authenticate against.
    expect(usesBffSession(config({ authMode: "token-review", bffEnabled: true }))).toBe(false);
  });

  it("hides the token form behind a disclosure only in the mixed mode", () => {
    expect(hidesTokenFormBehindDisclosure(oidc)).toBe(false);
    expect(hidesTokenFormBehindDisclosure(config({ authMode: "token-review" }))).toBe(false);
    expect(hidesTokenFormBehindDisclosure(config({ authMode: "token-review-or-oidc" }))).toBe(true);
  });
});
