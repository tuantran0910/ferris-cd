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

import { expect, test } from "@playwright/test";

test("Nginx serves public assets and applies the theme before the SPA loads", async ({ page, request }, testInfo) => {
  test.skip(!testInfo.config.metadata.productionImage, "Requires the production Web UI image");

  const logo = await request.get("/ferriscd-mark.svg");
  expect(logo.ok()).toBe(true);
  expect(logo.headers()["content-type"]).toContain("image/svg+xml");

  const violations: string[] = [];
  await page.exposeFunction("recordCspViolation", (directive: string) => violations.push(directive));
  await page.addInitScript(() => {
    localStorage.setItem("ferriscd-theme", "light");
    document.addEventListener("securitypolicyviolation", (event) => {
      void (window as Window & { recordCspViolation?: (value: string) => Promise<void> })
        .recordCspViolation?.(event.effectiveDirective);
    });
  });
  await page.route("**/assets/**", (route) => route.abort());

  const response = await page.goto("/applications");
  expect(response?.ok()).toBe(true);
  const csp = response?.headers()["content-security-policy"];
  expect(csp).toContain("script-src 'self';");
  expect(csp).toContain("connect-src 'self';");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.locator('meta[name="theme-color"]')).toHaveAttribute("content", "#f1f5f9");
  expect(violations).toEqual([]);
});
