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

import AxeBuilder from "@axe-core/playwright";
import { expect, type Page } from "@playwright/test";
import { mockApi } from "./mock-api";

export const APP = {
  namespace: "ferriscd-system",
  name: "payments-api",
};

export async function signIn(page: Page): Promise<void> {
  await mockApi(page);
  await page.goto("/");
  const token = page.locator('input[name="token"]');
  const navigation = page.getByRole("navigation", { name: "Primary" });
  await expect(token.or(navigation).first()).toBeVisible();
  if (await token.isVisible()) {
    await token.fill("dev");
    await page.getByRole("button", { name: /sign in/i }).click();
  }
  await expect(navigation).toBeVisible();
}

export async function openApplication(page: Page): Promise<void> {
  await signIn(page);
  await page
    .getByRole("link", { name: new RegExp(`${APP.name}`, "i") })
    .first()
    .click();
  await expect(
    page.getByRole("heading", { name: APP.name, level: 1 }),
  ).toBeVisible();
}

export async function expectNoHorizontalOverflow(page: Page): Promise<void> {
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  expect(overflow, "page must not scroll horizontally").toBeLessThanOrEqual(1);
}

export async function expectAccessible(page: Page): Promise<void> {
  // Let entrance animations settle so opacity mid-flight is not measured.
  await page
    .waitForFunction(
      () =>
        document.getAnimations().every((animation) => animation.playState !== "running"),
      undefined,
      { timeout: 1000 },
    )
    .catch(() => undefined);
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag22aa"])
    .analyze();
  if (results.violations.length > 0) {
    console.log(
      JSON.stringify(
        results.violations.map((violation) => ({
          id: violation.id,
          nodes: violation.nodes.map((node) => ({
            target: node.target,
            summary: node.failureSummary,
          })),
        })),
        null,
        2,
      ),
    );
  }
  expect(results.violations.map((violation) => violation.id)).toEqual([]);
}

/** Volatile values (sync times, revisions, generated IDs) masked in snapshots. */
export function frozenMasks(page: Page) {
  // The API is mocked, so only locale-rendered times vary between machines.
  return [page.locator("time")];
}
