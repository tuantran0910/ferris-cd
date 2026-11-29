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
