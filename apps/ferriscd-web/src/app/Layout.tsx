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

import {
  FolderGit2,
  Gauge,
  Layers,
  LogOut,
  Monitor,
  Moon,
  Search,
  Server,
  Sun,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { flushSync } from "react-dom";
import { Link, NavLink, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import { Button } from "../ui/Button";
import { CopyToast } from "../ui/CopyToast";
import {
  CommandPalette,
  COMMAND_PALETTE_HINT,
  useCommandPaletteShortcut,
} from "./CommandPalette";
import {
  applyMode,
  applyThemeTransition,
  nextMode,
  readMode,
  resolveMode,
  syncThemeColor,
  type Theme,
  type ThemeMode,
} from "./theme";

const NAV_ITEMS = [
  { to: "/", label: "Applications", icon: Layers, end: true },
  // The fleet-wide rollup. It sits next to Applications (not inside it) because it answers
  // a different question — "how is the fleet doing" rather than "what does this application do" —
  // and it is scoped by the same RBAC filter as the list it aggregates.
  { to: "/overview", label: "Overview", icon: Gauge, end: true },
  { to: "/projects", label: "Projects", icon: FolderGit2, end: false },
  { to: "/clusters", label: "Clusters", icon: Server, end: false },
] as const;

/**
 * Application shell: skip link, header, primary nav, command palette and the routed content area.
 *
 * Page transitions: the routed content is keyed by `location.pathname`, so a
 * navigation remounts it with a 180ms fade + 2px rise (`motion-slide-up`).
 * Query-only changes (filters, view mode) keep the same pathname and therefore
 * the same element instance — the list must not animate, scroll or remount every
 * time an operator types in the search box.
 *
 * Accessibility (WCAG 2.2 AA):
 * - the **first** focusable element is a "Skip to main content" link, visible on focus, pointing at
 *   `<main id="main-content">`, so keyboard users never have to tab through the header to reach a
 *   dashboard;
 * - `<main>` is a focus target (`tabIndex={-1}`) so following the skip link actually moves focus;
 * - the nav marks the current page with `aria-current="page"`, not just a colour;
 * - the palette is reachable with `Cmd+K`/`Ctrl+K` and from a real button, so the shortcut is
 *   discoverable rather than folklore.
 */
export function Layout() {
  const { baseUrl, logout, sessionStatus, beginSsoLogin, ssoAvailable } = useAuth();
  const { pathname } = useLocation();
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [mode, setMode] = useState<ThemeMode>(readMode);
  const [theme, setTheme] = useState<Theme>(() => resolveMode(readMode()));

  const togglePalette = useCallback(() => setPaletteOpen((open) => !open), []);
  const toggleTheme = useCallback(() => {
    const next = nextMode(mode);
    applyThemeTransition(() => {
      const resolved = applyMode(next);
      flushSync(() => {
        setMode(next);
        setTheme(resolved);
      });
    });
  }, [mode]);

  // Keep the document's state attributes truthful even before the first toggle
  // (the inline script normally sets them, but tests and embeds may not).
  useEffect(() => {
    document.documentElement.dataset.themeMode = mode;
    document.documentElement.dataset.theme = theme;
    syncThemeColor(theme);
  }, [mode, theme]);

  // `system` must follow the OS live, not just at first paint.
  useEffect(() => {
    if (mode !== "system" || typeof window.matchMedia !== "function") {
      return;
    }
    const query = window.matchMedia("(prefers-color-scheme: light)");
    const onChange = () => {
      const resolved = resolveMode("system");
      document.documentElement.dataset.theme = resolved;
      syncThemeColor(resolved);
      setTheme(resolved);
    };
    if (typeof query.addEventListener === "function") {
      query.addEventListener("change", onChange);
      return () => query.removeEventListener("change", onChange);
    }
    query.addListener(onChange);
    return () => query.removeListener(onChange);
  }, [mode]);
  useCommandPaletteShortcut(togglePalette);

  // A new route starts at the top of the page. Assigning `scrollTop` (rather
  // than `scrollTo`/`scrollIntoView`) keeps this a no-op in environments without
  // a layout engine, and it is instant by design: `scroll-behavior: smooth` is
  // for in-page anchors, not for a route change that already animates.
  useEffect(() => {
    document.documentElement.scrollTop = 0;
    document.body.scrollTop = 0;
  }, [pathname]);

  return (
    <div className="flex min-h-screen flex-col bg-canvas text-ink-strong">
      <CopyToast />
      <a
        href="#main-content"
        data-testid="skip-to-content"
        className="sr-only rounded-lg bg-indigo-600 px-3 py-2 text-sm font-semibold text-white focus:not-sr-only focus:absolute focus:left-4 focus:top-3 focus:z-50"
      >
        Skip to main content
      </a>

      <header className="sticky top-0 z-30 border-b border-line bg-canvas backdrop-blur">
        <div className="mx-auto flex h-14 max-w-7xl items-center justify-between px-4 sm:px-6">
          <div className="flex items-center gap-6">
            <Link
              to="/"
              aria-label="FerrisCD home"
              className="flex items-center gap-2.5 font-semibold tracking-tight text-ink-strong transition-colors hover:text-ink-strong"
            >
              <img
                src="/ferriscd-mark.svg"
                alt=""
                width={28}
                height={28}
                className="h-7 w-7"
              />
              <span className="hidden sm:inline">FerrisCD</span>
            </Link>
            <nav aria-label="Primary" className="flex items-center gap-1">
              {NAV_ITEMS.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  aria-label={item.label}
                  className={({ isActive }) =>
                    `inline-flex items-center gap-1.5 rounded-lg px-2 py-1.5 text-sm font-medium transition-colors sm:px-3 ${
                      isActive
                        ? "bg-elevated text-ink-strong"
                        : "text-ink hover:bg-elevated hover:text-ink-strong"
                    }`
                  }
                >
                  <item.icon className="h-4 w-4 text-accent" aria-hidden="true" />
                  <span className="hidden md:inline">{item.label}</span>
                </NavLink>
              ))}
            </nav>
          </div>

          <div className="flex items-center gap-2 sm:gap-3">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={`Theme ${mode}${mode === "system" ? ` (${theme})` : ""}. Switch to ${nextMode(mode)}.`}
              title={`Theme ${mode}${mode === "system" ? ` (${theme})` : ""}. Switch to ${nextMode(mode)}.`}
              data-testid="theme-toggle"
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-control bg-surface text-ink-body transition-colors hover:border-line-emphasis hover:bg-elevated hover:text-ink-strong"
            >
              {mode === "system" ? (
                <Monitor aria-hidden="true" className="h-4 w-4" />
              ) : theme === "light" ? (
                <Moon aria-hidden="true" className="h-4 w-4" />
              ) : (
                <Sun aria-hidden="true" className="h-4 w-4" />
              )}
            </button>
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              aria-keyshortcuts="Meta+K Control+K"
              title={`Search everything (${COMMAND_PALETTE_HINT})`}
              aria-label="Search"
              className="inline-flex h-8 w-8 shrink-0 items-center justify-center gap-2 rounded-lg border border-control bg-surface text-xs text-ink transition-colors hover:border-line-emphasis hover:bg-elevated sm:w-auto sm:px-2.5"
            >
              <Search aria-hidden="true" className="h-3.5 w-3.5 text-ink-body" />
              <span className="hidden sm:inline">Search</span>
              <kbd aria-hidden="true" className="hidden rounded border border-line-emphasis bg-canvas px-1 py-0.5 font-mono text-[10px] text-ink sm:inline">
                ⌘K
              </kbd>
            </button>
            {baseUrl && baseUrl !== "same-origin" && (
              <span
                className="hidden max-w-[22rem] items-center gap-1.5 truncate rounded-md border border-line bg-surface px-2.5 py-1 font-mono text-xs text-ink-body sm:inline-flex"
                title={`Connected FerrisCD API endpoint: ${baseUrl}`}
              >
                <Server className="h-3.5 w-3.5 shrink-0 text-success" aria-hidden="true" />
                <span className="truncate">{baseUrl}</span>
              </span>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={() => logout()}
              icon={<LogOut className="h-3.5 w-3.5" aria-hidden="true" />}
              aria-label="Sign out"
              className="px-2 py-1.5 sm:px-3"
            >
              <span className="hidden sm:inline">Sign Out</span>
            </Button>
          </div>
        </div>
      </header>

      {/* Warn *before* the token expires, while the operator still has a session — the
          one-click re-authenticate keeps the current route, so nothing in progress is lost. */}
      {sessionStatus === "expiring" && (
        <div
          role="status"
          className="border-b border-amber-500/30 bg-amber-500/10 px-4 py-2 text-xs text-warning sm:px-6"
        >
          <div className="mx-auto flex max-w-7xl items-center justify-between gap-3">
            <span>
              Your SSO session expires in less than a minute. Re-authenticate now to
              stay signed in.
            </span>
            {ssoAvailable && (
              <button
                type="button"
                onClick={() => void beginSsoLogin()}
                className="shrink-0 rounded-md border border-amber-400/50 bg-amber-500/20 px-2.5 py-1 font-semibold text-warning transition-colors hover:bg-amber-500/30"
              >
                Re-authenticate
              </button>
            )}
          </div>
        </div>
      )}

      <main
        id="main-content"
        tabIndex={-1}
        className="mx-auto focus:outline-none w-full max-w-7xl flex-1 px-4 py-6 sm:px-6"
      >
        <div key={pathname} className="motion-slide-up">
          <Outlet />
        </div>
      </main>

      <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />
    </div>
  );
}
