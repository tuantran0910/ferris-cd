try {
  const stored = localStorage.getItem("ferriscd-theme");
  const mode =
    stored === "light" || stored === "dark" || stored === "system"
      ? stored
      : "system";
  const theme =
    mode === "system"
      ? window.matchMedia("(prefers-color-scheme: light)").matches
        ? "light"
        : "dark"
      : mode;
  document.documentElement.dataset.theme = theme;
  document.documentElement.dataset.themeMode = mode;
  document
    .querySelector('meta[name="theme-color"]')
    ?.setAttribute("content", theme === "light" ? "#f1f5f9" : "#020617");
} catch {
  document.documentElement.dataset.theme = "dark";
}
