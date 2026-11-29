import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, ".", "");
  const proxyTarget = env.VITE_API_PROXY_TARGET || "http://127.0.0.1:8080";

  return {
    plugins: [react(), tailwindcss()],
    build: {
      rollupOptions: {
        output: {
          onlyExplicitManualChunks: true,
          manualChunks(id) {
            const dependency = id.split("/node_modules/").at(-1);
            if (!dependency || dependency === id) return;
            if (/^(react|react-dom|react-router|react-router-dom|scheduler)\//.test(dependency)) {
              return "react-vendor";
            }
            if (/^(@tanstack\/(react-query|query-core)|openapi-fetch)\//.test(dependency)) {
              return "query-vendor";
            }
            if (/^(@xyflow\/|dagre\/|graphlib\/)/.test(dependency)) {
              return "graph-vendor";
            }
          },
        },
      },
    },
    server: {
      port: 5173,
      proxy: {
        "/api": {
          target: proxyTarget,
          changeOrigin: true,
        },
        "/healthz": {
          target: proxyTarget,
          changeOrigin: true,
        },
        "/readyz": {
          target: proxyTarget,
          changeOrigin: true,
        },
      },
    },
  };
});
