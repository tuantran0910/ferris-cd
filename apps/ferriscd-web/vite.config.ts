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
