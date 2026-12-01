# FerrisCD Web UI

React 19 + TypeScript + Vite front end for the FerrisCD control plane, including the `/overview` fleet dashboard, Applications list & live React Flow resource graph, Projects, Clusters, and OIDC/BFF sign-in flows.

## Commands

```sh
npm ci
npm run generate-api   # Regenerate src/api/schema.d.ts from ../../docs/api/openapi.json
npm run dev            # Vite on :5173, proxies /api to 127.0.0.1:8080
npm run lint           # ESLint (TypeScript, React hooks, JSX accessibility)
npm run typecheck      # tsc --noEmit (src/ and e2e/)
npm test               # Vitest + Testing Library (jsdom)
npm run build
```

## Browser tests (Playwright)

The end-to-end suite is hermetic: calls to `/api/v1/**` use the frozen
capture in `e2e/fixtures/api.json` or explicit test responses. No FerrisCD
server, Kubernetes cluster, or seed data is required.

```sh
npx playwright install chromium   # first run only
npm run test:e2e                  # smoke + accessibility + visual snapshots
npm run test:e2e:ci               # smoke/a11y/responsive only (used by CI)
```

Locally the config uses the installed Google Chrome (`PW_CHANNEL=chrome` by
default); CI installs and uses the bundled Chromium. Visual baselines are
platform-suffixed (`*-darwin.png`), and the CI job intentionally runs only the
non-snapshot smoke suite so a Linux runner does not compare against macOS
pixels. Update baselines with `npm run test:e2e:update`.

## Production container

Serve the dashboard and `/api` on the same HTTPS origin through an ingress or
reverse proxy. Use the [server-side OIDC BFF](../../deploy/README.md#same-origin-browser-sign-in-with-helm)
for browser sign-in: discovery and token exchange then happen on the server,
and the stock Nginx `connect-src 'self'` policy needs no exceptions.

For browser PKCE or a cross-origin API, customize `/etc/nginx/security-headers.conf`
to add the exact HTTPS discovery, token, and API origins to `connect-src`.
The HTML entrypoint and SPA fallback share that include. Configure CORS on
those services as well; do not relax `script-src` or allow arbitrary origins.
