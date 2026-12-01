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

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { lazy, Suspense, useState } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { ApiClientError, type FerrisApiClient } from "../api/client";
import { AuthProvider, useAuth } from "../auth/AuthContext";
import { SSO_CALLBACK_PATH } from "../auth/pkce";
import { ApiErrorBoundary } from "../ui/ApiErrorBoundary";
import { Layout } from "./Layout";
import { LoginScreen } from "./LoginScreen";

const ApplicationsPage = lazy(() => import("../features/applications/ApplicationsPage").then((m) => ({ default: m.ApplicationsPage })));
const ApplicationDetailPage = lazy(() => import("../features/applications/ApplicationDetailPage").then((m) => ({ default: m.ApplicationDetailPage })));
const ClustersPage = lazy(() => import("../features/clusters/ClustersPage").then((m) => ({ default: m.ClustersPage })));
const FleetOverviewPage = lazy(() => import("../features/overview/FleetOverviewPage").then((m) => ({ default: m.FleetOverviewPage })));
const ProjectsPage = lazy(() => import("../features/projects/ProjectsPage").then((m) => ({ default: m.ProjectsPage })));

function AuthenticatedRoutes() {
  const { authReady, isAuthenticated, logout, postLoginPath } = useAuth();
  if (!authReady && !isAuthenticated) {
    return <p role="status">Checking sign-in options…</p>;
  }

  if (!isAuthenticated) {
    // The sign-in screen gets the same error boundary as the authenticated
    // tree: a render crash there would otherwise leave a blank page with no
    // way back.
    return (
      <ApiErrorBoundary>
        <LoginScreen />
      </ApiErrorBoundary>
    );
  }

  return (
    <ApiErrorBoundary onLogout={() => logout()}>
      <Routes>
        {/* The IdP's registered redirect URI is the fixed `/auth/callback`, so the exchange
            completes *here* and the operator is then sent back to the page they started from
            (carried through the single-use PKCE transaction). The path must be served by the
            static host exactly like any other deep link. */}
        <Route
          path={SSO_CALLBACK_PATH}
          element={<Navigate to={postLoginPath ?? "/"} replace />}
        />
        <Route element={<Layout />}>
          <Route path="/" element={<RouteContent><ApplicationsPage /></RouteContent>} />
          <Route path="/overview" element={<RouteContent><FleetOverviewPage /></RouteContent>} />
          <Route path="/projects" element={<RouteContent><ProjectsPage /></RouteContent>} />
          <Route path="/clusters" element={<RouteContent><ClustersPage /></RouteContent>} />
          <Route
            path="/applications/:namespace/:name"
            element={<RouteContent><ApplicationDetailPage /></RouteContent>}
          />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </ApiErrorBoundary>
  );
}

function RouteContent({ children }: { children: React.ReactNode }) {
  return <Suspense fallback={<p role="status">Loading page…</p>}>{children}</Suspense>;
}

export interface AppProps {
  clientOverride?: FerrisApiClient;
  /** Injectable clock/fetch for the SSO flow (tests schedule expiry without waiting). */
  now?: () => number;
  fetchImpl?: typeof fetch;
}

export function App({ clientOverride, now, fetchImpl }: AppProps) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: 5_000,
            retry: (count, error) =>
              count < 2 && error instanceof ApiClientError && error.status >= 500 && error.status < 600,
            refetchOnWindowFocus: false,
          },
        },
      }),
  );

  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider clientOverride={clientOverride} now={now} fetchImpl={fetchImpl}>
        <BrowserRouter>
          <AuthenticatedRoutes />
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}

export default App;
