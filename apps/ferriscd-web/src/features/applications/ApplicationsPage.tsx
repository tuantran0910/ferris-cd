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

import { LayoutGrid, List, RefreshCw, Search } from "lucide-react";
import { useCallback, useMemo } from "react";
import { Link, useLocation, useSearchParams } from "react-router-dom";
import type { ApplicationSummary } from "../../api/types";
import { ApiErrorAlert } from "../../ui/ApiErrorBoundary";
import { Button } from "../../ui/Button";
import { CopyText } from "../../ui/CopyText";
import { EmptyState } from "../../ui/EmptyState";
import { LiveRegion } from "../../ui/LiveRegion";
import {
  selectApplicationsData,
  selectApplicationsError,
  useApplicationStream,
} from "./useApplicationStream";
import { Skeleton } from "../../ui/Skeleton";
import {
  HealthStatusBadge,
  normalizeHealthStatus,
  normalizeSyncStatus,
  SyncStatusBadge,
} from "../../ui/StatusBadges";
import { shortRevision } from "../../utils/format";
import { ApplicationCard } from "./components/ApplicationCard";
import {
  APPLICATIONS_POLL_INTERVAL_MS,
  useApplications,
} from "./hooks";
import { Select } from "../../ui/Select";

const CANONICAL_SYNC_STATUSES = ["Synced", "OutOfSync", "Unknown"] as const;
const CANONICAL_HEALTH_STATUSES = [
  "Healthy",
  "Progressing",
  "Degraded",
  "Suspended",
  "Missing",
  "Unknown",
] as const;

const ALL = "ALL";

/**
 * Filter/view state lives in the URL (not component state) so a filtered view
 * survives drilling into an Application and coming back, and so it can be
 * bookmarked or pasted into an incident channel.
 */
const FILTER_PARAMS = {
  view: "view",
  search: "q",
  project: "project",
  cluster: "cluster",
  sync: "sync",
  health: "health",
} as const;

export function ApplicationsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const location = useLocation();
  // Carried into the detail route so "Back to Applications" returns to the
  // same filtered view instead of a pristine list.
  const listState = useMemo(
    () => ({ listSearch: location.search }),
    [location.search],
  );

  const viewMode =
    searchParams.get(FILTER_PARAMS.view) === "table" ? "table" : "grid";
  const search = searchParams.get(FILTER_PARAMS.search) ?? "";
  const projectFilter = searchParams.get(FILTER_PARAMS.project) ?? ALL;
  // Exact, not a search substring: a cluster named `prod` must not also list `prod-us`.
  const clusterFilter = searchParams.get(FILTER_PARAMS.cluster) ?? ALL;
  const syncFilter = searchParams.get(FILTER_PARAMS.sync) ?? ALL;
  const healthFilter = searchParams.get(FILTER_PARAMS.health) ?? ALL;

  const setParam = useCallback(
    (key: string, value: string, defaultValue = "") => {
      setSearchParams(
        (previous) => {
          const next = new URLSearchParams(previous);
          if (!value || value === defaultValue) {
            next.delete(key);
          } else {
            next.set(key, value);
          }
          return next;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  const clearFilters = useCallback(() => {
    setSearchParams(
      (previous) => {
        const next = new URLSearchParams(previous);
        for (const key of Object.values(FILTER_PARAMS)) {
          next.delete(key);
        }
        return next;
      },
      { replace: true },
    );
  }, [setSearchParams]);

  const { status: streamStatus, snapshot: streamedSnapshot } =
    useApplicationStream();
  const { data: polledData, isLoading, isFetching, error: pollError, refetch } =
    useApplications(
      true,
      streamStatus === "live" ? false : APPLICATIONS_POLL_INTERVAL_MS,
    );
  const data = selectApplicationsData(streamStatus, streamedSnapshot, polledData);
  const error = selectApplicationsError(streamStatus, pollError);

  const apps: ApplicationSummary[] = useMemo(() => data?.items ?? [], [data]);

  const projects = useMemo(() => {
    const set = new Set(apps.map((a) => a.project));
    if (projectFilter !== ALL) {
      set.add(projectFilter);
    }
    return Array.from(set).sort();
  }, [apps, projectFilter]);

  const clusters = useMemo(() => {
    const set = new Set(apps.map((a) => a.destination.cluster));
    if (clusterFilter !== ALL) {
      // A cluster the caller linked to must stay selectable even when the current
      // payload has no application in it (otherwise the filter is unclearable).
      set.add(clusterFilter);
    }
    return Array.from(set).sort();
  }, [apps, clusterFilter]);

  const syncStatuses = useMemo(() => {
    const set = new Set<string>(CANONICAL_SYNC_STATUSES);
    for (const a of apps) {
      set.add(normalizeSyncStatus(a.sync?.status));
    }
    if (syncFilter !== ALL) {
      set.add(syncFilter);
    }
    return Array.from(set);
  }, [apps, syncFilter]);

  const healthStatuses = useMemo(() => {
    const set = new Set<string>(CANONICAL_HEALTH_STATUSES);
    for (const a of apps) {
      set.add(normalizeHealthStatus(a.health?.status));
    }
    if (healthFilter !== ALL) {
      set.add(healthFilter);
    }
    return Array.from(set);
  }, [apps, healthFilter]);

  const filteredApps = useMemo(() => {
    const q = search.trim().toLowerCase();
    return apps.filter((app) => {
      if (projectFilter !== ALL && app.project !== projectFilter) {
        return false;
      }
      if (clusterFilter !== ALL && app.destination.cluster !== clusterFilter) {
        return false;
      }
      if (
        syncFilter !== ALL &&
        normalizeSyncStatus(app.sync?.status) !== syncFilter
      ) {
        return false;
      }
      if (
        healthFilter !== ALL &&
        normalizeHealthStatus(app.health?.status) !== healthFilter
      ) {
        return false;
      }
      if (!q) {
        return true;
      }
      return (
        app.name.toLowerCase().includes(q) ||
        app.namespace.toLowerCase().includes(q) ||
        app.project.toLowerCase().includes(q) ||
        app.source.repoUrl.toLowerCase().includes(q) ||
        app.destination.cluster.toLowerCase().includes(q) ||
        app.destination.namespace.toLowerCase().includes(q)
      );
    });
  }, [apps, projectFilter, clusterFilter, syncFilter, healthFilter, search]);

  const filtersActive =
    search.trim().length > 0 ||
    clusterFilter !== ALL ||
    projectFilter !== ALL ||
    syncFilter !== ALL ||
    healthFilter !== ALL;

  // Announced on every poll: the list updates itself, so a screen reader user gets no
  // other signal that an application moved between sync/health states.
  const outOfSyncCount = filteredApps.filter(
    (app) => normalizeSyncStatus(app.sync?.status) === "OutOfSync",
  ).length;
  const degradedCount = filteredApps.filter(
    (app) => normalizeHealthStatus(app.health?.status) === "Degraded",
  ).length;

  return (
    <div className="space-y-6">
      <LiveRegion
        message={
          data
            ? `Showing ${filteredApps.length} of ${apps.length} applications; ${outOfSyncCount} out of sync, ${degradedCount} degraded.`
            : ""
        }
        data-testid="applications-live-region"
      />
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-ink-strong">
            Applications
          </h1>
          <p className="mt-1 text-xs text-ink-muted">
            Showing {filteredApps.length} of {apps.length} watched applications
            •{" "}
            <span aria-live="polite">
              {streamStatus === "live"
                ? "Live updates connected"
                : `Polling every ${APPLICATIONS_POLL_INTERVAL_MS / 1000}s${
                    streamStatus === "connecting" ? " (live updates connecting)" : ""
                  }`}
            </span>
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void refetch()}
            icon={
              <RefreshCw
                className={`h-3.5 w-3.5 ${isFetching ? "animate-spin text-accent" : ""}`}
                aria-hidden="true"
              />
            }
            className="px-3 py-1.5"
          >
            Refresh
          </Button>

          <div
            role="group"
            aria-label="Applications layout"
            className="inline-flex rounded-lg border border-control bg-surface p-0.5"
          >
            <button
              type="button"
              aria-label="Grid view"
              aria-pressed={viewMode === "grid"}
              onClick={() => setParam(FILTER_PARAMS.view, "grid", "grid")}
              className={`rounded-md p-1.5 transition-colors ${
                viewMode === "grid"
                  ? "bg-indigo-600 text-white"
                  : "text-ink-muted hover:text-ink-strong"
              }`}
            >
              <LayoutGrid className="h-4 w-4" />
            </button>
            <button
              type="button"
              aria-label="Table view"
              aria-pressed={viewMode === "table"}
              onClick={() => setParam(FILTER_PARAMS.view, "table", "grid")}
              className={`rounded-md p-1.5 transition-colors ${
                viewMode === "table"
                  ? "bg-indigo-600 text-white"
                  : "text-ink-muted hover:text-ink-strong"
              }`}
            >
              <List className="h-4 w-4" />
            </button>
          </div>
        </div>
      </div>

      <section
        aria-label="Application filters"
        className="grid grid-cols-1 gap-3 rounded-xl border border-line bg-surface p-4 sm:grid-cols-2 lg:grid-cols-6"
      >
        <div className="relative lg:col-span-2">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-subtle" />
          <input
            type="search"
            aria-label="Search applications"
            value={search}
            onChange={(e) => setParam(FILTER_PARAMS.search, e.target.value)}
            placeholder="Search by name, namespace, repo, or cluster..."
            className="w-full rounded-lg border border-control bg-canvas py-2 pl-9 pr-3 text-xs text-ink-strong transition-colors placeholder-hint"
          />
        </div>

        <Select
          aria-label="Filter by project"
          value={projectFilter}
          onChange={(value) => setParam(FILTER_PARAMS.project, value, ALL)}
          options={[
            { value: ALL, label: "All Projects" },
            ...projects.map((p) => ({ value: p, label: p })),
          ]}
        />

        <Select
          aria-label="Filter by cluster"
          value={clusterFilter}
          onChange={(value) => setParam(FILTER_PARAMS.cluster, value, ALL)}
          options={[
            { value: ALL, label: "All Clusters" },
            ...clusters.map((c) => ({ value: c, label: c })),
          ]}
        />

        <Select
          aria-label="Filter by sync status"
          value={syncFilter}
          onChange={(value) => setParam(FILTER_PARAMS.sync, value, ALL)}
          options={[
            { value: ALL, label: "All Sync Statuses" },
            ...syncStatuses.map((s) => ({ value: s, label: s })),
          ]}
        />

        <Select
          aria-label="Filter by health status"
          value={healthFilter}
          onChange={(value) => setParam(FILTER_PARAMS.health, value, ALL)}
          options={[
            { value: ALL, label: "All Health Statuses" },
            ...healthStatuses.map((h) => ({ value: h, label: h })),
          ]}
        />
      </section>

      {error && (
        <ApiErrorAlert error={error} onRetry={() => void refetch()} />
      )}

      {isLoading ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
          {Array.from({ length: 3 }).map((_, i) => (
            <Skeleton key={i} className="h-44" />
          ))}
        </div>
      ) : !data ? (
        // Failed initial load: the alert above is the whole story. Claiming
        // "No Applications visible to your identity" here would blame RBAC for
        // an API/network failure.
        null
      ) : filteredApps.length === 0 ? (
        <EmptyState
          size="lg"
          action={
            apps.length > 0 && filtersActive ? (
              <Button
                variant="secondary"
                size="sm"
                onClick={clearFilters}
                className="mt-3 px-3 py-1.5"
              >
                Clear filters
              </Button>
            ) : undefined
          }
        >
          <p>
            {apps.length === 0
              ? "No Applications visible to your identity."
              : "No Applications match the current filters."}
          </p>
        </EmptyState>
      ) : viewMode === "grid" ? (
        <div
          data-testid="applications-grid"
          className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3"
        >
          {filteredApps.map((app, index) => (
            <ApplicationCard
              key={`${app.namespace}/${app.name}`}
              app={app}
              listState={listState}
              index={index}
            />
          ))}
        </div>
      ) : (
        <div
          data-testid="applications-table"
          className="overflow-x-auto rounded-xl border border-line bg-surface"
        >
          <table className="w-full text-left text-xs">
            <thead className="border-b border-line bg-surface text-[11px] uppercase tracking-wider text-ink-muted">
              <tr>
                <th className="px-4 py-3">Application</th>
                <th className="px-4 py-3">Project</th>
                <th className="px-4 py-3">Sync Status</th>
                <th className="px-4 py-3">Health Status</th>
                <th className="px-4 py-3">Revision</th>
                <th className="px-4 py-3">Destination</th>
                <th className="px-4 py-3 text-right">Resources</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {filteredApps.map((app) => (
                <tr
                  key={`${app.namespace}/${app.name}`}
                  className="transition-colors hover:bg-elevated"
                >
                  <td className="max-w-[280px] px-4 py-3">
                    <Link
                      to={`/applications/${encodeURIComponent(app.namespace)}/${encodeURIComponent(app.name)}`}
                      state={listState}
                      className="block truncate font-semibold text-accent hover:underline"
                      title={`${app.namespace}/${app.name}`}
                    >
                      {app.namespace}/{app.name}
                    </Link>
                  </td>
                  <td className="max-w-[160px] truncate px-4 py-3 font-mono text-ink-body">
                    {app.project}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <SyncStatusBadge status={app.sync?.status} compact />
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <HealthStatusBadge status={app.health?.status} compact />
                  </td>
                  <td
                    className="px-4 py-3 font-mono text-ink-body"
                    title={app.sync?.revision ?? undefined}
                  >
                    {app.sync?.revision ? (
                      <CopyText
                        value={app.sync.revision}
                        display={shortRevision(app.sync.revision, 12)}
                        label="rendered revision"
                      />
                    ) : (
                      shortRevision(app.sync?.revision, 12)
                    )}
                  </td>
                  <td className="max-w-[200px] truncate px-4 py-3 font-mono text-ink-muted">
                    {app.destination.cluster}/{app.destination.namespace}
                  </td>
                  <td className="px-4 py-3 text-right font-mono text-ink-body">
                    {app.resourceCount}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
