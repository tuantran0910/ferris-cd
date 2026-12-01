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
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  type NodeProps,
  type NodeTypes,
  type NodeMouseHandler,
  type OnInit,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { AlertTriangle, GitFork, Table2 } from "lucide-react";
import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ResourceGraphView } from "../../api/types";
import { EmptyState } from "../../ui/EmptyState";
import { HealthStatusBadge, SyncStatusBadge } from "../../ui/StatusBadges";
import {
  buildResourceGraphElements,
  LARGE_GRAPH_THRESHOLD,
  type ResourceFlowNode,
} from "./dagreLayout";
import { ResourceInspector } from "./ResourceInspector";
import { ResourceTable } from "./ResourceTable";

function getNodeBorderClass(health: string, sync: string, isRoot: boolean): string {
  if (isRoot) {
    return "border-indigo-500/70 bg-surface shadow-indigo-500/10";
  }
  if (health === "Degraded" || health === "Missing") {
    return "border-rose-500/70 bg-surface";
  }
  if (sync === "OutOfSync") {
    return "border-amber-500/70 bg-surface";
  }
  if (health === "Progressing") {
    return "border-sky-500/70 bg-surface";
  }
  if (health === "Healthy") {
    return "border-emerald-500/60 bg-surface";
  }
  return "border-ink-subtle bg-surface";
}

const ResourceNodeCard = memo(function ResourceNodeCard({
  data,
  selected,
}: NodeProps<ResourceFlowNode>) {
  const borderClass = getNodeBorderClass(
    data.healthStatus,
    data.syncStatus,
    data.isRootApplication,
  );

  return (
    <div
      data-testid={
        data.isRootApplication ? "graph-root-node" : `graph-node-${data.key}`
      }
      className={`w-[264px] rounded-xl border-2 px-3 py-2.5 shadow-lg transition-colors ${borderClass} ${
        data.isRootApplication ? "cursor-default" : "cursor-pointer"
      } ${selected ? "ring-2 ring-indigo-400" : ""}`}
    >
      {data.isRootApplication ? null : (
        <Handle
          type="target"
          position={Position.Left}
          className="!h-2.5 !w-2.5 !border-0 !bg-transparent opacity-0"
        />
      )}
      <div className="flex items-center justify-between gap-2">
        <span className="truncate text-[10px] font-semibold uppercase tracking-wider text-accent">
          {data.kind}
        </span>
        {data.namespace && (
          <span className="truncate font-mono text-[10px] text-ink-muted">
            {data.namespace}
          </span>
        )}
      </div>
      <p
        className="mt-0.5 truncate text-sm font-semibold text-ink-strong"
        title={data.label}
      >
        {data.label}
      </p>
      <div className="mt-2 flex flex-wrap gap-1">
        <SyncStatusBadge status={data.syncStatus} compact />
        <HealthStatusBadge status={data.healthStatus} compact />
      </div>
      {data.hasChildren && (
        <Handle
          type="source"
          position={Position.Right}
          className="!h-2.5 !w-2.5 !border-0 !bg-transparent opacity-0"
        />
      )}
    </div>
  );
});

const nodeTypes: NodeTypes = {
  resourceNode: ResourceNodeCard,
};
const NARROW_QUERY = "(max-width: 640px)";
const FIT_VIEW = { padding: 0.2, maxZoom: 1 };
const PRO_OPTIONS = { hideAttribution: true };
const MINIMAP_STYLE = { background: "var(--color-surface)" };

const nodeColor = (node: ResourceFlowNode): string => {
  switch (node.data.healthStatus) {
    case "Degraded": return "var(--color-danger)";
    case "Healthy": return "var(--color-success)";
    case "Progressing": return "var(--color-info)";
    default: return "var(--color-ink-subtle)";
  }
};

export interface ResourceGraphProps {
  appNamespace: string;
  appName: string;
  graph: ResourceGraphView;
  onInspectDiff?: (resourceKey: string) => void;
}

export function ResourceGraph({
  appNamespace,
  appName,
  graph,
  onInspectDiff,
}: ResourceGraphProps) {
  const isLargeGraph = graph.nodes.length >= LARGE_GRAPH_THRESHOLD;
  const [narrowScreen, setNarrowScreen] = useState(
    () =>
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia(NARROW_QUERY).matches,
  );
  const [viewMode, setViewMode] = useState<"graph" | "table">(() =>
    isLargeGraph || narrowScreen ? "table" : "graph",
  );
  const [userPickedMode, setUserPickedMode] = useState(false);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const fitTimer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(fitTimer.current), []);
  useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const media = window.matchMedia(NARROW_QUERY);
    const onChange = () => setNarrowScreen(media.matches);
    onChange();
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, []);

  const onInit = useCallback<OnInit<ResourceFlowNode>>((instance) => {
    window.clearTimeout(fitTimer.current);
    // Wait for node measurement before fitting the right-most column.
    fitTimer.current = window.setTimeout(() => void instance.fitView(FIT_VIEW), 0);
  }, []);

  const onNodeClick = useCallback<NodeMouseHandler<ResourceFlowNode>>((_event, node) => {
    if (node.data.resource) setSelectedKey(node.data.resource.key);
  }, []);

  const selectedResource = useMemo(
    () =>
      selectedKey
        ? (graph.nodes.find((n) => n.key === selectedKey) ?? null)
        : null,
    [graph.nodes, selectedKey],
  );

  useEffect(() => {
    if (userPickedMode) {
      return;
    }
    // Follow the graph size until the operator makes an explicit choice: a big
    // app defaults to the table, and one that shrank back gets the canvas again
    // (otherwise it would sit on the table with no banner explaining why).
    setViewMode(
      graph.nodes.length >= LARGE_GRAPH_THRESHOLD || narrowScreen
        ? "table"
        : "graph",
    );
  }, [graph.nodes.length, narrowScreen, userPickedMode]);

  useEffect(() => {
    if (selectedKey && !graph.nodes.some((node) => node.key === selectedKey)) {
      // The inspected resource disappeared from a poll response: close the
      // inspector rather than leave a stale panel open on a vanished node.
      setSelectedKey(null);
    }
  }, [graph.nodes, selectedKey]);

  const handleSelectViewMode = (mode: "graph" | "table") => {
    setUserPickedMode(true);
    setViewMode(mode);
  };

  const layout = useMemo(
    () =>
      viewMode === "graph"
        ? buildResourceGraphElements(appNamespace, appName, graph, "LR")
        : { nodes: [], edges: [] },
    [appNamespace, appName, graph, viewMode],
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 text-xs text-ink-muted">
          <span className="font-medium text-ink">
            {graph.nodes.length} resources
          </span>
          <span>•</span>
          <span>
            Cluster:{" "}
            <code className="break-all text-ink-body">{graph.cluster}</code>
          </span>
          <span>•</span>
          <span>
            Namespace:{" "}
            <code className="break-all text-ink-body">{graph.namespace}</code>
          </span>
        </div>

        <div
          role="group"
          aria-label="Resource view mode"
          className="inline-flex rounded-lg border border-control bg-surface p-0.5"
        >
          <button
            type="button"
            onClick={() => handleSelectViewMode("graph")}
            aria-pressed={viewMode === "graph"}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
              viewMode === "graph"
                ? "bg-indigo-600 text-white"
                : "text-ink-body hover:text-ink-strong"
            }`}
          >
            <GitFork className="h-3.5 w-3.5" aria-hidden="true" />
            Graph View
          </button>
          <button
            type="button"
            onClick={() => handleSelectViewMode("table")}
            aria-pressed={viewMode === "table"}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
              viewMode === "table"
                ? "bg-indigo-600 text-white"
                : "text-ink-body hover:text-ink-strong"
            }`}
          >
            <Table2 className="h-3.5 w-3.5" aria-hidden="true" />
            Resource Table View
          </button>
        </div>
      </div>

      {isLargeGraph && (
        <div
          role="status"
          data-testid="large-graph-banner"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs text-warning motion-fade-in"
        >
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-warning" aria-hidden="true" />
            <span>
              Large application detected ({graph.nodes.length} resources &ge;{" "}
              {LARGE_GRAPH_THRESHOLD}). Defaulted to searchable Resource Table
              View for responsive navigation.
            </span>
          </div>
          {viewMode === "table" && (
            <button
              type="button"
              onClick={() => handleSelectViewMode("graph")}
              className="rounded border border-amber-500/50 bg-amber-500/15 px-2.5 py-1 text-xs font-medium text-warning transition-colors hover:bg-amber-500/25"
            >
              Switch to Graph View anyway
            </button>
          )}
        </div>
      )}

      {narrowScreen && !isLargeGraph && !userPickedMode && (
        <div
          role="status"
          data-testid="narrow-graph-hint"
          className="flex items-center gap-2 rounded-lg border border-line bg-elevated px-4 py-2 text-xs text-ink-muted"
        >
          <AlertTriangle className="h-4 w-4 shrink-0 text-ink-muted" aria-hidden="true" />
          <span>
            Narrow viewport: showing the searchable Resource Table. Switch to
            Graph View to see the topology.
          </span>
        </div>
      )}

      {graph.truncated && (
        <div
          role="status"
          className="flex items-center gap-2 rounded-lg border border-sky-500/40 bg-sky-500/10 px-4 py-2 text-xs text-info motion-fade-in"
        >
          <AlertTriangle className="h-4 w-4 shrink-0 text-info" aria-hidden="true" />
          <span>
            Graph response was truncated by the server&apos;s node limit (
            <code>MAX_GRAPH_NODES</code>).
          </span>
        </div>
      )}

      {graph.nodes.length === 0 ? (
        <EmptyState size="md">
          No tracked resources in inventory yet. Trigger a sync to reconcile
          this application.
        </EmptyState>
      ) : viewMode === "graph" ? (
        <div
          data-testid="resource-graph-canvas"
          className="h-[560px] w-full overflow-hidden rounded-xl border border-line bg-canvas"
        >
          <ReactFlow
            nodes={layout.nodes}
            edges={layout.edges}
            nodeTypes={nodeTypes}
            // The topology is a read-only view: no dragging (a drag is lost on
            // the next 10s poll anyway), no connecting, no edge editing.
            nodesConnectable={false}
            nodesDraggable={false}
            edgesFocusable={false}
            edgesReconnectable={false}
            fitView
            fitViewOptions={FIT_VIEW}
            minZoom={0.15}
            onInit={onInit}
            maxZoom={1.8}
            proOptions={PRO_OPTIONS}
            onNodeClick={onNodeClick}
          >
            <Background color="var(--color-elevated)" gap={20} />
            <Controls />
            {layout.nodes.length > 8 && (
            <MiniMap
              position="top-right"
              style={MINIMAP_STYLE}
              maskColor="var(--color-canvas)"
              nodeStrokeColor="var(--color-line-strong)"
              nodeColor={nodeColor}
            />
            )}
          </ReactFlow>
        </div>
      ) : (
        <ResourceTable
          nodes={graph.nodes}
          graph={graph}
          onSelect={setSelectedKey}
        />
      )}

      <ResourceInspector
        resource={selectedResource}
        appSyncStatus={graph.syncStatus}
        onClose={() => setSelectedKey(null)}
        onInspectDiff={
          onInspectDiff
            ? (key) => {
                setSelectedKey(null);
                onInspectDiff(key);
              }
            : undefined
        }
      />
    </div>
  );
}
