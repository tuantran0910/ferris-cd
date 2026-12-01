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

import { GitBranch } from "lucide-react";
import type { ApplicationSummary } from "../../../api/types";
import { Card } from "../../../ui/Card";
import { CopyText } from "../../../ui/CopyText";
import { formatTimestamp, shortRevision } from "../../../utils/format";

/**
 * Third card of the source/destination summary: what the controller actually
 * rendered and applied, as opposed to what Git asks for.
 *
 * Revisions that resolve to a browsable commit are links; when the repo is not
 * HTTP(S) (SSH / local path) the same value renders as plain mono text, so a
 * missing link never hides data.
 */
export function SyncMetadata({ app }: { app: ApplicationSummary }) {
  // A multi-source pass reports one revision per declared source.
  // They are shown next to the composite revision above, because the whole
  // point of the list is answering "did the values repository move?" — a
  // question the composite digest alone cannot answer.
  const sources = app.source.sources ?? [];
  const perSource = app.sync?.revisions ?? [];
  // The block is gated on the *data*, not on the badge: a multi-source
  // application that has never synced (or whose spec has not been reconciled
  // yet) has no revisions to show, and rendering an empty `Source Revisions`
  // heading would look like a controller bug.
  const showPerSource = perSource.length > 0;

  return (
    <Card className="text-xs">
      <p className="flex items-center gap-1.5 font-semibold uppercase tracking-wider text-ink-muted">
        <GitBranch className="h-3.5 w-3.5 text-warning" aria-hidden="true" />
        Sync Metadata
      </p>
      <dl className="mt-3 space-y-1.5">
        <div className="flex min-h-6 items-center justify-between gap-3">
          <dt className="shrink-0 text-ink-subtle">Rendered Revision</dt>
          <dd
            className="min-w-0 break-all text-right font-mono text-ink"
            title={app.sync?.revision ?? undefined}
          >
            {app.sync?.revision ? (
              <CopyText
                value={app.sync.revision}
                display={shortRevision(app.sync.revision, 12)}
                label="rendered revision"
                className="justify-end font-mono"
              />
            ) : (
              shortRevision(app.sync?.revision, 12)
            )}
          </dd>
        </div>
        <div className="flex min-h-6 items-center justify-between gap-3">
          <dt className="shrink-0 text-ink-subtle">Last Synced Revision</dt>
          <dd
            className="min-w-0 break-all text-right font-mono text-ink"
            title={app.sync?.lastSyncedRevision ?? undefined}
          >
            {app.sync?.lastSyncedRevision ? (
              <CopyText
                value={app.sync.lastSyncedRevision}
                display={shortRevision(app.sync.lastSyncedRevision, 12)}
                label="last synced revision"
                className="justify-end font-mono"
              />
            ) : (
              shortRevision(app.sync?.lastSyncedRevision, 12)
            )}
          </dd>
        </div>
        <div className="flex min-h-6 items-center justify-between gap-3">
          <dt className="shrink-0 text-ink-subtle">Last Synced At</dt>
          <dd
            className="text-right font-mono text-ink"
            title={app.sync?.lastSyncedAt ?? undefined}
          >
            {formatTimestamp(app.sync?.lastSyncedAt)}
          </dd>
        </div>
      </dl>
        {showPerSource ? (
          <div
            data-testid="per-source-revisions"
            className="mt-1.5 border-t border-line-strong pt-1.5"
          >
            <p className="text-ink-subtle">Source Revisions</p>
            <ul aria-label="Source revisions" className="mt-1 space-y-1">
              {perSource.map((revision, index) => {
                // The API reports the revisions in `spec.sources` declaration
                // order, so the alias comes from the same index. A missing
                // entry (an older payload, or a source added since the last
                // pass) is labelled by position rather than dropped.
                const alias = sources[index]?.ref?.trim();
                return (
                  <li
                    key={`${alias ?? "source"}-${index}`}
                    data-testid={`source-revision-${index}`}
                    className="flex min-h-6 items-center justify-between gap-3"
                  >
                    <span className="shrink-0 font-mono text-ink-muted">
                      {alias ?? `source ${index + 1}`}
                    </span>
                    <span
                      className="min-w-0 break-all text-right font-mono text-ink"
                      title={revision}
                    >
                      <CopyText
                        value={revision}
                        display={shortRevision(revision, 12)}
                        label={`source ${alias ?? index + 1} revision`}
                        className="justify-end font-mono"
                      />
                    </span>
                  </li>
                );
              })}
            </ul>
          </div>
        ) : null}
    </Card>
  );
}
