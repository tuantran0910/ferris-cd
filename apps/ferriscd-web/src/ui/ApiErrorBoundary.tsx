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

import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle, LogOut, RotateCcw } from "lucide-react";
import { ApiClientError } from "../api/client";
import { Button } from "./Button";

interface ApiErrorBoundaryProps {
  children: ReactNode;
  onReset?: () => void;
  onLogout?: () => void;
}

interface ApiErrorBoundaryState {
  error: Error | null;
}

export class ApiErrorBoundary extends Component<
  ApiErrorBoundaryProps,
  ApiErrorBoundaryState
> {
  override state: ApiErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ApiErrorBoundaryState {
    return { error };
  }

  override componentDidCatch(_error: Error, _info: ErrorInfo): void {
    // Error details are rendered in the fallback UI without logging bearer tokens.
  }

  private handleReset = () => {
    this.setState({ error: null });
    this.props.onReset?.();
  };

  override render(): ReactNode {
    const { error } = this.state;
    if (!error) {
      return this.props.children;
    }

    const isApiError = error instanceof ApiClientError;
    const statusLabel = isApiError
      ? `${error.status} ${error.code}`
      : "Unexpected UI Error";

    return (
      <div
        role="alert"
        className="mx-auto my-12 max-w-xl rounded-xl border border-rose-500/40 bg-surface p-6 shadow-xl motion-fade-in"
      >
        <div className="flex items-start gap-3">
          <div className="rounded-lg bg-rose-500/15 p-2 text-danger">
            <AlertTriangle className="h-5 w-5" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-base font-semibold text-ink-strong">
                Something went wrong
              </h2>
              <span className="rounded bg-rose-500/20 px-2 py-0.5 font-mono text-xs text-danger">
                {statusLabel}
              </span>
            </div>
            <p className="mt-2 break-words text-sm text-ink-body">
              {error.message || "An unexpected error occurred while rendering."}
            </p>
            <div className="mt-4 flex flex-wrap gap-2">
              <Button
                variant="primary"
                size="md"
                onClick={this.handleReset}
                icon={<RotateCcw className="h-3.5 w-3.5" />}
                className="font-medium"
              >
                Try Again
              </Button>
              {this.props.onLogout && (
                <Button
                  variant="secondary"
                  size="md"
                  onClick={() => {
                    this.setState({ error: null });
                    this.props.onLogout?.();
                  }}
                  icon={<LogOut className="h-3.5 w-3.5" />}
                >
                  Sign Out
                </Button>
              )}
            </div>
          </div>
        </div>
      </div>
    );
  }
}

export function ApiErrorAlert({
  error,
  onRetry,
}: {
  error: unknown;
  onRetry?: () => void;
}) {
  // A query cancelled by React Query (navigation, a fresher fetch) is not an
  // API failure and must not paint an error banner.
  if (
    error instanceof Error &&
    (error.name === "CancelledError" || error.name === "AbortError")
  ) {
    return null;
  }
  const apiError = error instanceof ApiClientError ? error : null;
  const message =
    error instanceof Error ? error.message : "Failed to load data from API.";
  // `status === 0` means the request never reached the server: showing
  // "HTTP_0 (HTTP 0)" would send the operator looking for an HTTP problem.
  const networkError = apiError !== null && apiError.status === 0;
  const heading = networkError
    ? "API Server Unreachable"
    : apiError
      ? `${apiError.code} (HTTP ${apiError.status})`
      : "API Request Failed";

  return (
    <div
      role="alert"
      className="rounded-xl border border-rose-500/40 bg-danger-tint p-4 text-sm text-danger motion-fade-in"
    >
      <div className="flex items-start justify-between gap-4">
        <div className="flex items-start gap-2.5">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-danger" />
          <div className="min-w-0">
            <p className="font-medium text-danger">{heading}</p>
            <p className="mt-0.5 break-words text-danger">
              {networkError
                ? "The FerrisCD API server could not be reached. Check the API Server URL and your connection, then retry."
                : message}
            </p>
          </div>
        </div>
        {onRetry && (
          <Button
            variant="danger"
            size="sm"
            onClick={onRetry}
            className="shrink-0"
          >
            Retry
          </Button>
        )}
      </div>
    </div>
  );
}
