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
import { act, renderHook } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { AuthProvider } from "../auth/AuthContext";
import { clearStoredToken, resetTokenMemoryCache, setStoredToken } from "../auth/tokenStorage";
import {
  selectApplicationsError,
  useApplicationStream,
} from "../features/applications/useApplicationStream";
import { createMockApiClient } from "./fixtures";

const encoder = new TextEncoder();
const frame = `event: applications\ndata: ${JSON.stringify({ items: [] })}\n\n`;
let nativeFetch: typeof fetch;

function wrapper({ children, bff = false }: { children: ReactNode; bff?: boolean }) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  const client = createMockApiClient(
    bff
      ? {
          getAuthConfig: async () => ({
            authMode: "oidc",
            issuer: "https://idp.example.com",
            clientId: "ferriscd",
            scopes: [],
            bffEnabled: true,
          }),
        }
      : {},
  );
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider clientOverride={client}>
        {children}
      </AuthProvider>
    </QueryClientProvider>
  );
}

/** A `text/event-stream` response whose producer controls when (and whether) frames arrive. */
function streamResponse(
  start: (controller: ReadableStreamDefaultController<Uint8Array>, signal?: AbortSignal) => void,
  signal?: AbortSignal,
): Response {
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      signal?.addEventListener("abort", () =>
        controller.error(new DOMException("aborted", "AbortError")),
      );
      start(controller, signal);
    },
  });
  return new Response(body, { status: 200 });
}

/** Advances fake time and flushes the promise/effect work it unblocks. */
async function tick(ms: number): Promise<void> {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

describe("selectApplicationsError", () => {
  it("drops a stale poll failure once the stream is live", () => {
    const failure = new Error("poll failed");
    expect(selectApplicationsError("polling", failure)).toBe(failure);
    expect(selectApplicationsError("connecting", failure)).toBe(failure);
    expect(selectApplicationsError("idle", failure)).toBe(failure);
    expect(selectApplicationsError("live", failure)).toBeNull();
    expect(selectApplicationsError("live", null)).toBeNull();
  });
});

describe("useApplicationStream liveness watchdog", () => {
  beforeEach(() => {
    nativeFetch = globalThis.fetch;
    resetTokenMemoryCache();
    setStoredToken("test-token");
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    globalThis.fetch = nativeFetch;
  });

  it("opens a live stream with only the browser cookie session", async () => {
    clearStoredToken();
    const fetchStream = vi.fn((_input: RequestInfo | URL, init?: RequestInit) =>
      Promise.resolve(
        streamResponse((controller) => controller.enqueue(encoder.encode(frame)), init?.signal ?? undefined),
      ),
    );
    globalThis.fetch = fetchStream;

    const { result, unmount } = renderHook(() => useApplicationStream(), {
      wrapper: ({ children }) => wrapper({ children, bff: true }),
    });
    await tick(0);
    expect(result.current.status).toBe("live");
    expect(fetchStream).toHaveBeenCalledTimes(1);
    const [url, init] = fetchStream.mock.calls[0]!;
    expect(String(url)).toMatch(/\/api\/v1\/applications\/stream$/);
    expect(init?.credentials).toBe("same-origin");
    expect(new Headers(init?.headers).has("authorization")).toBe(false);
    unmount();
  });

  it("aborts a half-open stream into the retry path and never retries after unmount", async () => {
    let calls = 0;
    globalThis.fetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).includes("/api/v1/applications/stream")) {
        calls += 1;
        if (calls === 1) {
          // One frame, then silence (a proxy black-holes the socket).
          return Promise.resolve(
            streamResponse((controller) => controller.enqueue(encoder.encode(frame)), init?.signal ?? undefined),
          );
        }
        return Promise.resolve(streamResponse(() => undefined, init?.signal ?? undefined));
      }
      return nativeFetch(input, init);
    }) as typeof fetch;

    const { result, unmount } = renderHook(
      () => useApplicationStream(true, { stallMs: 100 }),
      { wrapper },
    );

    await tick(0);
    expect(result.current.status).toBe("live");
    expect(calls).toBe(1);

    // Stall watchdog fires at ~100ms; the first retry backoff is 500-600ms.
    await tick(700);
    expect(calls).toBeGreaterThanOrEqual(2);
    expect(result.current.status).not.toBe("live");

    unmount();
    const afterUnmount = calls;
    await tick(120_000);
    expect(calls).toBe(afterUnmount);
  });

  it("does not abort a healthy stream that keeps sending frames", async () => {
    let calls = 0;
    globalThis.fetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).includes("/api/v1/applications/stream")) {
        calls += 1;
        return Promise.resolve(
          streamResponse((controller, signal) => {
            controller.enqueue(encoder.encode(frame));
            const timer = setInterval(() => controller.enqueue(encoder.encode(frame)), 20);
            signal?.addEventListener("abort", () => clearInterval(timer), { once: true });
          }, init?.signal ?? undefined),
        );
      }
      return nativeFetch(input, init);
    }) as typeof fetch;

    const { result, unmount } = renderHook(
      () => useApplicationStream(true, { stallMs: 250 }),
      { wrapper },
    );

    await tick(0);
    expect(result.current.status).toBe("live");

    // Three seconds of 20ms frames against a 250ms watchdog: never a false stall.
    await tick(3_000);
    expect(calls).toBe(1);
    expect(result.current.status).toBe("live");
    unmount();
  });
});
