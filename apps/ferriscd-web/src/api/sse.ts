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

/**
 * Server-Sent Events client for the RBAC-filtered application snapshot feed.
 *
 * `EventSource` cannot attach an `Authorization` header, and a bearer token must never be placed in
 * a URL (access logs, proxies, `Referer`). This client therefore uses `fetch()` with a streaming
 * body and parses the SSE frames itself.
 */

import { ApiClientError } from "./client";
import type { ApplicationListView } from "./types";

export interface SseMessage {
  event: string;
  data: string;
}

/**
 * Incremental SSE frame parser. Chunks may split anywhere (including between `\r` and `\n`), so the
 * caller feeds decoded text and receives complete messages only.
 */
export class SseParser {
  private buffer = "";
  private event = "";
  private data: string[] = [];

  push(chunk: string): SseMessage[] {
    this.buffer += chunk;
    const messages: SseMessage[] = [];
    let newline = this.buffer.indexOf("\n");
    while (newline >= 0) {
      let line = this.buffer.slice(0, newline);
      this.buffer = this.buffer.slice(newline + 1);
      if (line.endsWith("\r")) {
        line = line.slice(0, -1);
      }
      if (line === "") {
        this.flush(messages);
      } else if (!line.startsWith(":")) {
        this.parseLine(line);
      }
      newline = this.buffer.indexOf("\n");
    }
    return messages;
  }

  private parseLine(line: string): void {
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) {
      value = value.slice(1);
    }
    if (field === "event") {
      this.event = value;
    } else if (field === "data") {
      this.data.push(value);
    }
  }

  private flush(messages: SseMessage[]): void {
    if (this.data.length === 0 && this.event === "") {
      return;
    }
    messages.push({ event: this.event || "message", data: this.data.join("\n") });
    this.event = "";
    this.data = [];
  }
}

export interface ApplicationStreamOptions {
  baseUrl: string;
  token: string | null;
  signal: AbortSignal;
  onSnapshot: (snapshot: ApplicationListView) => void;
  fetchImpl?: typeof fetch;
}

/** Builds the stream URL without ever putting credentials in it. */
export function applicationStreamUrl(baseUrl: string): string {
  return `${baseUrl.replace(/\/+$/, "")}/api/v1/applications/stream`;
}

function parseFrameJson(data: string): unknown {
  try {
    return JSON.parse(data);
  } catch {
    throw new ApiClientError(0, "InvalidStreamFrame", "The live update stream sent malformed JSON.");
  }
}

function isApplicationSnapshot(value: unknown): value is ApplicationListView {
  return typeof value === "object" && value !== null && "items" in value && Array.isArray(value.items);
}

/**
 * Opens one SSE connection and resolves when the server ends it.
 *
 * Rejects on a non-2xx response, a transport failure, or a terminal `error` frame so the caller can
 * apply its reconnect policy. Aborting `signal` rejects with the abort error (callers ignore it).
 */
export async function openApplicationStream(
  options: ApplicationStreamOptions,
): Promise<void> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const response = await fetchImpl(applicationStreamUrl(options.baseUrl), {
    headers: {
      Accept: "text/event-stream",
      ...(options.token === null ? {} : { Authorization: `Bearer ${options.token}` }),
    },
    cache: "no-store",
    credentials: "same-origin",
    signal: options.signal,
  });

  if (!response.ok) {
    throw new ApiClientError(
      response.status,
      response.status === 401 ? "Unauthorized" : `HTTP_${response.status}`,
      response.status === 401
        ? "Authentication required. Please sign in again."
        : `The live update stream failed with HTTP ${response.status}.`,
    );
  }
  if (!response.body) {
    throw new ApiClientError(0, "StreamingUnsupported", "This browser cannot read the live update stream.");
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const parser = new SseParser();

  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) {
        return;
      }
      const text = decoder.decode(value, { stream: true });
      for (const message of parser.push(text)) {
        if (message.event === "applications") {
          const snapshot = parseFrameJson(message.data);
          if (!isApplicationSnapshot(snapshot)) {
            throw new ApiClientError(0, "InvalidStreamFrame", "The live update stream sent an invalid snapshot.");
          }
          options.onSnapshot(snapshot);
        } else if (message.event === "error") {
          const body = parseFrameJson(message.data) as {
            error?: { code?: unknown; message?: unknown };
          } | null;
          throw new ApiClientError(
            0,
            typeof body?.error?.code === "string" ? body.error.code : "StreamError",
            typeof body?.error?.message === "string"
              ? body.error.message
              : "The live update stream reported an error.",
          );
        }
      }
    }
  } finally {
    reader.cancel().catch(() => undefined);
  }
}
