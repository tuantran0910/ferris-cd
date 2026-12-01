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

import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ApiErrorAlert } from "../ui/ApiErrorBoundary";

describe("ApiErrorAlert cancellation", () => {
  it("renders nothing for a cancelled query", () => {
    const cancelled = new Error("cancelled");
    cancelled.name = "CancelledError";
    const { container } = render(<ApiErrorAlert error={cancelled} />);
    expect(container).toBeEmptyDOMElement();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("still renders a real failure", () => {
    render(<ApiErrorAlert error={new Error("boom")} />);
    expect(screen.getByRole("alert")).toBeInTheDocument();
  });
});
