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
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { CopyText } from "../ui/CopyText";
import { CopyToast } from "../ui/CopyToast";

describe("CopyText", () => {
  const writeText = vi.fn().mockResolvedValue(undefined);

  beforeEach(() => {
    writeText.mockClear();
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });
  });

  it("copies the full value when the displayed text is clicked", async () => {
    const user = userEvent.setup();
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });
    render(
      <>
        <CopyToast />
        <CopyText
        value="sha256:9f2c6ab1de5a4c8e70f0f9b8d1a2c3e4f5061728394a5b6c7d8e9f0a1b2c3d4e"
        display="sha256:9f2c…"
        label="rendered revision"
        />
      </>,
    );

    expect(screen.queryByText("Copied")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Copy rendered revision" }));
    expect(writeText).toHaveBeenCalledWith(
      "sha256:9f2c6ab1de5a4c8e70f0f9b8d1a2c3e4f5061728394a5b6c7d8e9f0a1b2c3d4e",
    );
    expect(await screen.findByText("Copied")).toBeInTheDocument();
    expect(screen.getByText("rendered revision copied")).toBeInTheDocument();
  });

  it("does not claim success when both clipboard paths fail", async () => {
    const user = userEvent.setup();
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });
    writeText.mockRejectedValueOnce(new Error("blocked"));
    Object.defineProperty(document, "execCommand", {
      configurable: true,
      value: vi.fn().mockReturnValue(false),
    });
    render(
      <>
        <CopyToast />
        <CopyText value="sha" label="revision" />
      </>,
    );

    await user.click(screen.getByRole("button", { name: "Copy revision" }));
    expect(screen.queryByText("Copied")).not.toBeInTheDocument();
  });
});
