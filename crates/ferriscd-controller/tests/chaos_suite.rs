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

//! Compiles the workspace-level chaos test suite
//! (`tests/integration/chaos_suite.rs`) as a test target of `ferriscd-controller`.
//!
//! The workspace root is a virtual manifest (no root package), so its `tests/` directory is not a
//! Cargo test target of its own. Including the suite here gives both:
//!
//! * **Hermetic deterministic chaos tests** — run automatically under `cargo test --workspace`
//!   (and `cargo test -p ferriscd-controller --test chaos_suite`) with zero cluster dependency and
//!   zero timing sleeps.
//! * **Live `kind` chaos tests** — `#[ignore]`d and guarded by `assert_kind_context()`, invoked
//!   explicitly against a local `kind-*` cluster.

#[path = "../../../tests/integration/chaos_suite.rs"]
mod chaos_suite;
