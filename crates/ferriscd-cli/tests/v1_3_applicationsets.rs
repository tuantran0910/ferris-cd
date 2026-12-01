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

//! Compiles the workspace-level live `v1.3` `ApplicationSet` acceptance suite
//! (`tests/integration/v1_3_applicationsets.rs`) as a test target of this package.
//!
//! The workspace root is a virtual manifest (no root package), so its `tests/` directory is not a
//! Cargo test target of its own. Including the file here — inside the `ferriscd-cli` package, which
//! owns the `ferriscd` binary the suite starts (`CARGO_BIN_EXE_ferriscd`) — gives the live test a
//! real target. It is `#[ignore]`d, so `make gate` never needs a cluster.

#[path = "../../../tests/integration/v1_3_applicationsets.rs"]
mod v1_3_applicationsets;
