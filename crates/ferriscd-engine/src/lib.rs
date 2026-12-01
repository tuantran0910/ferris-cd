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

//! FerrisCD core GitOps engine: repository acquisition, manifest rendering,
//! GKNN inventory tracking, SSA diffing, sync wave planning, health evaluation,
//! the wave/hook state machine with bounded history and rollback, the
//! `AppProject` policy enforcer, and the `ApplicationSet` generators.

pub mod applicationset;
pub mod diff;
pub mod egress;
pub mod graph;
pub mod health;
pub mod inventory;
pub mod manifest;
pub mod policy;
pub mod repo;
pub mod sync;

/// Returns the default Server-Side Apply field manager identity for FerrisCD.
#[must_use]
pub fn default_field_manager() -> &'static str {
    "ferriscd"
}

/// Returns the FerrisCD API group re-exported from [`ferriscd_crd`].
#[must_use]
pub const fn crd_api_group() -> &'static str {
    ferriscd_crd::api_group()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_manager_and_crd_group_are_consistent() {
        assert_eq!(default_field_manager(), "ferriscd");
        assert_eq!(crd_api_group(), "ferriscd.io");
    }
}
