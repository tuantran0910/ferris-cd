# Copyright 2026 FerrisCD Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

.PHONY: fmt fmt-check lint test gate gate-fast kind-up kind-down test-integration test-integration-twice

KIND_CLUSTER_NAME := ferriscd-dev
KIND_CONTEXT := kind-$(KIND_CLUSTER_NAME)

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

lint:
	cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace

# Local Rust and offline benchmark gate. GitHub CI also checks deployment and web artifacts.
# The `crd generate --check` step is the deterministic CRD drift check:
# regenerating the committed manifests must be a no-op.
# The `opa-policy` lines compile and test the optional embedded Rego engine
# (`ferriscd-engine/opa-policy` -> `regorus`, and the controller wiring on top of it). It is
# default-off, so a feature build is the only way CI sees that code — and a policy engine that is
# never compiled in CI is a policy engine nobody has audited. The `ferriscd-cli` check is what keeps
# the feature reachable from the shipped binary (the image's `FERRISCD_FEATURES` build arg).
gate:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	K8S_OPENAPI_ENABLED_VERSION=1.35 cargo clippy -p ferriscd-engine --features test-utils,opa-policy --all-targets -- -D warnings
	K8S_OPENAPI_ENABLED_VERSION=1.35 cargo clippy -p ferriscd-controller --features opa-policy --all-targets -- -D warnings
	# Intra-doc links rot silently: `cargo doc` only warns by default, so a broken link in a public
	# API doc reaches the published docs. `-D warnings` makes it a gate failure instead.
	K8S_OPENAPI_ENABLED_VERSION=1.35 RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
	cargo run -q -p ferriscd-cli -- crd generate --check
	cargo run -q -p ferriscd-cli -- server openapi --check
	cargo test --workspace
	K8S_OPENAPI_ENABLED_VERSION=1.35 cargo test -p ferriscd-engine --features opa-policy
	cargo test -p ferriscd-controller --features opa-policy
	cargo check -p ferriscd-cli --features opa-policy
	# The sharded fleet harness has no Rust test target: its offline
	# self-test and fixture dry-run are what keep the partition math, the YAML and
	# the cardinality bound from rotting silently. They need `bash`, `git`, `ruby`
	# and `sed` (already required by the v1.0 harness and the release checks).
	./benchmarks/scale_250_sharded.sh --self-test
	@tmp=$$(mktemp -d); ./benchmarks/scale_250_sharded.sh --dry-run --apps 10 --results-dir "$$tmp"; rc=$$?; rm -rf "$$tmp"; exit $$rc

# Fast inner-loop check: formatting + lints only (no test run).
gate-fast:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings

kind-up:
	@if ! kind get clusters | grep -qx '$(KIND_CLUSTER_NAME)'; then \
		kind create cluster --config deploy/kind-config.yaml; \
	else \
		echo "kind cluster '$(KIND_CLUSTER_NAME)' already exists"; \
	fi
	kubectl config use-context $(KIND_CONTEXT)

kind-down:
	kind delete cluster --name $(KIND_CLUSTER_NAME)

test-integration:
	kubectl config current-context | grep -q '^kind-' || { echo "ABORT: non-kind context!"; exit 1; }
	cargo test --workspace -- --ignored --test-threads=1

# Idempotency check: the live suite must pass TWICE back-to-back on the same cluster.
# Each test still starts from its own `ClusterCleanup`, which deletes the `Application` and blocks
# on the target namespace delete, so the second run does NOT converge from the first run's
# `/status`. What this proves is idempotency against the leftovers that cleanup cannot remove — the
# CRDs (and any namespace the delete could not finish) — and that no test depends on a pristine
# cluster: a timing or ordering assumption that only holds on a first run shows up as a red second
# run.
test-integration-twice:
	kubectl config current-context | grep -q '^kind-' || { echo "ABORT: non-kind context!"; exit 1; }
	cargo test --workspace -- --ignored --test-threads=1
	cargo test --workspace -- --ignored --test-threads=1
