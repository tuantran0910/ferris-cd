## Summary
<!-- Briefly describe what this PR changes and why. Link related issues if any. -->

## Changes
-

## Verification
<!-- List exact commands run and observed results. -->
- [ ] `make gate` (`fmt`, `clippy`, `RUSTDOCFLAGS="-D warnings" cargo doc`, CRD/OpenAPI drift checks, `cargo test --workspace`)
- [ ] Web UI checks (`npm run lint && npm run typecheck && npm test && npm run build`) — if applicable
- [ ] Helm / Kustomize validation (`helm lint`, `kustomize build`) — if applicable
- [ ] Live `kind` verification (with `^kind-` context guard) — if applicable

## Engineering Checklist
- [ ] Library crates keep `k8s-openapi` version features (`v1_35`) out of `[dependencies]`
- [ ] No `unwrap()` / `expect()` / `panic!()` in runtime code
- [ ] SSA defaults remain safe (`force: false`), `.status` stripped before apply, secrets and credentials redacted
- [ ] Regression tests added for behavior changes and bug fixes
