---
name: check
description: Run every check a change to Sentinel-RT must pass before it is committed.
---

Run each command and report its real result. Fix failures at their cause; never
weaken a test or a lint to get past one.

1. `cargo fmt --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo test --workspace`
4. If `crates/governance` changed: `cargo mutants -p sentinel-governance --in-diff <diff file>`,
   and explain every surviving mutant.
5. If the plugin or connector changed: `claude plugin validate .` and
   `npx @anthropic-ai/mcpb validate connector/manifest.json`.
6. If an adapter, the connector or the governance crate changed: ask the `boundary-auditor` agent to review the diff.
