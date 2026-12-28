---
paths:
  - "crates/governance/**/*.rs"
---

# Governance core

- No async, network access, LLM calls or environment variables in this crate.
- `JobPermit` keeps private fields and gains no `Clone`, `Deserialize` or public
  constructor. The `compile_fail` examples in `lib.rs` guard this.
- Parse a target once, in `target.rs`. Reject anything two tools could read differently.
- Signed types are structs of strings, integers and ordered sets, with
  `deny_unknown_fields`. No floats, maps or `serde(flatten)`.
- Changing a signed type's fields or their order invalidates every signature
  already issued. Bump the version in that type's `Domain` tag and say so.
- Collect every denial reason. Don't return at the first.
- The emergency stop must work when keys, audit log or ledger are broken.
