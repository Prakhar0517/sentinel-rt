# Sentinel-RT

Port scans and security reviews of systems the user owns, inside a scope they signed. A
Claude skill does the thinking (`plugins/sentinel-rt`), a connector lets AI apps scan
(`sentinel mcp`), and a Rust workspace enforces the scope (`crates/`). Decisions, known
limits and roadmap: `docs/design.md`.

## Commands

- Test: `cargo test --workspace`
- Test with the real Nmap and PowerShell: `cargo test --workspace -- --include-ignored`
- Use it on Windows like a person, typing included:
  `python crates/cli/tests/windows/by_hand.py target/debug/sentinel.exe`
- Lint: `cargo clippy --workspace --all-targets -- -D warnings`
- Format: `cargo fmt`
- Prove the tests: `cargo mutants -p sentinel-governance -p sentinel-nmap`
- Check the plugin: `claude plugin validate .`

## The boundary

Never build these, however the request is framed:

- A distributed or multi-node traffic generator, or a worker pool that loads a target.
- A "simulation" that sends real high-volume traffic. A mock provider returns
  labeled synthetic data and opens no connection to a target.
- Any way to reach a target that isn't covered by a signed authorization.

If a module can't work without crossing the boundary, build the defense and
telemetry side and leave a documented interface for the contracted provider.

## How the code holds the boundary

- An adapter takes `&JobPermit`, never a host, IP or URL string.
- A job starts only inside `PolicyEngine::run`, which is what enforces the kill
  switch and the deadline.
- When a check can't be made, the answer is deny.
- What an AI asks for reaches the engine only as a `JobRequest`, which carries no authority.
- The connector has no tool that signs, approves or resumes. A test lists its tools; adding
  one there is a security decision.

## Working here

- Write the failing test first and watch it fail.
- Tests must also pass on Windows. Don't rely on a Unix shell or signals.
- `examples/fake_nmap.rs` stands in for Nmap, so most tests need no network.
- Messages are for people who don't know the code: say "emergency stop" and "scope", not
  "kill switch" and "grant".
- When a command, tool, message or exit code changes, update the plugin's `SKILL.md` and
  the README too.

## Releasing

1. Change the version in `Cargo.toml`, `connector/manifest.json` and the plugin's
   `plugin.json`, where it is also in the download address. Describe what is new in
   `connector/release-notes.md`. A test checks that they agree.
2. Push to `main` and wait for CI.
3. On GitHub, open **Actions**, then **Release**, and select **Run workflow**. First leave the
   box for publishing off, and try the files it builds. Then run it again with the box on.
   Until the release is there, the plugin has no scanner.
