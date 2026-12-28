---
name: new-adapter
description: Add an adapter for an external tool or service (Nmap, ZAP, OpenVAS, k6, Caldera, Sentinel, a DDoS-simulation provider) to Sentinel-RT.
argument-hint: "[tool name]"
---

# Add an adapter: $ARGUMENTS

1. Read `docs/design.md`, then `crates/nmap` as the model to follow.
2. Create `crates/<tool>/`. Its entry point takes `&JobPermit`.
3. Get the target from `permit.target()` and the caps from `permit.limits()`.
   Pass both to the tool as separate arguments, never through a shell string.
4. Refuse host names unless the tool needs one. If it does, resolve the name once,
   check the address, and pin it for the whole run.
5. Implement `RunningJob`. `stop` returns `Ok` only once the tool has really stopped,
   including any processes or containers it started.
6. Parse the tool's machine-readable output into typed results. A result that
   can't be parsed is an error, not an empty list of findings.
7. If the tool is missing or not configured, return an error that names what is needed.
   A mock goes behind an explicit `mock` setting and marks its output `synthetic: true`.
8. Test against recorded real output, including malformed output, and test that
   the kill switch ends a real run.
9. Cut text that the target controls to short plain ASCII before it is saved.
10. Add a command beside `sentinel scan`, and hold `State::scan_slot` while it runs. Then add
    a connector tool, the plugin's `SKILL.md`, `connector/manifest.json` and the README.
