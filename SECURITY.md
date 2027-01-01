# Reporting a security problem

Please don't describe it in a public issue. On GitHub, open **Security**, then **Report a
vulnerability**. If you don't see that, open an issue that says only that you found a security
problem, and we will agree on a private way to share it.

These are the most important to hear about:

- A way for a check-up to change something on the computer, or to gain rights for someone who has none.
- A real name or address in something that Claude gets to see about a check-up.
- Text from an event log or a program name that becomes code in a report.
- A change to a saved check-up that `sentinel verify` doesn't notice.
- A way to test an address that isn't in a signed scope.
- A way for an AI app or a scanned machine to sign a scope, lift an emergency stop, or change either.
- A test that keeps running after an emergency stop, its deadline, or the end of the app that started it.
- A change to the audit log that `sentinel audit` doesn't notice.

The [known limits](docs/design.md#known-limits) are already understood. A new way past them is still
worth reporting.

Only the latest release gets fixes.
