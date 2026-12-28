# Reporting a security problem

Please don't describe it in a public issue. On GitHub, open **Security**, then **Report a
vulnerability**. If you don't see that, open an issue that says only that you found a security
problem, and we will agree on a private way to share it.

These are the most important to hear about:

- A way to scan an address that isn't in a signed scope.
- A way for an AI app or a scanned machine to sign a scope, lift an emergency stop, or change either.
- A scan that keeps running after an emergency stop, its deadline, or the end of the app that started it.
- A change to the audit log that `sentinel audit` doesn't notice.

The [known limits](docs/design.md#known-limits) are already understood. A new way past them is still
worth reporting.

Only the latest release gets fixes.
