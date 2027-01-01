# Sentinel-RT

Is this Windows server secure, and can you prove it? Ask Claude.

- **15 skills** teach Claude to check a Windows computer, explain its event logs, test systems from outside,
  plan the fixes and write the report. They work in every Claude app.
- **A small program** runs on your computer and does the checking: 99 checks and every event log of the last
  30 days. It changes nothing. Names of people and computers stay there: Claude sees stand-ins such as
  USER-1.
- **Tests from outside**, such as a port scan or a firewall test, run only within a scope that you signed in
  your own terminal. Only the port scan needs another program, [Nmap](https://nmap.org/download).

The desktop app and Claude Code start the program by themselves. If you added the plugin from GitHub, they
download it from this project's release first. It keeps check-ups, scopes and results in `Sentinel-RT`, and
its keys and audit log in `.sentinel-rt`, both in your home folder. It sends nothing anywhere except to the
addresses you signed for.

Test only systems you own or have written permission to test. On a computer of your employer or a client, ask
the responsible team first.

To install it in Claude Code:

```
/plugin install sentinel-rt --marketplace Prakhar0517/sentinel-rt
```

Start here: [the full guide](https://github.com/Prakhar0517/sentinel-rt#readme).
