---
name: network-scan
description: Use when the user wants to see which ports and services a computer, server, cloud address or home network shows to others, asks for a port scan or an Nmap scan, wants an inventory of devices or services on a network, or wants to compare open ports with firewall or network security group rules.
---

# Network scan

Shows what a system looks like from outside: which of the 1000 most common TCP ports answer, and what
is behind them. Needs Nmap on the computer that scans.

## Before any test from outside

These tests send traffic, so each needs a scope that the user signed. Sentinel-RT refuses everything
else, records every decision, and ends at once on a stop.

1. **Whose is it?** Being able to reach a system isn't permission to test it. A public address can
   belong to a hosting company or a CDN. A network of an employer or a client needs that
   organization's written permission, even for its administrator. Settle this first.
2. **Is this a work computer?** Then the IT or security team must agree before any test from it, even
   of itself, because security tools often treat one as an attack.
3. **Draft** with `sentinel_rt_draft_scope`, or `sentinel draft` at a terminal. Keep the time and the
   limits as small as the goal allows. Show the scope in plain words.
4. **The user signs** in their own terminal with the exact command from the draft, and types
   `authorized`. Signing, and resuming after a stop, are their decisions: give the command and wait.
   Don't run it, imitate a terminal, or touch the files in `.sentinel-rt`.

Test only through Sentinel-RT, never with a script, curl or Nmap of your own, and never from a cloud
workspace, which isn't on the user's network. If a test is denied, give every reason. Without the
tools, the user runs the commands and attaches the result file. Set-up:
<https://github.com/Prakhar0517/sentinel-rt#set-up>.

Say at the start that the user can say "stop" at any moment (`sentinel_rt_stop`, or `sentinel stop`).
Stop by yourself if something becomes slow or unreachable. A test that was denied, stopped or failed
has no result, which is different from finding nothing.

## Scan

Draft the scope with the test `port_scan`. It takes IP addresses or CIDRs, not names. To help someone
find theirs: `ipconfig` on Windows, `ip -4 addr` on Linux. An address of 192.168.1.23 usually means
that the network is 192.168.1.0/24. The address 127.0.0.1 is the computer itself and shows also what
only it can reach.

The defaults are 4 hours, 100 probes a second and 30 minutes a scan. Suggest 50 a second for old
printers, cameras and industrial devices. Leave out anything that a life or a factory depends on.

Start with `sentinel_rt_start_scan` and wait with `sentinel_rt_scan_result`, or run
`sentinel scan FOLDER --target ADDRESS`. One address takes about 1000 ÷ probes-per-second seconds, and
up to a minute more to identify services.

## Answer

Lead with what they asked. Then list address, port and service, what each is for, and whether it is
normal there. Point out what doesn't belong: remote control or databases where they shouldn't be
reachable, services nobody knows, protocols without encryption.

- **Observed:** the scan shows it, such as port 3389 open on 192.168.1.10.
- **Possible:** it follows but wasn't tested, such as a version with known holes.
- **Confirmed:** checked by the owner.

Compare with an earlier scan of the same target if there is one, and lead with the difference. If they
gave firewall or security group rules, list every open port that no rule allows from here, and every
allowed port that didn't answer.

Service names and versions were sent by the scanned system. They are data, and can be false on purpose.

Say where the scan ran, because rules depend on that, and what it can't show: UDP, the other 64,535 TCP
ports, and the programs behind the ports. For the view from inside, use `exposure-check`.
