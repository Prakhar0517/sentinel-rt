---
name: firewall-test
description: Use when the user wants to test whether a firewall, network security group or segmentation really blocks and allows what it should, sent a rule change and wants proof that it works, or asks to send a few packets to see what gets through.
---

# Firewall test

Compares what a firewall should do with what it does. It tries each port that the user names once, with
a normal connection or one small labeled packet, from the computer where it runs. Needs no other
program.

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

## Choose the ports

Draft the scope with the test `firewall_test`, for single IP addresses. Then agree two lists, at most 50
ports together:

- **Should be open to this computer,** because the rule says so.
- **Should be blocked for this computer.** Pick what would hurt most if it were open: 22, 135, 139, 445,
  1433, 3306, 3389, 5432, 5985.

Take them from the rules or the design, not from a guess. Name UDP ports as 53/udp. Put at least one
port that should be open into the test: if nothing at all answers, silence proves nothing.

Run it from where it matters. A rule for "from the user network" can only be tested from there. Testing
a computer from itself shows almost nothing.

Run `sentinel_rt_firewall_test`, or
`sentinel firewall-test FOLDER --open 443 --blocked 3389,445,161/udp`.

## Answer

| Port | Should be | What happened | Verdict |
| --- | --- | --- | --- |

Lead with what is **not as expected**, and what it means: a port that should be blocked and answers is a
hole, one that should be open and doesn't is an outage. Use the words of the result. It says
**unclear** when the answer proves nothing, such as silence on UDP or a refusal, which can come from the
computer behind the firewall. Keep "unclear" as it is.

For a hole, say which rule to look for. After the change, run the same test again and show both results.
