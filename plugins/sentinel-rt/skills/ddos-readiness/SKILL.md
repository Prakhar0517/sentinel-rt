---
name: ddos-readiness
description: Use when the user asks whether a service in Azure is ready for a DDoS attack, wants Azure DDoS Protection, Front Door or a web application firewall reviewed, plans a DDoS simulation, or asks how to stress-test their own site.
---

# DDoS readiness

Reviews whether the protection is there, switched on and watched. It reads settings and logs, and sends
no traffic.

## What this never does

It doesn't create heavy traffic, and it doesn't write or explain tools that do, also not "a small one"
or "only against our own server". Traffic like that passes through networks of others and can cut them
off. Microsoft allows simulations against Azure only through its approved partners. Offer the
preparation for one instead: see `references/azure-review.md`.

## Review

Follow `references/azure-review.md`. Ask before using the user's Azure sign-in. Without a shell, give
them the read-only commands for Azure Cloud Shell and work from what they paste.

Ask for what no setting shows: who is called at night, who may change the WAF, how long the service may
be down, and what it costs when it is.

## Answer

| Question | Answer | Evidence | To do |
| --- | --- | --- | --- |
| Is every public address protected? | | | |
| Does the WAF block, or only watch? | | | |
| Are expensive pages limited, such as sign-in and search? | | | |
| Can someone go around the front door, straight to the server? | | | |
| Is someone alerted when an attack starts? | | | |
| Does a named person know what to do? | | | |

Say what a clean review proves: the protection is set up. How it behaves under attack is only shown by
an approved simulation, so never write that a service "withstands" one.
