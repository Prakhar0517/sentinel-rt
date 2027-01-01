---
name: website-check
description: Use when the user wants to check the security of a website or web server they own, its certificate, TLS or HTTPS, security headers, cookies or redirects, or asks why a browser or a scanner complains about a site. Not for finding holes in the site's own code.
---

# Website check

Opens a site like a visitor, at most 8 connections, and checks how it is set up: certificate,
encryption, redirect to HTTPS, protective headers, cookies, and what it tells about itself.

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

## Check

Draft the scope with the test `website_check`. Here a name such as shop.example.com is allowed. Every
name is a site of its own, so www and the bare name both need checking. Then run
`sentinel_rt_website_check`, or `sentinel website-check FOLDER`.

If the site sends visitors to another site, that one was not checked. It needs its own place in a scope.

## Answer

1. **Can visitors trust the connection?** The certificate, when it ends, and the encryption. A
   certificate that ends within 30 days comes first.
2. **What failed,** each with the evidence, what someone could do with it, and the exact setting for
   their web server or CDN. Ask which one they use if the answer doesn't show it.
3. **What is fine,** in one line.

A content security policy can break a site. Suggest it in report-only mode first, and say where the
reports show up. HSTS can't be taken back quickly, so suggest a short time first.

Say what this doesn't cover: sign-in, forms, the site's own code and its plugins. For those the site
needs a review of its code or a test by a specialist.
