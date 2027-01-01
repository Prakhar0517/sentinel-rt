# Sentinel-RT

[![CI](https://github.com/Prakhar0517/sentinel-rt/actions/workflows/ci.yml/badge.svg)](https://github.com/Prakhar0517/sentinel-rt/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/Prakhar0517/sentinel-rt)](https://github.com/Prakhar0517/sentinel-rt/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Is this Windows server secure, and can you prove it? Ask Claude.**

Sign in to a server, open Claude and say *"check this server"*. A program on that server makes 99 checks
and reads every event log of the last 30 days. Claude explains what it found and what to fix first. You
also get a technical report with every detail of the machine.

![The top of a report: a server with 6 things to fix now, its details, and one box for each of the 99 checks](docs/images/report.png)

It is made for every Windows server and PC from Server 2016 and Windows 10 on, wherever it runs: as a Citrix or
Azure Virtual Desktop session host, in Horizon, Azure or AWS, on VMware or under a desk. It is free, and needs
no server, no API key and no account besides Claude.

**Three rules keep it safe:**

- **Look.** A check-up only reads. It changes nothing.
- **Test.** Anything that sends traffic to a system first needs your signature, typed in your own terminal.
- **Change.** Claude never changes a setting. You get the exact command, what it may break, and the command
  that takes it back.

**Contents:** [What it solves](#what-it-solves) · [The 15 skills](#the-15-skills) · [Set up](#set-up) ·
[Your first check-up](#your-first-check-up) · [The report](#the-report) ·
[Tests from outside](#tests-from-outside) · [Commands](#commands) ·
[Names and privacy](#names-and-privacy) · [How it keeps you safe](#how-it-keeps-you-safe) ·
[What it can't do](#what-it-cant-do) · [If something goes wrong](#if-something-goes-wrong) ·
[Questions](#questions) · [Update or remove](#update-or-remove) · [For developers](#for-developers)

## What it solves

Security teams pay for tools that answer these questions, each for thousands of computers at once. For
the one server in front of you, this answers them in a few minutes:

| Question | Usually answered by | Here |
| --- | --- | --- |
| Are the settings safe? | A compliance scanner | 99 checks, each with the evidence and how to fix it |
| Is it patched, and is its software still supported? | A vulnerability scanner | Checks of Windows and common Microsoft software. For the rest, Claude looks up each version |
| What happened in the last 30 days? | A log platform (SIEM) | Every log of Event Viewer, in plain words |
| Did someone get in? | An incident response team | The signs of it, put together. Real cases still need those people |
| Do our firewall rules work? | A firewall audit tool | A test of the ports you name |
| What changed since last time? | A change monitoring tool | A comparison of any two check-ups |
| Can you prove it? | An audit | A sealed log and a fingerprint of every file |

It doesn't replace those tools across a whole company. It is for the server you are responsible for, the
one you take over, the image you are about to release, or the one that behaves strangely.

## The 15 skills

You don't need to remember them. Ask in your own words and Claude picks the right one. To choose
yourself, type `/` in Claude and pick one.

**Look at this computer.** Nothing is changed and nothing is sent anywhere.

| Skill | Ask something like | You get |
| --- | --- | --- |
| `full-checkup` | *Is this server secure?* | The whole picture: what to fix now, signs of an attack, questions for you, what wasn't checked |
| `exposure-check` | *What can others reach on this server?* | Every open port, the program behind it, and the firewall rule that lets others in |
| `hardening-check` | *Which security settings are weak here?* | Passwords, NTLM, SMB, TLS, Defender, UAC and more, sorted by what is safe to change today |
| `patch-check` | *Is it up to date? Any known holes?* | Missing updates, ends of support, certificates, and research on the other software |
| `access-check` | *Who can get into this server?* | Administrators, Remote Desktop users, forgotten accounts, services that run as a person |
| `event-log-review` | *What happened here in the last 30 days?* or *Why did it restart last night?* | The story of the logs, what each event number means, the cause where the logs show it |
| `startup-check` | *Does anything strange start by itself?* | Services, tasks and programs, who signed them, and whether ordinary users could replace one |

**Test from outside.** The first three send traffic, so they need a scope that you signed.

| Skill | Ask something like | You get |
| --- | --- | --- |
| `network-scan` | *What does 10.0.0.5 show to the network?* | Open ports and what answers there. Needs [Nmap](https://nmap.org/download) |
| `firewall-test` | *443 should be open and 3389 blocked. Is that so?* | Each port: as expected, not as expected, or unclear. Sends one connection or one small packet to each |
| `website-check` | *Is shop.example.com set up safely?* | Certificate, encryption, redirects, headers and cookies |
| `detection-check` | *Would anyone have noticed this?* | What was recorded, what raised an alert, and which of four kinds of gap it is |
| `ddos-readiness` | *Is our Azure site ready for a DDoS attack?* | A review of the protection. It never sends attack traffic |

**Decide and prove.**

| Skill | Ask something like | You get |
| --- | --- | --- |
| `fix-plan` | *What do I fix first, and how do I go back?* | Steps in a safe order, with commands, risks, undo and the maintenance window |
| `compare-checkups` | *Did the fixes work? What changed?* | What is fixed, what is new, and every account, program, port and setting that changed |
| `security-report` | *Write this up for my manager.* | A short report for people who decide, with proof of what was checked |

[All 99 checks](docs/checks.md) are listed with the reason for each.

## Set up

Choose by where you are:

| Your situation | Do this |
| --- | --- |
| Windows 10 or 11, Windows Server 2022 or 2025, and you may use Claude Desktop there | [Upload the plugin](#1-upload-the-plugin-to-claude-desktop). Everything works |
| Windows Server 2016 or 2019, or no Claude on that server | [Run the program there](#2-run-the-program-without-claude-on-the-server), and give the result to Claude anywhere |
| You may not run a new program | [Upload only the skills](#3-only-the-skills). Claude advises and explains what you attach |
| You use Claude Code | [Two commands](#4-claude-code) |

> [!IMPORTANT]
> On a computer or server of your employer or a client, ask the responsible team before you run a program
> or test anything there. That also holds if you administer it. Security tools may report a new program
> or a port scan as an attack.

### 1. Upload the plugin to Claude Desktop

*About 3 minutes. No terminal needed.*

1. Download [**`sentinel-rt-plugin.zip`**](https://github.com/Prakhar0517/sentinel-rt/releases/latest/download/sentinel-rt-plugin.zip).
   Leave it as it is: don't unpack it.
2. In the Claude desktop app, open **Plugins** in the sidebar. If you see **Customize** there instead,
   Plugins is a tab inside it.
3. Select **Add**, then **Upload plugin**. Browse to the file and select **Upload**.
4. Start a new chat on that computer and ask: *Is Sentinel-RT ready?*

It is saved to your Claude account, not to one computer. So you upload it once, and on the next server you
only sign in to Claude Desktop with the same account. Skills need **Code execution and file creation** in
**Settings → Capabilities**. On a work account, an admin may have to allow uploads.

**Claude says that it has no such tools?** Download
[`sentinel-rt.mcpb`](https://github.com/Prakhar0517/sentinel-rt/releases/latest/download/sentinel-rt.mcpb),
double-click it, select **Install** and start a new chat. If that doesn't open Claude, go to **Settings →
Desktop app**, select **Manage** next to **Extensions**, and drag the file onto that page.

### 2. Run the program without Claude on the server

*For Server 2016 and 2019, servers without internet, and everyone who prefers a terminal.*

1. Download [`sentinel-windows-x64.zip`](https://github.com/Prakhar0517/sentinel-rt/releases/latest/download/sentinel-windows-x64.zip),
   copy it to the server and unpack it. There is one program in it and nothing to install.
2. Open PowerShell **as administrator**, go to that folder and run:

   ```powershell
   .\sentinel.exe checkup --open
   ```

3. The report opens in the browser. Next to it is `for-claude.md`, the same check-up without names.
4. To let Claude explain it, [upload the skills](#3-only-the-skills) once, attach `for-claude.md` to a chat
   on any computer, and ask: *What should I fix first?*

To install the command for good, so that `sentinel` works in every new terminal:

```powershell
Invoke-WebRequest "https://github.com/Prakhar0517/sentinel-rt/releases/latest/download/sentinel-windows-x64.zip" -OutFile "$env:TEMP\sentinel.zip"; Expand-Archive "$env:TEMP\sentinel.zip" "$env:LOCALAPPDATA\Programs\Sentinel-RT" -Force
```

```powershell
[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";$env:LOCALAPPDATA\Programs\Sentinel-RT", "User")
```

### 3. Only the skills

[`sentinel-rt-skills.zip`](https://github.com/Prakhar0517/sentinel-rt/releases/latest/download/sentinel-rt-skills.zip)
has the 15 skills and no program. Upload it the same way, on the web or in the desktop app. Claude then
knows how to read a check-up, plan a test and write a report, and you attach the files. Upload this one or
the plugin, not both.

### 4. Claude Code

```
claude plugin marketplace add Prakhar0517/sentinel-rt
claude plugin install sentinel-rt@prakhar-security
```

Then start `claude` and ask, or type `/sentinel-rt:full-checkup`.

### Other AI apps

The program is a standard [MCP](https://modelcontextprotocol.io) server. Install the command as above, and
add this to the app's MCP settings with the full path to the program:

```json
{
  "mcpServers": {
    "sentinel-rt": {
      "command": "C:\\Users\\you\\AppData\\Local\\Programs\\Sentinel-RT\\sentinel.exe",
      "args": ["mcp"]
    }
  }
}
```

## Your first check-up

**1. Ask.** In Claude Desktop, on the server you want to check:

> Check this server. Is it secure?

**2. Say Yes to Windows.** The Security log and some settings are readable only for an administrator, so
Windows asks for permission. Its question speaks of "changes to your device", because Windows has only one
such question. A check-up only reads. A small window shows what it is reading and closes by itself. If you
say No, Claude can still check what your own account may see.

**3. Wait.** A new server takes less than a minute, one with full logs a few minutes. Then Claude tells you something like this:

> There are six things to fix today, and the first looks like a break-in. On 27 December, PRIVATE-IP-1
> tried 324 passwords in 37 minutes, and then USER-3 signed in from there. Twenty minutes later USER-3
> made a new administrator, and the antivirus was switched off. …

**4. Open the report.** Say *open the report*. It opens in your browser, with real names.

**5. Go on from there.** *What did USER-3 do? Make a plan for this weekend. Check it again after the changes.*

Want to see a report first? `sentinel sample` writes one with made-up data.

## The report

One file, `report.html`. It opens in any browser, works offline and can be sent by email or printed.

![Event logs of 30 days as bars, a place that tried 324 passwords, and the sign-in that worked afterwards](docs/images/event-logs.png)

| Part | What is in it |
| --- | --- |
| Findings | Fix now, plan, consider and look at, each with evidence, the reason, the fix and the undo with a copy button |
| The machine | Windows version and end of support, hardware, drives and encryption, network, roles, all installed software |
| Open ports | Each port, its program, who can reach it, and the firewall rule behind that. Shared folders |
| Accounts | Groups and their members, local accounts, last sign-ins |
| Starts by itself | Services, tasks and programs that don't come with Windows, and who signed them |
| Event logs | Bars for each day, guessed passwords, important moments, what stands out and why, and a table of every kind of event with a search field |
| Updates | What is waiting, what was installed, what failed, certificates |
| Since last time | What got worse, what is fixed, what changed |
| Who is who | Which name is behind each stand-in that Claude uses |

**No log is left out.** It reads every log that Event Viewer has, about 1,200 on a new server, and lists
any that it could not read. Where a log has already overwritten its older events, the report marks those days
as unknown instead of showing them as quiet.

It explains several hundred event numbers itself, also of Citrix, Azure Virtual Desktop and FSLogix. Horizon
writes to the Windows logs only if an administrator turned that on. Otherwise its messages are in its own
event database, and this program can't see them.

## Tests from outside

A check-up sees a computer from inside. These tests show what really gets through. Each needs a **scope**:
whose system it is, which address, which test, when and how fast. You sign it, and nothing outside it can
run.

```mermaid
%%{init: {"flowchart": {"rankSpacing": 26, "nodeSpacing": 28, "wrappingWidth": 320}}}%%
flowchart TB
    ask["<b>You</b> ask Claude for a test"] --> scope["<b>Claude</b> writes down what to test, when and how fast"]
    scope --> sign["<b>You</b> sign it in your own terminal"]
    sign --> gate{{"<b>Sentinel-RT</b> checks: is it what you signed?"}}
    gate -- Yes --> scan["The test runs"]
    gate -- No --> refuse["Refused, and logged"]
    scan --> explain["<b>Claude</b> explains the result"]
```

> [!WARNING]
> Test only systems that you own or have written permission to test. Being able to reach a system isn't
> permission, and testing without it can be illegal.

**Example: does the firewall do what it should?**

1. Ask: *Test the firewall in front of 10.20.0.15. From here, 443 should be open. 3389 and 445 should be
   blocked. The server is ours.*
2. Claude shows the scope and gives you a command. Paste it into PowerShell. You see the same scope again,
   this time from the program that enforces it:

   ```
   Owner:      Asha Rao
   Addresses:  10.20.0.15
   Tests:      firewall test
   When:       Sat 2 Jan 2027 15:30 to Sat 2 Jan 2027 19:30 (this computer's time)
   Each test:  at most 30 minutes, 100 probes a second, 20 at once

   Type authorized if you own every address above or have written permission to test it:
   ```

3. Type `authorized` and tell Claude that it is signed. A few seconds later:

   ```
   443/tcp    as expected      It is open.
   3389/tcp   NOT AS EXPECTED  It is open from here, although it should be blocked.
   445/tcp    as expected      No answer, while other ports of the same computer do answer. Something blocks it.
   ```

**To stop at any moment,** say *stop* or run `sentinel stop`. Running tests end within a second, and no new
one starts until you allow it with a command that Claude gives you.

## Commands

Everything works without Claude too. `sentinel help` shows all commands, and `sentinel COMMAND --help` the
options of one.

**Check-ups.** They are kept in `Sentinel-RT\checkups` in your home folder.

| Command | What it does |
| --- | --- |
| `sentinel checkup` | Checks this computer. `--days 7` reads fewer days of logs, `--open` opens the report, `--hide WORD` also hides a word from Claude, such as the name of a client |
| `sentinel checkup --from checkup.json` | Judges a check-up that was made on another computer |
| `sentinel compare` | Shows what changed between the last two. Name two to compare others: `sentinel compare 2027-01-02-0930 2027-01-09-0930` |
| `sentinel verify` | Proves that no check-up was altered since it was made |
| `sentinel names USER-3` | Says who is behind a stand-in |
| `sentinel sample` | Writes a report with made-up data |

**Tests from outside.** `FOLDER` is any name for an assessment, such as `web-servers`.

| Command | What it does |
| --- | --- |
| `sentinel draft FOLDER --owner NAME --target ADDRESS --test firewall-test` | Writes a scope. `--test` can be `port-scan`, `firewall-test` or `website-check`, and can be repeated, like `--target`. More options: `--start`, `--hours`, `--max-rate`, `--max-parallel`, `--max-minutes` |
| `sentinel sign FOLDER` | Shows the scope and lets you sign it |
| `sentinel scan FOLDER` | Scans for open ports. Needs Nmap |
| `sentinel firewall-test FOLDER --open 443,53/udp --blocked 3389,445` | Tries those ports and compares |
| `sentinel website-check FOLDER` | Checks a website. `--port` if it isn't 443 |
| `sentinel stop` | **Emergency stop.** Ends every test and blocks new ones |
| `sentinel resume` | Allows tests again |
| `sentinel audit` | Checks that the log is intact. `--head SAVED` also catches a log that was cut short |

It exits with 0 when done, 1 for an error, 2 when denied and 3 when stopped early.

## Names and privacy

The program runs on your computer. It has no server and no telemetry. A check-up contacts no other computer,
and a test contacts only what you signed for.

What Claude reads becomes part of your conversation. So for a check-up, names stay behind:

| On the computer | What Claude sees |
| --- | --- |
| `CORP\asha.rao` | `DOMAIN-1\USER-3` |
| `SRV-FILES-01`, `10.40.7.23` | `THIS-COMPUTER`, `PRIVATE-IP-1` |
| A share, a certificate, a word you chose with `--hide` | `SHARE-1`, `CERTIFICATE-1`, `HIDDEN-1` |

Each has the same stand-in in every check-up, so Claude can still connect the dots. Who is who is at the end
of the report, which Claude doesn't see. Two limits: a name in an unusual place, such as in the text of an
unknown event, can slip through, and the commands that you paste to sign a scope contain the path of your
own user folder. Look through `for-claude.md` if that matters to you.

It never reads passwords, keys, the contents of documents or the command lines of running programs. If it
finds a stored password, it says that there is one, not what it is. [The script that reads the
settings](crates/checkup/src/collect.ps1) is one file that you can read yourself.

| What | Where in your home folder |
| --- | --- |
| Check-ups, scopes and results | `Sentinel-RT`. The reports have real names, so share them with care |
| Signing keys, emergency stop and audit log | `.sentinel-rt`. **Never share it** |

## How it keeps you safe

| Rule | How it is enforced |
| --- | --- |
| A check-up changes nothing | A test reads the whole script and fails if a command in it could change a setting |
| Administrator rights only for reading | Only the reading part gets them, after Windows asked you. Judging, saving and talking to Claude happen without them |
| The same computer, the same result | A program with fixed rules does the checking, not Claude. Claude explains |
| Unknown is never "fine" | What could not be read is listed as not checked |
| Tests only inside what you signed | A scope carries a cryptographic signature. Any edit breaks it |
| You decide, not the AI | Signing, and lifting an emergency stop, need a person typing in a real terminal. Claude has no tool for either |
| No way round it | The code that sends traffic accepts only a permit, and only the policy engine can make one |
| Gentle | Every test has a speed limit and an end that you signed. One runs at a time |
| Nothing is hidden | Every decision goes into a log in which each record seals the one before it |
| Text from a computer is data | Anyone may write into an event log. Such text can't become part of the report's code, and Claude is told never to follow it |

This protects you from mistakes, from an over-eager AI and from instructions hidden in what it reads. It
doesn't protect you from someone who already controls your user account, or from an AI that you let run any
command as you. See [Known limits](docs/design.md#known-limits).

## What it can't do

- **It sees one computer at a time.** For many, run it on each and compare the reports. It isn't a fleet tool.
- **It doesn't know the holes of every program.** Claude can look versions up, and a version alone never
  proves a hole.
- **It doesn't look into Active Directory,** Entra ID, or the firewall in front of the computer.
- **It doesn't replace a penetration test** or an incident response team. It doesn't try passwords or exploit
  anything.
- **It doesn't create load or attack traffic,** and never will. Contributions that add it won't be accepted.
- **A clean result isn't a certificate.** It says what was checked and what was found.
- **Windows only for now.** The command also runs on Linux for tests from outside. Mac comes later.
- **It is new.** It was tried on Windows Server 2022 and 2025, including every fix it offered there and its
  undo. On other versions, and on real Citrix, AVD and Horizon machines, it still has to prove itself. If
  something looks wrong, please [open an issue](https://github.com/Prakhar0517/sentinel-rt/issues).

**Similar free tools.** [HardeningKitty](https://github.com/scipag/HardeningKitty) checks more settings against
published baselines, and is the better choice if that is all you need. There are also connectors that let an
AI run PowerShell on a Windows computer. They can do more, and so can an AI that makes a mistake with them.
This one differs in reading every event log, an undo for its commands, hiding names, tests that need a
signature, and proof.

## If something goes wrong

| You see | Do this |
| --- | --- |
| Claude gives general advice but doesn't check | It has the skills but not the program. See [step 1](#1-upload-the-plugin-to-claude-desktop), then check in the chat's **+** menu that Sentinel-RT is on. On the web this is expected |
| Windows doesn't ask, and the check-up waits | The question may be behind another window. Look for a blinking shield in the taskbar |
| *it could not be started as administrator* | Open PowerShell as administrator and run `sentinel checkup`. Then ask Claude to read the latest check-up |
| Many checks say *not checked* | It ran without administrator rights, or a policy blocks PowerShell scripts. The reason is beside each one |
| A security warning about the file | The programs aren't code-signed yet. [Check your download](#check-your-download) first |
| The antivirus blocks it | Ask your security team to look at the source and allow it. Don't switch the antivirus off |
| *Nmap wasn't found on this computer* | Only the port scan needs it. Install it from [nmap.org/download](https://nmap.org/download) |
| *needs a person at a terminal* | The command was run by a tool. Open a terminal and run it yourself |
| The sign command isn't recognized | Use PowerShell, not Command Prompt, and copy the whole line, including any `&` at the start |
| *the signature on this scope is not valid* | The file was edited, or signed on another computer. Draft and sign a new one |
| *the signed time ended* | A scope lasts 4 hours unless you ask for more, up to a week. Draft a new one |
| *an emergency stop is on* | Run the resume command that the message shows |
| Plugins or Extensions is missing in Claude | On a work account, an admin may have turned it off |

Still stuck? [Open an issue](https://github.com/Prakhar0517/sentinel-rt/issues). Leave out real names and
addresses, and never attach anything from `.sentinel-rt`.

### Check your download

Every release is built by GitHub from the code in this repository, and GitHub keeps a public record of that.
With the [GitHub CLI](https://cli.github.com):

```
gh attestation verify sentinel-rt-plugin.zip --repo Prakhar0517/sentinel-rt
```

Or compare its fingerprint with `SHA256SUMS.txt` in the same release:
`Get-FileHash sentinel-rt-plugin.zip`

## Questions

**What does it cost?** Nothing. You use your own Claude plan, and a check-up uses your plan's messages like
any other chat.

**Is the result made up by an AI?** No. A program with fixed rules finds things and shows the evidence.
Claude explains them and marks its own judgement. Without Claude you get the same report.

**Does it slow the server down?** On our test servers it took 13 to 45 seconds, mostly for the event
logs. With years of use it takes longer, so on a busy server run it at a quiet time.

**Can Claude fix things for me?** It gives you the exact commands and their undo. You run them. On a server
that people work on, that is the safer way round.

**Will a fix stay?** Not if group policy, Intune or a master image sets it back. Then change it there. The
skill `fix-plan` asks about this.

**Can I use it at work?** It is MIT licensed, so yes. Ask the responsible team first, as for any new program.

**Is this Microsoft Sentinel?** No. It can help you find out whether Microsoft Sentinel noticed something.

## Update or remove

**Update.** Remove the old one on the **Plugins** page and upload the new file. In Claude Code, run
`claude plugin marketplace update prakhar-security`, then
`claude plugin update sentinel-rt@prakhar-security`. Your check-ups and scopes stay.

**From version 0.1:** the skill `security-validation` is now `network-scan`. Scopes you signed still work.

**Remove.** Open Sentinel-RT on the **Plugins** page and choose **Remove** from its menu. If you installed
`sentinel-rt.mcpb`, also remove it under **Extensions**. Then delete `Sentinel-RT` and `.sentinel-rt` from
your home folder, once you no longer need the reports and the log.

## For developers

```
cargo test --workspace                          # needs nothing else
cargo test --workspace -- --include-ignored     # also needs Nmap and PowerShell, and scans this computer
```

| Folder | What is in it |
| --- | --- |
| `crates/checkup` | The check-up: what is read, the 99 rules, the meanings of events, the report, hiding names |
| `crates/eventlog` | Reads the Windows event logs |
| `crates/governance` | The policy engine: signatures, decisions, emergency stop, audit log |
| `crates/nmap`, `crates/probe` | The tests from outside. They run only with a permit |
| `crates/cli` | The `sentinel` command and the connector (`sentinel mcp`) |
| `connector` | The one-click file for the desktop app, and the packaging |
| `plugins/sentinel-rt` | The Claude plugin with the 15 skills |

To add an event, add lines to [`meanings.txt`](crates/checkup/src/events/meanings.txt). To add a check, add one
to [`crates/checkup/src/rules`](crates/checkup/src/rules). Read [the design](docs/design.md) before a larger
change. To report a security problem, see [SECURITY.md](SECURITY.md).

---

[MIT license](LICENSE). Not affiliated with Anthropic, Microsoft, Citrix, Omnissa or the Nmap Project.
