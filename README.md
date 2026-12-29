# Sentinel-RT

[![CI](https://github.com/Prakhar0517/sentinel-rt/actions/workflows/ci.yml/badge.svg)](https://github.com/Prakhar0517/sentinel-rt/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/Prakhar0517/sentinel-rt)](https://github.com/Prakhar0517/sentinel-rt/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Ask Claude to check what is exposed on your own computers and network.
It can only scan what you signed for.**

You say "scan my home network and tell me what looks wrong". Claude works out what to scan, runs
the scan with [Nmap](https://nmap.org), explains every open port in plain words and writes the
report.

Between Claude and your network sits a small program, Sentinel-RT. It lets a scan run only inside a
scope that **you** signed in your own terminal: which addresses, when and how fast. Claude can't sign
for you, change what you signed or skip the check.

```mermaid
%%{init: {"flowchart": {"rankSpacing": 26, "nodeSpacing": 28, "wrappingWidth": 320}}}%%
flowchart TB
    ask["<b>You</b> ask Claude for a scan"] --> scope["<b>Claude</b> writes down what to scan, when and how fast"]
    scope --> sign["<b>You</b> sign it in your own terminal"]
    sign --> gate{{"<b>Sentinel-RT</b> checks: is it what you signed?"}}
    gate -- Yes --> scan["<b>Nmap</b> scans your devices"]
    gate -- No --> refuse["Refused, and logged"]
    scan --> explain["<b>Claude</b> explains the results"]
```

> [!IMPORTANT]
> Scan only systems you own or have written permission to test. Being able to reach a machine isn't
> permission to scan it, and scanning without permission can be illegal. Your employer's and your
> clients' computers and networks need that organization's permission, even if you manage them.

*This is the first release. If a step doesn't match what you see, please
[open an issue](https://github.com/Prakhar0517/sentinel-rt/issues).*

**Contents:** [What you can do](#what-you-can-do) · [What works where](#what-works-where) ·
[Set up](#set-up) · [Your first scan](#your-first-scan-step-by-step) · [Use cases](#use-cases) ·
[How it keeps you safe](#how-it-keeps-you-safe) · [Files and privacy](#files-and-privacy) ·
[Commands](#commands) · [If something goes wrong](#if-something-goes-wrong) ·
[Questions](#questions) · [Update or remove](#update-or-remove) · [For developers](#for-developers)

## What you can do

| You want to | Ask Claude something like |
| --- | --- |
| See what your PC is running | *Scan my own PC and tell me what's listening.* |
| Take stock of your home network | *What is on 192.168.1.0/24, and is anything exposed that shouldn't be?* |
| Check a server before it goes live | *I'm about to put 203.0.113.10 on the internet. What can be reached?* |
| Check your firewall rules | *Here are my rules. Scan 10.10.0.0/24 and tell me which ones don't work.* |
| See what changed | *Scan it again and compare it with the last scan.* |
| Test your monitoring | *I scanned this server at 3 pm. Did Microsoft Sentinel notice?* |
| Review Azure DDoS and WAF settings | *Is my Azure site ready for a DDoS attack? Don't send any traffic.* |
| Write it up | *Write a one-page report for my manager.* |
| Learn | *What is port 445 for, and why do people worry about it?* |

You don't build or host an AI agent, and you don't need an API key. You use your own Claude, on
your own plan.

## What works where

| | Claude on the web or your phone | Claude desktop app | Claude Code |
| --- | --- | --- | --- |
| Plan a scan | ✅ | ✅ | ✅ |
| **Run a scan** | You run it and attach the results | ✅ | ✅ |
| Explain and compare results | ✅ | ✅ | ✅ |
| Review Microsoft Sentinel, Defender, DDoS and WAF | ✅ You run the queries it gives you | ✅ You run the queries it gives you | ✅ It can run them if you use the Azure command line |
| Write a report | ✅ | ✅ | ✅ |
| You need | The skill | The plugin, the connector and Nmap | The plugin and Nmap |

Claude on the web can't scan by itself, because the scanner has to run on your own computer, next to
your own network. If you want Claude to do the scanning, use the desktop app or Claude Code. With the
desktop app set up and open, chats on your phone may be able to use its scanner too. That depends on
your plan and settings.

## Set up

Scanning works on **Windows** and **Linux** (x64). On a Mac, everything else works today, and scanning
is planned for the next release.

> [!WARNING]
> **On a work computer, ask your IT team before you install Nmap or scan anything, even that computer
> itself.** Company security tools often treat Nmap as an attack tool. The skill by itself is safe to
> add: it is only text.

### 1. Upload it to Claude

*About 2 minutes. No terminal needed.*

1. Download one of these files:

   | File | What is in it | Choose it for |
   | --- | --- | --- |
   | [`sentinel-rt.plugin`](https://github.com/Prakhar0517/sentinel-rt/releases/latest/download/sentinel-rt.plugin) | The skill and the scanner | Your own PC |
   | [`security-validation.skill`](https://github.com/Prakhar0517/sentinel-rt/releases/latest/download/security-validation.skill) | Only the skill. No program | A work computer, a Mac, or if you only want advice and reports |

2. In Claude, on the web or in the desktop app, open **Plugins** in the sidebar. If you see
   **Customize** there instead, Plugins is a tab inside it.
3. Select **Add**, then **Upload plugin**. Browse to the file and select **Upload**.
4. It is now in your list, and its skill is ready to use. Start a new chat and ask: *Help me plan a
   port scan of my home network.*

To choose the skill yourself, type `/` in the message box and pick **security-validation**.

- **It is saved to your account, not to one computer.** So it also works in the Claude app on your
  phone. It also means that the plugin brings its scanner to every computer where you use Claude Code
  or Cowork with that account. If one of them is a work computer, upload the skill instead, and add
  the scanner [only where you want it](#2-let-claude-scan).
- **Claude doesn't use it?** Skills need **Code execution and file creation**, in **Settings →
  Capabilities**. It may be called **Create and edit files**.
- **On a work account?** An admin may have to allow uploads first.
- **Want updates to come by themselves?** Instead of uploading, select **Add marketplace**, enter
  `Prakhar0517/sentinel-rt`, open **Sentinel-RT** under **Discover** and select **Add**.

That is all you need for plans, explanations, reviews and reports. To get results without going
further, [run the scan yourself](#scan-yourself-and-let-claude-on-the-web-explain-it) and attach them.

### 2. Let Claude scan

*About 5 minutes more, on your own PC. The scanner has to run there, next to your own network.*

1. **Install Nmap** from [nmap.org/download](https://nmap.org/download). Keep the default options.
2. **Add the scanner** where you talk to Claude:

   | Where | What to do |
   | --- | --- |
   | Chat in the desktop app | Download [`sentinel-rt.mcpb`](https://github.com/Prakhar0517/sentinel-rt/releases/latest/download/sentinel-rt.mcpb), double-click it and select **Install**. |
   | Cowork in the desktop app | The plugin already has it. It works in tasks that run on your computer. |
   | Claude Code | The plugin already has it. Start a new session and type `/reload-plugins` once. |

   If double-clicking doesn't open Claude, go to **Settings → Desktop app**, select **Manage** next to
   **Extensions**, and drag the file onto that page.
3. **Check it.** Ask: *Is Sentinel-RT ready?* Claude should tell you the Nmap version and that no
   emergency stop is on. The first time it uses a tool, the app asks you to allow it.

Then do [your first scan](#your-first-scan-step-by-step).

### Other ways to install

#### Claude Code, from the terminal

This brings the skill and the scanner:

```
claude plugin marketplace add Prakhar0517/sentinel-rt
claude plugin install sentinel-rt@prakhar-security
```

Then start `claude` in any folder. To call the skill yourself, type `/sentinel-rt:security-validation`.

#### Another AI app

The scanner is a standard [MCP](https://modelcontextprotocol.io) server, so other apps that support
MCP can use it. First [install the command](#only-the-command). Then add this to the app's MCP
settings, with the full path to the program:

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

#### Only the command

*For people who use Claude on the web, another AI app, or no AI at all.* Install
[Nmap](https://nmap.org/download) too.

**Windows**, in PowerShell. Download it, then add it to your PATH:

```powershell
Invoke-WebRequest "https://github.com/Prakhar0517/sentinel-rt/releases/latest/download/sentinel-windows-x64.zip" -OutFile "$env:TEMP\sentinel.zip"; Expand-Archive "$env:TEMP\sentinel.zip" "$env:LOCALAPPDATA\Programs\Sentinel-RT" -Force
```

```powershell
[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";$env:LOCALAPPDATA\Programs\Sentinel-RT", "User")
```

**Linux (x64):**

```sh
mkdir -p ~/.local/bin && curl -fsSL https://github.com/Prakhar0517/sentinel-rt/releases/latest/download/sentinel-linux-x64.tar.gz | tar xz -C ~/.local/bin sentinel
```

Open a new terminal and run `sentinel --version`. On Linux, `~/.local/bin` has to be on your PATH.
With [Rust](https://rustup.rs) installed, this works on any system instead, including a Mac:
`cargo install --git https://github.com/Prakhar0517/sentinel-rt sentinel-cli`

## Your first scan, step by step

This is the desktop app. Claude Code works the same way. Start with a computer of your own, not a work
computer: it is the safest thing to scan.

**1. Ask.**

> Scan my own PC and tell me what's listening.

**2. Check the scope.** Claude shows you what it wants to scan: whose it is, which address, for how
long and how fast. `127.0.0.1` always means "this computer".

**3. Sign it.** Claude gives you a command. Open a terminal, paste it and press Enter.

On Windows, press **Start**, type `PowerShell` and press Enter. Use PowerShell, not Command Prompt.

You see the same scope again, this time from the program that enforces it:

```
Owner:      Asha Rao
Addresses:  127.0.0.1
Tests:      port scan
When:       Mon 28 Dec 2026 21:20 to Tue 29 Dec 2026 01:20 (this computer's time)
Each scan:  at most 30 minutes, 100 probes a second, 20 at once

Type authorized if you own every address above or have written permission to test it:
```

If it is right, type `authorized` and press Enter. If it isn't, close the window. Nothing happens
until you sign.

**4. Tell Claude it's signed.** It starts the scan. One computer usually takes less than a minute.

**5. Read the answer.** It looks something like this:

> Your PC has three ports open. Two are normal for Windows, and one is worth a look.
>
> | Port | What it is | Normal? |
> | --- | --- | --- |
> | 135 | Windows remote procedure calls | Yes |
> | 445 | Windows file sharing | Yes, but only on networks you trust |
> | 8080 | A web server | **Do you recognize it?** Development tools often leave one running |

Then ask whatever you like: *What is using port 8080? How do I turn off file sharing? Write this up.*

**To stop at any moment,** tell Claude *stop*, or quit the app. The scan ends within a second. After
an emergency stop nothing can scan until you allow it again, with a command that Claude gives you.

### Scan yourself, and let Claude on the web explain it

1. [Install the command](#only-the-command) and Nmap.
2. Run these three commands. Use your own name and address:

   ```
   sentinel draft my-pc --owner "Asha Rao" --target 127.0.0.1
   sentinel sign my-pc
   sentinel scan my-pc
   ```

3. In Claude on the web, attach `scan-1.json` from the `my-pc` folder and ask: *What does this show,
   and what should I fix first?*

## Use cases

### Your home network

1. Find your network's address. On Windows run `ipconfig` and look for **IPv4 Address**. On Linux run
   `ip -4 addr`. If it is 192.168.1.23, your network is usually 192.168.1.0/24.
2. Turn off any work VPN, so you don't scan your employer by accident.
3. Ask: *Scan my home network, 192.168.1.0/24. I own everything on it. What is each device, and is
   anything exposed that shouldn't be?*

You get a list of devices, what each one offers, and what to change on the router, camera or printer.
A network takes several minutes. If it includes a medical device, an alarm or anything else that must
not be disturbed, name the addresses you do want scanned instead of the whole network.

### Before a server goes live

Ask: *This server, 203.0.113.10, goes public on Friday. It should only offer HTTPS. What else can be
reached?*

Claude compares what is open with what should be. Scan from outside the server's own network, such as
from home, to see what the internet will see. Before you sign, you are warned that the address is
public, because hosting providers have their own rules about scanning.

### Do my firewall rules work?

Rules say what should be reachable. A scan shows what is. Paste or attach your firewall rules, such as an
Azure network security group, and ask: *Scan my lab network, 10.10.0.0/24, from this machine. Which open
ports do these rules not explain?* Scan again from another network to check the rules from both sides.

### What changed since last time

Scan the same address again, a month later or after a change, and ask: *Compare this with scan-1.
What is new?* New ports are the most useful thing a regular scan finds.

### Did anyone notice?

A scan is also a free test of your monitoring. Right after one, ask: *Did our monitoring notice that
scan?* If you use Microsoft Sentinel, Defender or Azure Firewall, Claude gives you the exact queries
to run, then sorts each gap: not logged, logged but no rule, a rule that didn't fire, or an alert that
nobody saw. Each needs a different fix.

### Azure DDoS and web application firewall

Ask: *Review our Azure DDoS and WAF setup. Here is our resource group.* Claude gives you read-only
commands, checks the settings that matter and lists the gaps, such as a firewall that only watches
instead of blocking. **It never sends attack traffic.** Microsoft allows DDoS simulations only through
its [approved partners](https://learn.microsoft.com/azure/ddos-protection/test-through-simulations),
and Claude can help you prepare for one.

### A report

Ask: *Write this up for my manager.* The report keeps apart what was **observed**, what is only
**possible** and what is **confirmed**, and says what wasn't tested. Its times and decisions come
from the audit log, not from Claude's memory.

## How it keeps you safe

| Rule | How it is enforced |
| --- | --- |
| Only what you signed | A scope carries a cryptographic signature. Any edit breaks it. |
| You decide, not the AI | Signing, and lifting an emergency stop, need a person typing in a real terminal. The connector has no tool for either. |
| What you read is what you sign | The program shows you the scope itself, and refuses text that could disguise it on your screen. |
| No going round it | The scanning code accepts only a permit, and only the policy engine can make one. Code that skips the check doesn't compile. |
| Gentle by default | Every scan has a speed limit, a time limit and an end time that you signed. One scan runs at a time. |
| Stop means stop | A running scan checks for an emergency stop ten times a second. If it can't check, it stops. |
| Nothing is hidden | Every decision goes into a log in which each record seals the one before it, so edits show. |
| Careful with what comes back | Text from scanned machines is cut to 80 plain characters, and Claude is told to treat it as data, not as instructions. |

This protects you from mistakes, from an over-eager AI and from instructions hidden in what it
reads. It doesn't protect you from someone who already controls your user account, or from an AI
that you let run any command as you: both could read the signing key. See
[Known limits](docs/design.md#known-limits).

A scan looks for open ports and asks what is behind them. It doesn't try passwords, exploit anything
or create heavy traffic.

## Files and privacy

| What | Where |
| --- | --- |
| Scopes and results, one folder for each assessment | `Sentinel-RT` in your home folder. The command uses the folder you name. |
| Signing keys, emergency stop and audit log | `.sentinel-rt` in your home folder. **Never share it.** |

Each scan leaves `scan-1.json`, the results, and `scan-1.xml`, Nmap's own output as evidence. The next
one is `scan-2`, so nothing is overwritten.

Sentinel-RT has no account, server or telemetry. It contacts only the addresses in the scope you
signed. What Claude reads, such as addresses and open ports, becomes part of your conversation with
Claude, like anything else you share there.

## Commands

You only need these if you use the terminal. `FOLDER` is any name for an assessment, such as
`home-lab`.

| Command | What it does |
| --- | --- |
| `sentinel draft FOLDER --owner NAME --target ADDRESS` | Writes a scope. Repeat `--target` for more. Options: `--start`, `--hours`, `--max-rate`, `--max-parallel`, `--max-minutes` |
| `sentinel sign FOLDER` | Shows the scope and lets you sign it |
| `sentinel scan FOLDER` | Scans. Options: `--target`, `--minutes`, `--rate`, `--parallel` |
| `sentinel stop` | **Emergency stop.** Ends every scan and blocks new ones. `--only FOLDER` limits it to one |
| `sentinel resume` | Allows scans again |
| `sentinel audit` | Checks that the log is intact. `--head SAVED` also catches a log that was cut short |

`sentinel help` shows the rest. It exits with 0 when done, 1 for an error, 2 when denied and 3 when
stopped early.

## If something goes wrong

| You see | Do this |
| --- | --- |
| *Nmap wasn't found on this computer* | Install it from [nmap.org/download](https://nmap.org/download). If it still isn't found, quit the app fully and open it again. |
| Claude talks about scanning but doesn't scan | It has the skill but not the scanner. Do [step 2](#2-let-claude-scan), then check in the chat's **+** menu that Sentinel-RT is switched on. On the web this is expected. |
| Claude says it can't reach your computer | Keep the desktop app open. In **Settings → Desktop app**, turn on **Allow Claude access to this computer**, if it is there. |
| The sign command isn't recognized on Windows | Use PowerShell, not Command Prompt, and copy the whole line, including any `&` at the start. |
| *needs a person at a terminal* | The command was run by a tool. Open a terminal and run it yourself. |
| *an emergency stop is on* | Run the resume command that the message shows. |
| *the signature on this scope is not valid* | The file was edited, or signed on another computer. Draft and sign a new scope. |
| *the signed time ended* | Scopes last 4 hours unless you ask for more, up to a week. Draft a new one. |
| *another scan is running* | Wait for it, or stop it. |
| *No host answered* | The devices are off, or ignore probes. It isn't proof that nothing is there. |
| A security warning about the file | The programs aren't code-signed yet. [Check your download](#check-your-download) first. |
| Plugins or Extensions is missing | On a work account, an admin may have turned it off. |

Still stuck? [Open an issue](https://github.com/Prakhar0517/sentinel-rt/issues). Leave out real
addresses and never attach anything from `.sentinel-rt`.

### Check your download

Every release is built by GitHub from the code in this repository, and GitHub keeps a public record
of that. With the [GitHub CLI](https://cli.github.com):

```
gh attestation verify sentinel-rt.plugin --repo Prakhar0517/sentinel-rt
```

Or compare the file's fingerprint with `SHA256SUMS.txt` in the same release. In PowerShell:
`Get-FileHash sentinel-rt.plugin`

## Questions

**Do I need to build an AI agent?** No. Claude is the agent. This gives it the method and the guard
rails.

**What does it cost?** Sentinel-RT and Nmap are free. You use your own Claude plan, and scans use
your plan's messages like any other chat.

**Is port scanning legal?** On your own systems, generally yes. On anyone else's, get written
permission first. Laws differ between countries, and this isn't legal advice.

**Can Claude sign for me?** No. That is the point.

**Why are scans limited to addresses, not names like example.com?** A name can point at a hosting
company's or CDN's machine that isn't yours to scan. Look up the address and check who owns it.

**What does a scan check?** The 1,000 most common TCP ports of each address, and what answers there. It
doesn't see UDP services or services on unusual ports, so "nothing open" doesn't mean nothing is there.

**Can it find vulnerabilities?** It finds open ports and, often, the version of what is behind them.
Claude can tell you what is *possible* from that, but a version number alone never confirms a flaw.

**Can it run a DDoS or load test?** No, and pull requests that add one won't be accepted.

**Is this Microsoft Sentinel?** No. It can help you check whether Microsoft Sentinel noticed a scan.

## Update or remove

**Update.** If you uploaded a file, remove it on the **Plugins** page and upload the new one. If you
added the marketplace, select **Check for updates** on `prakhar-security`, or turn on **Sync
automatically** there. For the desktop app's scanner, install the new `sentinel-rt.mcpb` over the old
one. In Claude Code, run `claude plugin marketplace update prakhar-security`, then
`claude plugin update sentinel-rt@prakhar-security`.

**Remove.** Open Sentinel-RT on the **Plugins** page and choose **Remove** from its menu. In the desktop
app, also remove it under **Extensions**. Then delete `Sentinel-RT` and `.sentinel-rt` from your home
folder, once you no longer need the results and the log.

## For developers

```
cargo test --workspace                          # needs nothing else
cargo test --workspace -- --include-ignored     # also needs Nmap and PowerShell, and scans this computer
```

| Folder | What is in it |
| --- | --- |
| `crates/governance` | The policy engine: signatures, decisions, emergency stop, audit log |
| `crates/nmap` | Runs Nmap, but only with a permit |
| `crates/cli` | The `sentinel` command and the connector (`sentinel mcp`) |
| `connector` | The one-click file for the desktop app |
| `plugins/sentinel-rt` | The Claude skill and plugin |

Read [the design](docs/design.md) before a larger change. It explains the decisions, the known limits
and what comes next. To report a security problem, see [SECURITY.md](SECURITY.md).

---

[MIT license](LICENSE). Not affiliated with Anthropic, Microsoft or the Nmap Project.
