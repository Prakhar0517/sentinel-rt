# Sentinel-RT design

Sentinel-RT lets an AI check systems that a person owns, without having to trust the AI. Claude
plans, explains and reports. Everything that touches a target passes through a deterministic
policy core that contains no AI and that the AI can't change.

## Status

| Part | State |
| --- | --- |
| Policy core (`crates/governance`) | Built. Tested on Linux and Windows, with mutation testing. |
| Nmap adapter (`crates/nmap`) | Built. Tested with the real Nmap on Linux and Windows. |
| Command and connector (`crates/cli`) | Built. The connector was tried with the official Python client, the MCP Inspector, Claude Code and the desktop app on Windows. Signing by hand is tested on Linux and Windows. |
| Skill and plugin (`plugins/sentinel-rt`) | Written. Installs in Claude Code. Its steps were walked through by hand. |
| Files for uploading and installing (`connector`) | Built and checked by GitHub before each release. Not yet tried by many people. |
| Mac | The code passes its tests there. Releases don't include it yet. |

## The parts, and why there are three

The first plan was a platform: eight LangGraph agents, a FastAPI server and a dashboard. Claude
already plans, runs tools, reads results and asks the user, so building an agent would have
repeated that and added model keys, a server and a database.

| Part | What it adds | Where it works |
| --- | --- | --- |
| **Skill** | The method: how to agree a scope, read results, check monitoring and write a report | Every Claude app |
| **Connector** | The ability to scan. A local program that speaks the Model Context Protocol | The desktop app, Claude Code, and other AI apps |
| **Plugin** | Installs both at once | The desktop app and Claude Code. On the web and on a phone it brings the skill only. |

The plugin comes in two forms. The one in this repository names the release to download the connector
from, because a repository is no place for programs. The zip file of a release carries it, so that one
upload is enough. In versions of the desktop app where chats don't start a plugin's connector, the
`.mcpb` file adds it. The skill is also offered alone, for work computers: an uploaded plugin
follows the account to every computer, and a program shouldn't arrive on one uninvited.

**Why the connector is local, not a web address.** A scanner has to run next to the network it
scans. One hosted on the internet couldn't see a home network, and would let strangers aim it at
other people. It would also cost its owner money and trust.

**What this gives up.** It serves one person on one computer, with no shared approvals and no web
dashboard. If that is needed later, the core and adapters stay as they are and a server goes in front.

## Why Rust

The rule "nothing touches a target without a policy decision" is checked by the compiler. An
adapter needs a `JobPermit`. Only the engine can make one, it can't be copied, and running a job
uses it up. In a dynamic language the same rule would rest on convention and review. It also gives
one small program with nothing else to install.

## How a scan runs

1. Someone drafts a scope: whose systems, which addresses, when, how fast. A draft permits nothing.
2. The owner reads it and signs it in a terminal.
3. A person or an AI asks for a scan. The request (`JobRequest`) carries no authority.
4. `PolicyEngine::authorize` checks everything and returns a `JobPermit`, or every reason it refused.
5. `PolicyEngine::run` starts Nmap, then checks the emergency stop and the deadline ten times a
   second until it ends.
6. Each step goes into the audit log. If a decision can't be recorded, there is no permit.

Jobs of elevated risk also need an approval: a person's yes to one exact job, which works once. The
core enforces this and it is tested, but no tool needs it yet.

## Decisions worth knowing

**Scope**

- Networks wider than /16 (IPv4) or /48 (IPv6) are refused, so nobody can sign `0.0.0.0/0`.
- Anything that two programs could read differently is refused: URLs, ports, `0177.0.0.1`,
  `2130706433`, `10.0.0.5/24`. Names match exactly, with no wildcards.
- Port scans need an address. A name can point at a CDN or other shared address.
- Public addresses are pointed out before signing.
- A scan must fit inside the signed time. It is refused if it could run past the end.

**What the signer sees**

- An AI writes the draft, so the draft is not trusted. Before it is shown, names with line breaks,
  hidden characters or marks that reorder text are refused: they could make the scope on screen look
  different from the one being signed.
- A scope lists at most 50 addresses or networks, because nobody checks an endless list.
- Every scope has ceilings: a week, 240 minutes a scan, 1,000 probes a second and 100 at once. They
  are checked again when signing, because a draft is an ordinary file that anyone can edit.
- What is signed is what was shown, even if the file changes in the meantime.

**People and AI**

- Signing, approving and resuming read from a real terminal, so an AI can't pipe in the answer. The
  connector has no tool for any of them.
- A caller can't understate risk. Load tests, DDoS defense validation and adversary emulation are
  always elevated, whatever the request says.
- Text from scanned machines is cut to 80 plain characters, because an AI reads it.
- An assessment's name becomes a folder, so the connector accepts only names that can't lead
  anywhere else on any system.

**Stopping**

- There is one folder of keys and switches for each person, so a stop given anywhere reaches every
  scan that person started.
- An emergency stop works even when the log or the keys are broken. It takes effect first and is
  recorded second. Resuming is the other way round.
- A scan ends with the app that started it.
- One scan runs at a time. Limits are signed per scan, so several at once would add up to more than
  anyone agreed to.

## Known limits

- **The terminal check is a guard rail, not a wall.** An AI that may run any command as the user,
  such as Claude Code with every permission granted, could imitate a terminal or read the key. In
  the desktop app's chat, Claude has no such access. Running `sentinel` as another user closes this.
- **Signatures are symmetric (HMAC-SHA256).** Whatever can check a scope can also sign one. Ed25519
  would separate the two, and is worth doing before more than one person or computer is involved.
- **Names in the audit log aren't proof.** They are the computer's user name, or what an app calls
  itself.
- **The audit log can't show by itself that its end was cut off,** or that all of it was rewritten by
  someone with access. Keep the head that `sentinel audit` prints somewhere else.
- **Force-killing `sentinel` (`kill -9`, or End task) can leave Nmap running** until its own time
  limit for each host. Closing the app, Ctrl+C and an ordinary request to quit stop both.
- **The speed limit covers port probes.** Identifying services then makes a few more connections to
  open ports, bounded by the limit on how many run at once.
- **A crash in the middle of writing a record leaves the log refusing new ones** until someone looks
  at it. That is deliberate.
- **The programs aren't code-signed.** Releases carry a public record of how they were built instead.

## Next

1. Mac builds.
2. A baseline web application scan with OWASP ZAP, with the name resolved once and pinned.
3. A load test of one's own endpoint with k6, from one origin, that stops at set thresholds.
4. OpenVAS or Nessus results, matched to CVEs.
5. Atomic Red Team, for detection checks beyond port scans.
6. A client for contracted DDoS-simulation providers. Its mock returns labeled synthetic data.
7. A listing in Anthropic's plugin directory. It doesn't accept a plugin that downloads its
   connector, so the skill would be listed by itself and point to the release for the scanner.

Not planned, ever: a tool that generates heavy or distributed traffic, or one that reaches a target
outside a signed scope.
