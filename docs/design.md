# Sentinel-RT design

Sentinel-RT answers one question about a computer that a person is responsible for: is it secure, and can
you prove it? An AI asks the questions and explains the answers. It is trusted with neither the checking
nor the decisions.

- **Look.** A program with fixed rules reads the computer and judges it. Same computer, same result.
- **Test.** Everything that touches another system passes through a policy core that contains no AI and that
  the AI can't change. It needs a scope that a person signed.
- **Change.** Nothing here changes a setting. A person runs the fix, and has the undo.

## Status

| Part | State |
| --- | --- |
| Check-up (`crates/checkup`, `crates/eventlog`) | Built. Tried on Windows Server 2022 and 2025 with about 75,000 events. Every fix and its undo was run there, followed by a new check-up. |
| Policy core (`crates/governance`) | Built. Tested on Linux and Windows, with mutation testing. |
| Port scan (`crates/nmap`) | Built. Tested with the real Nmap on Linux and Windows. |
| Firewall test and website check (`crates/probe`) | Built. Tested against servers of our own on Linux and Windows. |
| Command and connector (`crates/cli`) | Built. Asking Windows for administrator rights was tried with an ordinary account on both servers. |
| 15 skills (`plugins/sentinel-rt`) | Written. A test checks that every tool, command and file they name exists. |
| Citrix, AVD, FSLogix and Horizon events | Written from the makers' pages. Not yet tried on a real machine of each kind. |
| Windows Server 2016 and 2019, Windows 10 and 11 | Should work, because everything used exists there. Not yet tried. |
| Mac | The code passes its tests there. Releases don't include it yet. |

## The parts

| Part | What it adds | Where it works |
| --- | --- | --- |
| **Skills** | The method: what to read, in which order, and how to explain it | Every Claude app |
| **Program** | The checking and the tests. Also a connector that speaks the Model Context Protocol | The desktop app, Claude Code, other AI apps, or a terminal |
| **Plugin** | Installs both at once | The desktop app and Claude Code. On the web it brings the skills only |

The plugin comes in two forms. The one in this repository names the release to download the program from,
because a repository is no place for programs. The zip file of a release carries it, so that one upload is
enough. A second zip file has only the skills: an uploaded plugin follows the account to every computer, and
a program shouldn't arrive on one uninvited.

**Why the program is local, not a web address.** It has to run on the computer it checks, and next to the
network it tests. One hosted on the internet would see neither, and would let strangers aim it at others.

**What this gives up.** It serves one person on one computer, with no fleet view and no dashboard.

## How a check-up works

```
collect.ps1 (only reads) ┐
                         ├─ facts ─ 99 rules ─ findings ─┬─ report.html    for people, with names
Windows event log reader ┘                               ├─ for-claude.md  without names
                                                         └─ audit log      a fingerprint of each file
```

**Facts first, judgement second.** The facts are saved as they were read. So old check-ups can be judged
again and compared, and a check-up of a computer without this program can be judged on another.

**What is unknown stays unknown.** A rule that needs a fact that wasn't read answers "not checked" with the
reason. One part that fails or hangs is given up after three minutes and doesn't take the others with it.

**Every fix is built from what this computer had,** and so is its undo. If a fix can't be written safely, the
finding has steps instead. What only a person can judge is a question and never counts as a fault.

**Every event is counted.** Events are grouped by log, source, number and level while they are read, so memory
stays small. Single moments are kept only for kinds that matter in a timeline. `meanings.txt` explains the
known kinds. The others keep the words of Windows.

**Two things aren't told as bad news,** although Windows writes them in alarming words: services that Windows
makes for each session, and a list that the firewall of Server 2025 empties at every start. Each is
recognized by who did it, not by its name, because anyone can choose a name.

**Names are hidden in the last step.** Rules work on real facts. Only the text for an AI goes through the mask,
and everything the connector says about a check-up comes from that one place.

**The report can't be turned against its reader.** Anyone may write into an event log. Every text is escaped,
the report's own script is pinned by its hash, and it loads nothing from elsewhere.

**Administrator rights only for reading.** An app such as Claude Desktop runs without them. The connector then
starts the program once more with one fixed job, `collect`, and Windows asks the person. What to start is
passed as a value, never as part of a command. That process reads, writes one new file and ends. Judging,
saving and talking to the AI go on without those rights. The tool takes only a number of days and a yes or no,
so an AI can't make that process do anything else. Like with every program in a user's own folder, someone who
already controls the account could replace it before the person says Yes.

## Why Rust

The rule "nothing touches a target without a policy decision" is checked by the compiler. An
adapter needs a `JobPermit`. Only the engine can make one, it can't be copied, and running a job
uses it up. In a dynamic language the same rule would rest on convention and review. It also gives
one small program with nothing else to install.

## How a test from outside runs

1. Someone drafts a scope: whose systems, which addresses, when, how fast. A draft permits nothing.
2. The owner reads it and signs it in a terminal.
3. A person or an AI asks for a test. The request (`JobRequest`) carries no authority.
4. `PolicyEngine::authorize` checks everything and returns a `JobPermit`, or every reason it refused.
5. `PolicyEngine::run` starts Nmap or the small test, then checks the emergency stop and the deadline ten times a
   second until it ends.
6. Each step goes into the audit log. If a decision can't be recorded, there is no permit.

Jobs of elevated risk also need an approval: a person's yes to one exact job, which works once. The
core enforces this and it is tested, but no tool needs it yet.

## Decisions worth knowing

**Scope**

- Networks wider than /16 (IPv4) or /48 (IPv6) are refused, so nobody can sign `0.0.0.0/0`.
- Anything that two programs could read differently is refused: URLs, ports, `0177.0.0.1`,
  `2130706433`, `10.0.0.5/24`. Names match exactly, with no wildcards.
- Port scans and firewall tests need an address. A name can point at a CDN or other shared address. Only a
  website check takes a name: it behaves like one visitor.
- The scope names the kinds of test. A signature for a port scan doesn't allow a website check.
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

- The connector starts an elevated process only for reading this computer, as described above. Adding
  another tool that does is a security decision, like one that signs.

**The small tests**

- A firewall test tries at most 50 ports, one connection or one labeled packet each. It says "unclear" when
  an answer proves nothing, such as silence on UDP.
- A website check opens at most 8 connections and never follows a redirect to another site.
- Both take a permit, obey its limits, and close every connection at a stop.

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
- **Hiding names isn't perfect.** It knows accounts, computers, domains, addresses, shares and certificates
  from the places where Windows keeps them. A name in free text that appears nowhere else can slip through.
- **A check-up sees what Windows says.** Malware with full rights could lie to it, as to every other program.
- **Horizon's own events** are in its event database, unless an administrator sends them to the Windows logs.
- **The programs aren't code-signed.** Releases carry a public record of how they were built instead.

## Next

1. Try it on Server 2016 and 2019, Windows 11, and real Citrix, AVD and Horizon machines.
2. Check-ups of several computers side by side.
3. Code signing, and Ed25519 signatures for scopes.
4. Mac and Linux check-ups.
5. Atomic Red Team, for detection checks beyond the tests here.
6. A client for contracted DDoS-simulation providers. Its mock returns labeled synthetic data.
7. A listing in Anthropic's plugin directory. It doesn't accept a plugin that downloads its program, so the
   skills would be listed by themselves and point to the release.

Not planned, ever: a tool that generates heavy or distributed traffic, one that reaches a target outside a
signed scope, or one that changes a computer by itself.
