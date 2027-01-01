## Which file do I need?

| You want | Download |
| --- | --- |
| Everything: check-ups, tests and reports, in Claude Desktop on Windows | **sentinel-rt-plugin.zip** |
| Only the 15 skills, for Claude on the web or a computer on which you may not run a program. Attach the result of a check-up yourself | **sentinel-rt-skills.zip** |
| Only the `sentinel` command: for Windows Server 2016 and 2019, for a terminal, or without Claude | **sentinel-windows-x64.zip** or **sentinel-linux-x64.tar.gz** |
| The program by itself, if the desktop app doesn't show it after the upload | **sentinel-rt.mcpb** |

Upload the first or the second one in Claude, as it is, under **Plugins → Add → Upload plugin**. One of them is enough. The steps are in [the guide](https://github.com/Prakhar0517/sentinel-rt#set-up).

If you have an older version, remove it first. On a work computer, ask your IT team before you run a program on it or test anything.

## New in 0.2.0

- **A check-up of a Windows computer.** 99 checks of settings, accounts, updates, open ports and start-up programs, each with its evidence and how to fix it. Commands come with their undo. It changes nothing itself. Tried on Windows Server 2022 and 2025.
- **Every event log of the last 30 days in plain words:** all of Event Viewer, with signs of an attack, crashes and what they mean. It knows the events of Citrix, Azure Virtual Desktop and FSLogix.
- **A report in one file** with all details of the machine, charts of the logs and everything that changed since last time. `sentinel verify` proves that nobody altered it.
- **Names stay on the computer.** Claude sees stand-ins such as USER-1.
- **Two new tests from outside,** both only within a scope you signed: whether a firewall blocks what it should, and how a website is set up.
- **15 skills in place of one,** from a full check-up to a fix plan and a report for a client.
- The skill `security-validation` is now `network-scan`.
