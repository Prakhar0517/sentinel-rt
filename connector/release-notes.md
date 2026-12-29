## Which file do I need?

| You want | Download |
| --- | --- |
| Everything: advice, scans and reports, on your own PC | **sentinel-rt-plugin.zip** |
| Only the advice, reviews and reports. There is no program in it | **security-validation-skill.zip** |
| Only the `sentinel` command, without Claude | **sentinel-windows-x64.zip** or **sentinel-linux-x64.tar.gz** |
| The scanner by itself, if the desktop app doesn't show it after the upload | **sentinel-rt.mcpb** |

Upload the first or the second one in Claude, as it is, under **Plugins → Add → Upload plugin**. One of
them is enough: the plugin already contains the skill. The steps are in
[the guide](https://github.com/Prakhar0517/sentinel-rt#set-up).

On a work computer, ask your IT team before you install Nmap or scan anything.

## New in 0.1.1

- The files to upload are ordinary zip files now, so Windows shows them as such.
- One upload is enough for the desktop app too. The separate scanner file is only a fallback.
- Every change is now tried on a real Windows machine: signing by typing into PowerShell, a scan with
  the real Nmap, the emergency stop and the log.
- When Nmap is missing, the scanner asks about work computers before it suggests installing it.
