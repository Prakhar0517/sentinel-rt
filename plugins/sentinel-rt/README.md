# Sentinel-RT

Ask Claude what is exposed on your own computers and network. It can only scan what you signed for.

- **The skill**, `security-validation`, teaches Claude to agree a scope, explain open ports, check
  whether your monitoring noticed, review Azure DDoS and WAF settings, and write the report. It works
  in every Claude app.
- **The scanner** is a small program that runs on your computer and uses
  [Nmap](https://nmap.org/download), which you install yourself. It runs a scan only inside a scope
  that you signed in your own terminal. Claude Code, and Cowork when it works on your computer, start
  it by themselves. If you added the plugin from GitHub, they download it from this project's release
  first. For the desktop app's chat, you
  [install it with a double-click](https://github.com/Prakhar0517/sentinel-rt#2-let-claude-scan).

It keeps scopes and results in `Sentinel-RT` and its keys and audit log in `.sentinel-rt`, both in
your home folder. It contacts only the addresses you signed for and sends nothing anywhere else.

Scan only systems you own or have written permission to test. On a work computer, ask your IT team
first, even to scan that computer itself.

Start here: [the full guide](https://github.com/Prakhar0517/sentinel-rt#readme).
