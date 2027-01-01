"""Uses Sentinel-RT on Windows the way a person does: a check-up of this computer, signing and
resuming by typing into PowerShell, and the tests from outside, one of them with the real Nmap.

    pip install pywinpty
    python crates/cli/tests/windows/by_hand.py target/debug/sentinel.exe
"""

import http.server
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

from winpty import PtyProcess

SENTINEL = os.path.abspath(sys.argv[1])
# Spaces and an apostrophe, because real folders have them.
HOME = os.path.join(tempfile.mkdtemp(), "Asha's files")
os.mkdir(HOME)
ENV = {**os.environ, "USERPROFILE": HOME}


def show(title, text):
    print(f"\n=== {title}\n{text.strip()}", flush=True)
    return text


def run(*args):
    done = subprocess.run([SENTINEL, *args], cwd=HOME, env=ENV, capture_output=True, text=True, encoding="utf-8")
    text = show("sentinel " + " ".join(args), done.stdout + done.stderr)
    assert done.returncode == 0, f"exit code {done.returncode}"
    return text


def type_into_powershell(command, prompt, answer):
    """Pastes the command that Sentinel-RT suggested, waits for its question and answers it."""
    shell = PtyProcess.spawn(["powershell", "-NoProfile", "-Command", command], cwd=HOME, env=ENV, dimensions=(60, 160))
    seen = []

    def read():
        try:
            while True:
                seen.append(shell.read(4096))
        except EOFError:
            pass

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    deadline = time.monotonic() + 60
    while prompt not in screen(seen):
        assert time.monotonic() < deadline, f"never asked: {screen(seen)}"
        time.sleep(0.1)
    shell.write(answer + "\r\n")
    code = shell.wait()
    reader.join(10)
    text = show(f"in PowerShell: {command}   (typed: {answer})", screen(seen))
    assert code == 0, f"exit code {code}"
    return text


def screen(seen):
    """What was shown, without the terminal's own control sequences."""
    return re.sub(r"\x1b(\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\))", "", "".join(seen))


def suggested(text, after):
    return text.split(after, 1)[1].splitlines()[0].strip()


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 8000), Quiet)
server.handle_error = lambda *_: None  # Nmap hangs up on it, which is no problem here.
threading.Thread(target=server.serve_forever, daemon=True).start()

checked = run("checkup", "--days", "3")
report = suggested(checked, "The report: ")
assert os.environ["COMPUTERNAME"].lower() in open(report, encoding="utf-8").read().lower()
brief = suggested(checked, "For Claude: ").split(" (no names")[0]
assert os.environ["COMPUTERNAME"].lower() not in open(brief, encoding="utf-8").read().lower()
assert "unchanged" in run("verify")

tests = [word for test in ("port-scan", "firewall-test", "website-check") for word in ("--test", test)]
drafted = run("draft", "my lab", "--owner", "Asha Rao", "--target", "127.0.0.1", *tests)
signed = type_into_powershell(suggested(drafted, "To sign this scope: "), "Type authorized", "authorized")
assert "Signed." in signed
started = time.monotonic()
scanned = run("scan", "my lab")
print(f"(the scan took {time.monotonic() - started:.0f} seconds)")
assert "8000/tcp" in scanned
tested = run("firewall-test", "my lab", "--open", "8000", "--blocked", "8001")
# Nothing listens on 8001, and a refusal alone never proves that something blocks it.
assert "1 as expected, 0 not as expected, 1 unclear" in tested
assert "WEB-01" in run("website-check", "my lab", "--port", "8000")
stopped = run("stop")
resumed = type_into_powershell(suggested(stopped, "Allow scans again with: "), "resume", "resume")
assert "intact" in run("audit")
print("\nEverything worked, including typing into PowerShell.")
