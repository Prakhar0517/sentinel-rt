"""Uses Sentinel-RT on Windows the way a person does: signing and resuming by typing into
PowerShell, and scanning this computer with the real Nmap.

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

drafted = run("draft", "my lab", "--owner", "Asha Rao", "--target", "127.0.0.1")
signed = type_into_powershell(suggested(drafted, "To sign this scope: "), "Type authorized", "authorized")
assert "Signed." in signed
started = time.monotonic()
scanned = run("scan", "my lab")
print(f"(the scan took {time.monotonic() - started:.0f} seconds)")
assert "8000/tcp" in scanned
stopped = run("stop")
resumed = type_into_powershell(suggested(stopped, "Allow scans again with: "), "resume", "resume")
assert "intact" in run("audit")
print("\nEverything worked, including typing into PowerShell.")
