"""Uses the connector as an AI app does, and writes down what it hears."""
import json, subprocess, sys, time
exe, folder, as_admin, out = sys.argv[1], sys.argv[2], sys.argv[3] == "admin", open(sys.argv[4], "w", encoding="utf-8")
def note(*words):
    print(*words, file=out, flush=True)
note(subprocess.run(["whoami", "/groups", "/fo", "csv", "/nh"], capture_output=True, text=True).stdout[-900:])
p = subprocess.Popen([exe, "--state", folder + r"\state", "mcp", "--folder", folder], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
n = 0
def ask(method, params):
    global n; n += 1
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": n, "method": method, "params": params}) + "\n"); p.stdin.flush()
    return json.loads(p.stdout.readline())
def call(tool, **arguments):
    begin = time.time()
    answer = ask("tools/call", {"name": "sentinel_rt_" + tool, "arguments": arguments})
    result = answer.get("result", answer)
    shown = result.get("structuredContent") or result
    note(f"\n=== {tool} {arguments} ({time.time() - begin:.1f} s){' ERROR' if result.get('isError') else ''}")
    note(json.dumps(shown, indent=1, ensure_ascii=False).replace("\\n", "\n")[:6000])
    return shown
ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "Trial", "version": "1"}})
call("status")
call("start_checkup", as_administrator=as_admin)
for _ in range(20):
    result = call("checkup_result", wait_seconds=45)
    if result.get("status") != "running":
        break
for part in ["overview", "changes", "reachable", "accounts", "events"]:
    call("read_checkup", part=part)
call("read_checkup", part="findings", area="startup")
call("find_events", search="4625")
call("audit_log", last=3)
p.kill()
note("END")
