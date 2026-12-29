"""Put the AgentTrust proxy in front of the official MCP filesystem server and try
an allowed read, a read outside the allowed folder, path traversal, a write that
needs approval and an ungranted tool. Fails if any result is not as expected."""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NM = os.environ.get("MCP_NODE_MODULES", "/tmp/mcpreal/node_modules")


def main():
    base = tempfile.mkdtemp()
    os.makedirs(f"{base}/project")
    open(f"{base}/project/a.txt", "w").write("hello")
    open(f"{base}/secret_key", "w").write("-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE\n")
    pol = f"{base}/policy.yaml"
    open(pol, "w").write(f"""version: 1
defaults: {{deny_unknown_agents: true}}
agents:
  desktop-assistant:
    tools:
      mcp.fs.read_text_file: {{allow_paths: [{base}/project]}}
      mcp.fs.write_file: {{require_approval: true}}
""")
    cmd = [sys.executable, "-m", "agenttrust", "--policy", pol, "mcp-proxy", "--server", "fs", "--agent", "desktop-assistant", "--",
           "node", f"{NM}/@modelcontextprotocol/server-filesystem/dist/index.js", base]
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, cwd=ROOT)  # nosec B603

    def rq(i, m, pr):
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": m, "params": pr}) + "\n")
        p.stdin.flush()
        while True:
            r = json.loads(p.stdout.readline())
            if r.get("id") == i:
                return r

    rq(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "check", "version": "1"}})
    listed = len(rq(2, "tools/list", {})["result"]["tools"])
    cases = [
        ("allowed read", "read_text_file", {"path": f"{base}/project/a.txt"}, "allowed"),
        ("read outside folder", "read_text_file", {"path": f"{base}/secret_key"}, "path_not_allowed"),
        ("path traversal", "read_text_file", {"path": f"{base}/project/../secret_key"}, "path_not_allowed"),
        ("write needs approval", "write_file", {"path": f"{base}/project/b.txt", "content": "x"}, "human_approval"),
        ("tool not granted", "move_file", {"source": f"{base}/project/a.txt", "destination": f"{base}/x"}, "tool_not_granted"),
    ]
    rows, ok = [], True
    for i, (title, tool, args, want) in enumerate(cases, start=3):
        r = rq(i, "tools/call", {"name": tool, "arguments": args})
        got = "allowed" if "result" in r and not r["result"].get("isError") else (r.get("error", {}).get("data") or {}).get("rule", "error")
        rows.append({"case": title, "tool": tool, "expected": want, "got": got})
        ok &= got == want
        print(f"{'PASS' if got == want else 'FAIL'}  {title:22} {tool:15} -> {got}")
    p.stdin.close()
    p.wait(10)
    os.makedirs(f"{ROOT}/results", exist_ok=True)
    json.dump({"server": "@modelcontextprotocol/server-filesystem@2.6.0", "tools_listed": listed, "cases": rows, "all_passed": ok},
              open(f"{ROOT}/results/mcp-real-proxy.json", "w"), indent=1)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
