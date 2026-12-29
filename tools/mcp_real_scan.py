"""Scan the tool definitions of official MCP reference servers.

Installs nothing itself: run tools/mcp_real_scan.sh (or the CI job) first.
Writes results/mcp-real-servers.json with every tool, its hash and any
findings, so a later run shows if an upstream definition changed.
"""
import json
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from agenttrust.mcp import inspect_tool, list_tools, pin_tools, shadowed_names, verdict  # noqa: E402

NM = os.environ.get("MCP_NODE_MODULES", "/tmp/mcpreal/node_modules")
FS_ROOT = os.environ.get("MCP_FS_ROOT", "/tmp/mcpfs")


def servers():
    js = lambda pkg: ["node", f"{NM}/@modelcontextprotocol/{pkg}/dist/index.js"]
    return {
        "server-filesystem": js("server-filesystem") + [FS_ROOT],
        "server-memory": js("server-memory"),
        "server-everything": js("server-everything"),
        "server-sequential-thinking": js("server-sequential-thinking"),
        "mcp-server-fetch": [shutil.which("mcp-server-fetch") or "mcp-server-fetch"],
        "mcp-server-git": [shutil.which("mcp-server-git") or "mcp-server-git"],
        "mcp-server-time": [shutil.which("mcp-server-time") or "mcp-server-time"],
    }


def main(out_path="results/mcp-real-servers.json"):
    os.makedirs(FS_ROOT, exist_ok=True)
    versions = json.loads(os.environ.get("MCP_VERSIONS", "{}"))
    report = {"servers": [], "summary": {}}
    for name, cmd in servers().items():
        tools = list_tools(cmd, timeout=60)
        cross = {f.tool: [f] for f in shadowed_names(tools)}
        rows = []
        for t in tools:
            fs = inspect_tool(t) + cross.get(t["name"], [])
            rows.append({"tool": t["name"], "blocked": verdict(fs), "findings": [f.to_dict() for f in fs]})
        report["servers"].append({"server": name, "version": versions.get(name, ""), "tools": len(tools),
                                  "blocked": sum(r["blocked"] for r in rows), "warnings": sum(bool(r["findings"]) and not r["blocked"] for r in rows),
                                  "pins": pin_tools(tools), "rows": rows})
        print(f"{name:28} tools={len(tools):3} blocked={report['servers'][-1]['blocked']} warnings={report['servers'][-1]['warnings']}")
    s = report["servers"]
    report["summary"] = {"servers": len(s), "tools": sum(x["tools"] for x in s), "blocked": sum(x["blocked"] for x in s), "warnings": sum(x["warnings"] for x in s)}
    json.dump(report, open(os.path.join(ROOT, out_path), "w"), indent=1)
    print(report["summary"])
    return 1 if report["summary"]["blocked"] else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
