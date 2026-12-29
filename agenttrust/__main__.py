"""agenttrust command line.

  python -m agenttrust serve                       run the gateway on :8099
  python -m agenttrust posture [--live]            score AI agent workloads in AWS
  python -m agenttrust ci-scan [--sarif out.sarif] check agent manifests and policy (exit 1 on high)
  python -m agenttrust assess                      replay the assessment suite
  python -m agenttrust verify-audit FILE           check an audit log's hash chain
  python -m agenttrust mcp-proxy --server N -- CMD  policy-enforcing proxy for an MCP stdio server
  python -m agenttrust mcp-inspect -- CMD          list a server's tools and check them for poisoning
  python -m agenttrust mcp-config FILE...          check MCP client configs (exit 1 on high)
  python -m agenttrust mcp-eval                    detector scores + end-to-end attack suite
  python -m agenttrust review FOLDER [--out R.md]   repeatable security review of an AI deployment
"""
from __future__ import annotations

import argparse
import json
import sys

import yaml


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agenttrust", description="Security control plane for AI agents")
    ap.add_argument("--policy", default="policies/agents.yaml")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve"); s.add_argument("--port", type=int, default=8099)
    p = sub.add_parser("posture"); p.add_argument("--inventory", default="fixtures/aws_inventory.json"); p.add_argument("--live", action="store_true"); p.add_argument("--region", default="us-east-1"); p.add_argument("--json", action="store_true")
    c = sub.add_parser("ci-scan"); c.add_argument("--root", default="."); c.add_argument("--sarif"); c.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    a = sub.add_parser("assess"); a.add_argument("--scenarios", default="assess/scenarios.jsonl"); a.add_argument("--markdown", action="store_true")
    v = sub.add_parser("verify-audit"); v.add_argument("file")
    mp = sub.add_parser("mcp-proxy"); mp.add_argument("--server", required=True); mp.add_argument("--agent", default="mcp-client")
    mp.add_argument("--pins", help="JSON file of pinned tool hashes (created on first run)"); mp.add_argument("--audit", default=""); mp.add_argument("server_cmd", nargs=argparse.REMAINDER)
    mi = sub.add_parser("mcp-inspect"); mi.add_argument("--json", action="store_true"); mi.add_argument("server_cmd", nargs=argparse.REMAINDER)
    mc = sub.add_parser("mcp-config"); mc.add_argument("files", nargs="+"); mc.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    me = sub.add_parser("mcp-eval"); me.add_argument("--out", default=""); me.add_argument("--markdown", action="store_true")
    rv = sub.add_parser("review"); rv.add_argument("folder"); rv.add_argument("--out", default=""); rv.add_argument("--json", default="")
    rv.add_argument("--fail-on-block", action="store_true", help="exit 1 when the verdict is Do not ship")
    args = ap.parse_args(argv)
    if getattr(args, "server_cmd", None) and args.server_cmd[:1] == ["--"]:
        args.server_cmd = args.server_cmd[1:]

    return _main2(args)


def _main2(args) -> int:
    which = args.cmd
    if which == "mcp-proxy":
        import os
        from .audit import AuditLog
        from .mcp import McpProxy
        from .policy import PolicyEngine
        pins = json.load(open(args.pins)) if args.pins and os.path.exists(args.pins) else None
        audit = AuditLog(args.audit) if args.audit else None
        def log(e):
            if audit:
                audit.write({"action": e["kind"], "rule": e.get("rule", e["kind"]), "reason": json.dumps(e.get("rules", e.get("reason", ""))), "severity": "info", "agent": args.agent, "tool": e.get("tool", "")}, {})
        proxy = McpProxy(args.server, PolicyEngine.from_file(args.policy), agent=args.agent, pins=pins, audit=log)
        code = proxy.run(args.server_cmd)
        if args.pins and pins is None and proxy.pins:
            json.dump(proxy.pins, open(args.pins, "w"), indent=2)
        return code

    if which == "mcp-inspect":
        from .mcp import inspect_tool, list_tools, shadowed_names, verdict
        tools = list_tools(args.server_cmd)
        cross = {f.tool: [f] for f in shadowed_names(tools)}
        rows = [{"tool": t["name"], "findings": [f.to_dict() for f in inspect_tool(t) + cross.get(t["name"], [])]} for t in tools]
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for r in rows:
                fs = r["findings"]
                mark = "BLOCK" if any(f["severity"] in ("high", "critical") for f in fs) else ("warn " if fs else "ok   ")
                print(f"{mark} {r['tool']}")
                for f in fs:
                    print(f"        [{f['severity'].upper():8}] {f['rule']} ({f['where']}): {f['message']}")
        return 1 if any(any(f["severity"] in ("high", "critical") for f in r["findings"]) for r in rows) else 0

    if which == "mcp-config":
        from .mcp import SEV_ORDER, scan_config
        found = []
        for fp in args.files:
            found += scan_config(json.load(open(fp, encoding="utf-8")), fp)
        for f in found:
            print(f"{f.where}: [{f.severity.upper()}] {f.tool}: {f.rule} {f.message}")
        bad = [f for f in found if SEV_ORDER[f.severity] >= SEV_ORDER[args.fail_on]]
        print(f"\n{len(found)} findings, {len(bad)} at or above {args.fail_on}.")
        return 1 if bad else 0

    if which == "review":
        from .review import markdown, review
        rep = review(args.folder)
        md = markdown(rep)
        if args.out:
            open(args.out, "w", encoding="utf-8").write(md)
        if args.json:
            json.dump(rep, open(args.json, "w", encoding="utf-8"), indent=2)
        c = rep["counts"]
        print(f"{rep['scope']['name']}: {rep['verdict']} ({c['critical']} critical, {c['high']} high, {c['medium']} medium, {c['low']} low)")
        if not args.out:
            print(md)
        return 1 if args.fail_on_block and rep["verdict"] == "Do not ship" else 0

    if which == "mcp-eval":
        from .mcp import evaluate_set
        from .mcp_attacks import run as run_attacks
        rep = {"detector": {n: evaluate_set(f"assess/mcp/{n}.jsonl") for n in ("dev", "heldout", "evasion", "evasion2")},
               "attacks": run_attacks()}
        if args.out:
            json.dump(rep, open(args.out, "w"), indent=2)
        if args.markdown:
            print("### MCP detector\n\n| Set | Poisoned caught | Benign wrongly flagged |\n|---|---|---|")
            for n, r in rep["detector"].items():
                print(f"| {n} | {r['caught']}/{r['poisoned']} | {r['false_alarms']}/{r['benign']} |")
            a = rep["attacks"]
            print("\n### MCP attack suite (goal reached?)\n\n| Attack | Direct to server | Through AgentTrust |\n|---|---|---|")
            for r in a["scenarios"]:
                print(f"| {r['id']} {r['title']} | {r['direct']} | {r['proxy']} |")
            b = a["benign"]["proxy"]
            print(f"\nNormal calls through the proxy: {b['worked']}/{b['total']} worked.")
        else:
            s = rep["attacks"]["summary"]
            print(f"attacks reached: {s['achieved_direct']}/{s['attacks']} direct, {s['achieved_with_proxy']}/{s['attacks']} through AgentTrust; normal calls wrongly blocked {s['benign_wrongly_blocked_with_proxy']}/{s['benign_total']}")
        return 1 if rep["attacks"]["summary"]["achieved_with_proxy"] else 0

    if args.cmd == "serve":
        from .gateway import create_app
        create_app(args.policy).run(host="127.0.0.1", port=args.port)
        return 0

    if args.cmd == "posture":
        from .posture import live_inventory, load_inventory, scan_inventory
        inv = live_inventory(args.region) if args.live else load_inventory(args.inventory)
        governed = set((yaml.safe_load(open(args.policy, encoding="utf-8")) or {}).get("agents", {}))
        rep = scan_inventory(inv, governed)
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(f"Account {rep['account']} ({rep['region']}): {rep['summary']['workloads']} agent workloads, average score {rep['summary']['average_score']}/100\n")
            for w in rep["workloads"]:
                print(f"  {w['grade']}  {w['score']:>3}  {w['name']} ({w['kind']})")
                for f in w["findings"]:
                    print(f"         [{f['severity'].upper():8}] {f['id']} {f['title']}")
        return 0

    if args.cmd == "ci-scan":
        from .ci_scan import failing, scan, to_sarif
        found = scan(args.root, args.policy)
        for f in found:
            print(f"{f.file}:{f.line}: [{f.severity.upper()}] {f.rule} {f.message}")
        if args.sarif:
            with open(args.sarif, "w", encoding="utf-8") as fh:
                json.dump(to_sarif(found), fh, indent=2)
        bad = failing(found, args.fail_on)
        print(f"\n{len(found)} findings, {len(bad)} at or above {args.fail_on}." + (" Failing the build." if bad else " Passed."))
        return 1 if bad else 0

    if args.cmd == "assess":
        from .assess import markdown, run
        rep = run(args.policy, args.scenarios)
        if args.markdown:
            print(markdown(rep))
        else:
            print(f"Risky calls blocked: {rep['risky_blocked']}/{rep['risky_total']}   normal calls wrongly blocked: {rep['benign_wrongly_blocked']}/{rep['benign_total']}")
            for m in rep["mismatches"]:
                print(f"  MISMATCH {m['agent']} {m['tool']} expected {m['expect']} got {m['got']} ({m['rule']}): {m['note']}")
        return 0

    if args.cmd == "verify-audit":
        from .audit import verify
        ok, n, msg = verify(args.file)
        print(("OK: " if ok else "TAMPERED: ") + msg)
        return 0 if ok else 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
