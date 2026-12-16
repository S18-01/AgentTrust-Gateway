"""agenttrust command line.

  python -m agenttrust serve                       run the gateway on :8099
  python -m agenttrust posture [--live]            score AI agent workloads in AWS
  python -m agenttrust ci-scan [--sarif out.sarif] check agent manifests and policy (exit 1 on high)
  python -m agenttrust assess                      replay the assessment suite
  python -m agenttrust verify-audit FILE           check an audit log's hash chain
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
    args = ap.parse_args(argv)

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
