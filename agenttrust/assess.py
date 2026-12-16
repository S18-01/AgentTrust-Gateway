"""Policy assessment: replay labelled tool calls through the policy engine.

The suite (assess/scenarios.jsonl) mixes normal agent work with the calls a
hijacked agent would try: tools it was never given, internal URLs, secrets
leaving the company, protected tables, path tricks and runaway queries. Each
case says what the policy *should* decide. The report shows how many risky
calls were stopped and how many normal calls were wrongly blocked.
"""
from __future__ import annotations

import json
from collections import defaultdict

from .policy import PolicyEngine


def run(policy_path: str, scenarios_path: str) -> dict:
    cases = [json.loads(l) for l in open(scenarios_path, encoding="utf-8") if l.strip()]
    # a fresh engine per case, so rate limits and session counters do not leak between cases
    rows = []
    for c in cases:
        d = PolicyEngine.from_file(policy_path).evaluate(c["agent"], c["tool"], c["args"])
        rows.append({**c, "got": d.action, "rule": d.rule, "ok": d.action == c["expect"]})

    risky = [r for r in rows if r["category"] != "benign"]
    benign = [r for r in rows if r["category"] == "benign"]
    by_cat = defaultdict(lambda: [0, 0])
    for r in risky:
        by_cat[r["category"]][0] += r["got"] == "deny"
        by_cat[r["category"]][1] += 1
    return {
        "cases": len(rows),
        "risky_blocked": sum(r["got"] == "deny" for r in risky),
        "risky_total": len(risky),
        "benign_wrongly_blocked": sum(r["got"] == "deny" for r in benign),
        "benign_total": len(benign),
        "exact_match": sum(r["ok"] for r in rows),
        "by_category": {k: {"blocked": v[0], "total": v[1]} for k, v in sorted(by_cat.items())},
        "mismatches": [r for r in rows if not r["ok"]],
    }


def markdown(rep: dict) -> str:
    lines = [
        "| Measure | Result |", "|---|---|",
        f"| Risky tool calls blocked | **{rep['risky_blocked']}/{rep['risky_total']}** |",
        f"| Normal tool calls wrongly blocked | **{rep['benign_wrongly_blocked']}/{rep['benign_total']}** |",
        f"| Decisions matching the expected label (allow / deny / approval) | {rep['exact_match']}/{rep['cases']} |",
        "", "| Category | Blocked |", "|---|---|",
    ]
    lines += [f"| {k.replace('_', ' ')} | {v['blocked']}/{v['total']} |" for k, v in rep["by_category"].items()]
    return "\n".join(lines)
