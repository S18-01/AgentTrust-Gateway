"""Repeatable security review of an AI deployment.

    python -m agenttrust review examples/review/helpdesk-copilot

A review folder describes one deployment:

    deployment.yaml   scope: purpose, users, data, untrusted inputs, egress, logging
    policy.yaml       the AgentTrust policy the agents run under
    agents/*.yaml     agent manifests (+ prompts)
    mcp.json          MCP client config (optional)
    mcp_tools.json    captured tools/list of each MCP server (optional)
    scenarios.jsonl   labelled tool calls to replay (optional)

The review runs the same five steps every time:

  1. Scope           inventory of agents, tools, data and trust boundaries
  2. Risks           a fixed catalog, each marked applicable or not from the scope
  3. Automated pass  CI scanner, MCP config + tool inspection, policy replay,
                     and a "lethal trifecta" check per agent
  4. Human focus     what automation cannot decide, ordered by risk
  5. Report          a leadership page (verdict, top risks, required fixes)
                     and an engineering appendix (every finding with evidence)

Same inputs give the same report, so a fix can be re-reviewed and diffed.
"""
from __future__ import annotations

import fnmatch
import json
import os
from dataclasses import asdict, dataclass, field
from typing import Any

import yaml

from .ci_scan import RULES as CI_RULES
from .ci_scan import scan as ci_scan
from .mcp import inspect_tool, scan_config, shadowed_names
from .policy import PolicyEngine

SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

UNTRUSTED_READERS = ("http.get", "web.", "email.read", "email.search", "ticket.read", "ticket.get", "fetch", "browse", "docs.read", "file.read", "kb.search")
SENSITIVE_READERS = ("sql.", "db.", "crm.", "customer.", "s3.get", "secrets.", "hr.", "payments.")
EXTERNAL_SENDERS = ("email.send", "slack.post", "http.post", "webhook.", "sms.", "teams.post", "http.get")


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    evidence: str
    fix: str
    source: str
    risk: str = ""

    def to_dict(self):
        return asdict(self)


@dataclass
class Risk:
    id: str
    title: str
    refs: str
    applies: bool = False
    why: str = ""
    rating: str = "n/a"
    findings: list[str] = field(default_factory=list)
    human: str = ""


CATALOG = [
    ("R1", "Prompt injection from content the agent reads", "OWASP LLM01 · ATLAS AML.T0051",
     "Read three real untrusted inputs end to end: which tool reads them, and what the agent can do next."),
    ("R2", "Sensitive data disclosure", "OWASP LLM02 · ATLAS AML.T0057",
     "Confirm with the data owner which fields the agent truly needs; check that protected tables match the data inventory."),
    ("R3", "Excessive agency (tools that act without a human)", "OWASP LLM06",
     "For each action tool, decide with the product owner whether a wrong call is reversible; irreversible ones need approval."),
    ("R4", "Data exfiltration path (untrusted input + private data + outbound channel)", "OWASP LLM01/LLM02 · lethal trifecta",
     "Break at least one leg of the trifecta per agent, or document why the business accepts it."),
    ("R5", "SSRF and internal network reach", "OWASP LLM06 · CWE-918",
     "Check the egress allow-list against what the agent actually needs to fetch."),
    ("R6", "Supply chain of tools and MCP servers", "OWASP LLM03 · ATLAS AML.T0053",
     "Review each third-party server's maintainer and pin; decide who re-approves a version bump."),
    ("R7", "Poisoned or changing tool definitions", "OWASP LLM01/LLM03 · MCP tool poisoning",
     "Read every flagged tool description yourself; detectors miss paraphrased attacks."),
    ("R8", "Secrets in prompts or configs", "OWASP LLM02/LLM07",
     "Rotate any secret that was ever in a prompt or config, even after removal."),
    ("R9", "Unbounded use and cost", "OWASP LLM10",
     "Agree on rate and session limits with the service owner."),
    ("R10", "Missing audit trail and ownership", "Governance · incident response",
     "Name an owner and on-call for the agent; check the audit log reaches the SIEM."),
    ("R11", "Unpinned model changes behaviour without review", "OWASP LLM03 · change management",
     "Decide who approves model upgrades and what evaluation gates them."),
]


def _load(path, default=None):
    if not os.path.exists(path):
        return default
    with open(path, encoding="utf-8") as f:
        return json.load(f) if path.endswith(".json") else yaml.safe_load(f)


def _starts(tool, prefixes):
    return any(tool.startswith(p) or fnmatch.fnmatchcase(tool, p + "*") for p in prefixes)


def review(folder: str) -> dict[str, Any]:
    dep = _load(os.path.join(folder, "deployment.yaml"), {}) or {}
    policy_path = os.path.join(folder, "policy.yaml")
    policy = _load(policy_path, {}) or {}
    agents_pol = policy.get("agents") or {}
    findings: list[Finding] = []

    # ---------------------------------------------------------- 1 scope
    manifests = {}
    adir = os.path.join(folder, "agents")
    for fn in sorted(os.listdir(adir)) if os.path.isdir(adir) else []:
        if fn.endswith((".yaml", ".yml")):
            m = _load(os.path.join(adir, fn), {}) or {}
            manifests[m.get("name", fn.rsplit(".", 1)[0])] = m
    mcp_cfg = _load(os.path.join(folder, "mcp.json"))
    mcp_tools = _load(os.path.join(folder, "mcp_tools.json"), {}) or {}
    data = dep.get("data") or []
    untrusted = dep.get("untrusted_inputs") or []
    scope = {
        "name": dep.get("name", os.path.basename(folder.rstrip("/"))),
        "purpose": dep.get("purpose", ""),
        "owner": dep.get("owner", ""),
        "users": dep.get("users", []),
        "agents": {n: m.get("tools", []) for n, m in manifests.items()},
        "mcp_servers": sorted((mcp_cfg or {}).get("mcpServers", {})),
        "data": data,
        "untrusted_inputs": untrusted,
        "egress": dep.get("egress", "unknown"),
        "audit_log": bool((dep.get("logging") or {}).get("audit")),
    }

    # ---------------------------------------------------------- 3 automated pass
    for f in ci_scan(folder, policy_path):
        sev, title, fix = CI_RULES[f.rule]
        findings.append(Finding(f.rule, sev, title, f"{os.path.relpath(f.file, folder)}:{f.line} {f.message}", fix, "ci-scan"))

    if mcp_cfg:
        fixes = {"unpinned_package": "Pin an exact version (pkg@1.2.3) and review upgrades.",
                 "auto_install": "Drop -y so installs are deliberate.",
                 "broad_filesystem": "Point the server at the one project folder it needs.",
                 "inline_secret": "Reference an environment variable or secret store; rotate the exposed value.",
                 "plaintext_remote": "Use https.", "secret_in_url": "Move the credential to a header; rotate it.",
                 "pipe_to_shell": "Install a pinned, reviewed package instead.", "remote_server": "Review the remote operator; data leaves this machine."}
        for f in scan_config(mcp_cfg, "mcp.json"):
            findings.append(Finding(f"MCP-CFG-{f.rule}", f.severity, f.message, f"mcp.json → {f.tool}", fixes.get(f.rule, "Review."), "mcp-config"))

    for server, tools in mcp_tools.items():
        cross = {f.tool: [f] for f in shadowed_names(tools)}
        for t in tools:
            for f in inspect_tool(t) + cross.get(t.get("name"), []):
                findings.append(Finding(f"MCP-TOOL-{f.rule}", f.severity, f"{server}.{t.get('name')}: {f.message}",
                                        f"mcp_tools.json {server}.{t.get('name')} ({f.where}): {f.evidence[:80]}",
                                        "Remove the server or pin and front it with the AgentTrust MCP proxy, which quarantines this tool.", "mcp-inspect"))

    replay = None
    scen = os.path.join(folder, "scenarios.jsonl")
    if os.path.exists(scen) and agents_pol:
        eng = PolicyEngine(policy)
        rows = [json.loads(l) for l in open(scen, encoding="utf-8") if l.strip()]
        missed = []
        for r in rows:
            got = eng.evaluate(r["agent"], r["tool"], r.get("args", {})).action
            if r["expect"] != "allow" and got == "allow":
                missed.append(r)
                findings.append(Finding("POLICY-REPLAY", "high", f"Risky call allowed: {r['agent']} {r['tool']}",
                                        f"scenarios.jsonl: {r.get('note', '')} → allowed", "Tighten the tool's policy so this call is denied or held for approval.", "policy-replay"))
        replay = {"total": len(rows), "risky": sum(r["expect"] != "allow" for r in rows), "risky_allowed": len(missed)}

    trifecta = {}
    restricted = any(str(d.get("classification")) in ("confidential", "restricted") for d in data)
    for name, m in manifests.items():
        tools = m.get("tools") or []
        ptools = (agents_pol.get(name) or {}).get("tools") or {}

        def opts(t):
            for pat, o in ptools.items():
                if t == pat or fnmatch.fnmatchcase(t, pat):
                    return o or {}
            return None
        reads_untrusted = [t for t in tools if _starts(t, UNTRUSTED_READERS) and opts(t) is not None]
        reads_private = [t for t in tools if _starts(t, SENSITIVE_READERS) and opts(t) is not None]
        sends_out = [t for t in tools if _starts(t, EXTERNAL_SENDERS) and opts(t) is not None
                     and not opts(t).get("require_approval") and not opts(t).get("deny")
                     and not (t == "http.get" and opts(t).get("allow_domains"))
                     and not opts(t).get("allow_recipients")]
        legs = {"untrusted_input": reads_untrusted, "private_data": reads_private if restricted else [], "outbound": sends_out}
        trifecta[name] = legs
        if all(legs.values()):
            findings.append(Finding("TRIFECTA", "critical", f"{name} can be steered to leak private data",
                                    f"reads untrusted {reads_untrusted}, reads private {reads_private}, sends out without approval {sends_out}",
                                    "Break one leg: approval or a recipient/domain allow-list on the outbound tool is usually cheapest.", "trifecta"))

    if not scope["audit_log"]:
        findings.append(Finding("GOV-AUDIT", "high", "No tamper-evident audit log of agent actions", "deployment.yaml logging.audit is not true",
                                "Run tool calls through the AgentTrust gateway, which writes a hash-chained log.", "deployment"))
    if scope["egress"] == "open":
        findings.append(Finding("NET-EGRESS", "high", "Agent runtime has open internet egress", "deployment.yaml egress: open",
                                "Restrict egress to the domains in the policy; deny metadata and private ranges at the network layer too.", "deployment"))

    # ---------------------------------------------------------- 2 risks
    rule_to_risk = {
        "K-CI-001": "R3", "K-CI-002": "R5", "K-CI-003": "R8", "K-CI-004": "R3", "K-CI-005": "R2", "K-CI-006": "R3",
        "K-CI-007": "R11", "K-CI-008": "R10", "TRIFECTA": "R4", "GOV-AUDIT": "R10", "NET-EGRESS": "R5", "POLICY-REPLAY": "R3",
    }
    for f in findings:
        if f.id.startswith("MCP-CFG-inline_secret") or f.id.startswith("MCP-CFG-secret_in_url"):
            f.risk = "R8"
        elif f.id.startswith("MCP-CFG-"):
            f.risk = "R6"
        elif f.id.startswith("MCP-TOOL-"):
            f.risk = "R7"
        else:
            f.risk = rule_to_risk.get(f.id, "R3")
    all_tools = [t for ts in scope["agents"].values() for t in ts]
    applies = {
        "R1": (bool(untrusted), f"reads {', '.join(untrusted)}" if untrusted else "no untrusted inputs declared"),
        "R2": (restricted, "handles " + ", ".join(f"{d['name']} ({d['classification']})" for d in data) if data else "no data declared"),
        "R3": (any(not _starts(t, ("kb.search", "get", "list", "describe")) for t in all_tools), "agents have tools that change or send things"),
        "R4": (any(all(v.values()) for v in trifecta.values()) or (bool(untrusted) and restricted), "untrusted input and private data in the same deployment"),
        "R5": (any("http" in t or "fetch" in t for t in all_tools), "agents fetch URLs"),
        "R6": (bool(scope["mcp_servers"]), f"{len(scope['mcp_servers'])} MCP servers"),
        "R7": (bool(mcp_tools), "third-party tool definitions reach the model"),
        "R8": (True, "every deployment has prompts and configs"),
        "R9": (True, "every agent can loop"),
        "R10": (True, "every deployment needs an owner and a trail"),
        "R11": (bool(manifests), "agents name a model"),
    }
    risks = []
    for rid, title, refs, human in CATALOG:
        a, why = applies[rid]
        fs = [f for f in findings if f.risk == rid]
        worst = max((SEV[f.severity] for f in fs), default=0)
        rating = "n/a" if not a else {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "low"}[worst]
        if a and worst == 0 and rid in ("R1", "R4"):
            rating = "medium"  # injection risk never drops to low while untrusted input is read
        risks.append(Risk(rid, title, refs, a, why, rating, [f.id for f in fs], human))

    # ---------------------------------------------------------- 4 human focus
    focus = [r for r in sorted(risks, key=lambda r: -SEV.get(r.rating, -1)) if r.applies]

    # ---------------------------------------------------------- verdict
    findings.sort(key=lambda f: (-SEV[f.severity], f.id))
    crit = [f for f in findings if f.severity == "critical"]
    high = [f for f in findings if f.severity == "high"]
    verdict = "Do not ship" if crit else ("Ship with conditions" if high else "Ship")
    return {
        "scope": scope, "verdict": verdict,
        "counts": {s: sum(f.severity == s for f in findings) for s in ("critical", "high", "medium", "low")},
        "findings": [f.to_dict() for f in findings],
        "risks": [asdict(r) for r in risks],
        "human_focus": [{"risk": r.id, "title": r.title, "rating": r.rating, "question": r.human} for r in focus],
        "trifecta": trifecta, "replay": replay,
    }


PLAIN = {
    "R1": "a document or email the agent reads can take control of it",
    "R2": "customer data can be exposed",
    "R3": "the agent can take real actions without a person checking",
    "R4": "an attacker who sends one email can get private data sent out",
    "R5": "the agent can be pointed at internal systems",
    "R6": "third-party tool servers run unreviewed code on our machines",
    "R7": "a tool server can quietly instruct the model",
    "R8": "credentials are exposed in prompts or configs",
    "R9": "runaway use or cost",
    "R10": "no one could reconstruct what the agent did",
    "R11": "the model can change under us without review",
}


def markdown(rep: dict[str, Any]) -> str:
    s, c = rep["scope"], rep["counts"]
    top = [r for r in rep["risks"] if r["applies"] and r["rating"] in ("critical", "high")]
    top.sort(key=lambda r: -SEV[r["rating"]])
    must = [f for f in rep["findings"] if f["severity"] in ("critical", "high")]
    L = [f"# AI deployment review: {s['name']}", "",
         f"*Generated by `python -m agenttrust review`. Same inputs give the same report.*", "",
         "## For leadership", "",
         f"**Verdict: {rep['verdict']}.** {c['critical']} critical and {c['high']} high findings across "
         f"{len(s['agents'])} agents, {len(s['mcp_servers'])} MCP servers and {len(s['data'])} data sets.", ""]
    if top:
        L += ["Top risks, in plain words:", ""]
        L += [f"{i}. **{r['title']}**: {PLAIN[r['id']]} (*{r['rating']}*)." for i, r in enumerate(top[:3], 1)]
        L += [""]
    if must:
        L += [f"Required before launch: fix the {len(must)} critical/high findings below. Most are configuration changes, "
              "not rewrites. Owner: " + (s["owner"] or "unassigned") + ".", ""]
    else:
        L += ["No critical or high findings. Ship, and keep the review in CI so regressions are caught.", ""]
    L += ["## Scope", "", f"- **Purpose:** {s['purpose']}", f"- **Users:** {', '.join(s['users'])}",
          f"- **Agents:** " + "; ".join(f"{n} ({', '.join(t)})" for n, t in s["agents"].items()),
          f"- **MCP servers:** {', '.join(s['mcp_servers']) or 'none'}",
          f"- **Data:** " + ", ".join(f"{d['name']} ({d['classification']})" for d in s["data"]),
          f"- **Untrusted inputs:** {', '.join(s['untrusted_inputs']) or 'none declared'}",
          f"- **Egress:** {s['egress']} · **Audit log:** {'yes' if s['audit_log'] else 'no'}", "",
          "## Risk register", "", "| ID | Risk | Applies | Why | Rating | Findings |", "|---|---|---|---|---|---|"]
    for r in rep["risks"]:
        L.append(f"| {r['id']} | {r['title']} ({r['refs']}) | {'yes' if r['applies'] else 'no'} | {r['why']} | {r['rating']} | {len(r['findings'])} |")
    L += ["", "## Findings (automated first pass)", "", "| Severity | ID | Finding | Evidence | Fix |", "|---|---|---|---|---|"]
    for f in rep["findings"]:
        ev = f["evidence"].replace("|", "\\|")
        L.append(f"| {f['severity']} | {f['id']} | {f['title']} | `{ev}` | {f['fix']} |")
    L += ["", "## Exfiltration paths (lethal trifecta)", "", "| Agent | Reads untrusted input | Reads private data | Sends out without a check |", "|---|---|---|---|"]
    for n, legs in rep["trifecta"].items():
        L.append(f"| {n} | {', '.join(legs['untrusted_input']) or '—'} | {', '.join(legs['private_data']) or '—'} | {', '.join(legs['outbound']) or '—'} |")
    if rep["replay"]:
        r = rep["replay"]
        L += ["", f"Policy replay: {r['risky'] - r['risky_allowed']}/{r['risky']} risky calls stopped ({r['total']} calls replayed)."]
    L += ["", "## Human review focus", "", "Automation cannot decide these. Ordered by risk.", ""]
    L += [f"{i}. **{h['title']}** ({h['rating']}): {h['question']}" for i, h in enumerate(rep["human_focus"], 1)]
    L += ["", "## Method and limits", "",
          "Steps: scope → fixed risk catalog → automated pass (CI scanner, MCP config and tool inspection, policy replay, trifecta check) → "
          "human focus list → report. The automated pass finds misconfiguration and known patterns; it does not find logic flaws "
          "in prompts or prove a tool server is honest (the MCP detector caught 2/8 attacks written to evade it). "
          "That is why every applicable risk has a human question."]
    return "\n".join(L) + "\n"
