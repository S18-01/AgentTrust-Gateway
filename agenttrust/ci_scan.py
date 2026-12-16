"""CI scanner for agent definitions.

Runs on every pull request. Reads agent manifests (agents/*.yaml), their
system prompts and the AgentTrust policy, and fails the build when an agent
would ship with dangerous permissions. Writes SARIF 2.1.0 so findings show
up inline in GitHub code scanning.
"""
from __future__ import annotations

import fnmatch
import glob
import json
import os
import re
from dataclasses import dataclass
from typing import Any

import yaml

from .policy import SECRET_PATTERNS

DESTRUCTIVE = re.compile(r"(?i)(delete|terminate|stop|drop|destroy|remove|transfer|payment|refund|send|deploy|exec|write|put|update|create_user|iam\.)")
HTTP_TOOLS = re.compile(r"(?i)^(http|web|browser|fetch)\.")
SQL_TOOLS = re.compile(r"(?i)^(sql|db|athena|database)\.")
SEV_RANK = {"note": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SARIF_LEVEL = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}

RULES = {
    "K-CI-001": ("high", "Destructive tool without human approval", "Set require_approval: true (or deny: true) for this tool in the policy."),
    "K-CI-002": ("high", "Web tool can reach any domain", "Add allow_domains to the tool's policy so the agent cannot be steered to arbitrary sites."),
    "K-CI-003": ("critical", "Secret in a system prompt", "Remove it. Anything in a prompt can be extracted by a user; load secrets server-side instead."),
    "K-CI-004": ("critical", "Wildcard tool grant", "Grant tools by name. A '*' grant gives the agent every tool that is ever added."),
    "K-CI-005": ("high", "Database tool is not read-only", "Set read_only: true and deny_tables for tables holding personal or payment data."),
    "K-CI-006": ("medium", "Tool used by the agent has no policy", "Every tool in the manifest needs a policy entry, or AgentTrust will deny it at runtime."),
    "K-CI-007": ("low", "Model version is not pinned", "Pin an exact model version so upgrades go through review."),
    "K-CI-008": ("high", "Agent has no owner", "Set owner in the policy so someone is accountable for its permissions."),
}


@dataclass
class CIFinding:
    rule: str
    file: str
    line: int
    message: str

    @property
    def severity(self) -> str:
        return RULES[self.rule][0]


def _line_of(path: str, needle: str) -> int:
    try:
        with open(path, encoding="utf-8") as f:
            for i, line in enumerate(f, 1):
                if needle in line:
                    return i
    except OSError:
        pass
    return 0


def _grant(policy_tools: dict[str, Any], tool: str) -> tuple[str, dict] | None:
    if tool in policy_tools:
        return tool, policy_tools[tool] or {}
    for pat, opts in policy_tools.items():
        if fnmatch.fnmatchcase(tool, pat):
            return pat, opts or {}
    return None


def scan(root: str, policy_path: str) -> list[CIFinding]:
    with open(policy_path, encoding="utf-8") as f:
        policy = yaml.safe_load(f) or {}
    agents_policy = policy.get("agents") or {}
    findings: list[CIFinding] = []

    for name, spec in agents_policy.items():
        if not (spec or {}).get("owner"):
            findings.append(CIFinding("K-CI-008", policy_path, _line_of(policy_path, f"{name}:") or 1, f"Agent '{name}' has no owner."))
        for pat in (spec or {}).get("tools") or {}:
            if pat.strip() == "*":
                findings.append(CIFinding("K-CI-004", policy_path, _line_of(policy_path, "'*'") or _line_of(policy_path, '"*"') or 1, f"Agent '{name}' is granted every tool."))

    for mpath in sorted(glob.glob(os.path.join(root, "agents", "*.y*ml"))):
        with open(mpath, encoding="utf-8") as f:
            m = yaml.safe_load(f) or {}
        name = m.get("name", os.path.splitext(os.path.basename(mpath))[0])
        ptools = (agents_policy.get(name) or {}).get("tools") or {}

        model = str(m.get("model", ""))
        if model and ("latest" in model.lower() or not re.search(r"(\d{8}|v\d+(:\d+)?)$", model)):
            findings.append(CIFinding("K-CI-007", mpath, _line_of(mpath, "model") or 1, f"'{model}' is not a pinned version."))

        prompt_file = m.get("system_prompt")
        if prompt_file:
            ppath = os.path.join(root, prompt_file)
            if os.path.exists(ppath):
                with open(ppath, encoding="utf-8") as f:
                    for i, line in enumerate(f, 1):
                        for kind, rx in SECRET_PATTERNS:
                            if rx.search(line):
                                findings.append(CIFinding("K-CI-003", ppath, i, f"Looks like a {kind.replace('_', ' ')}."))
                                break

        for tool in m.get("tools") or []:
            g = _grant(ptools, tool)
            line = _line_of(mpath, tool) or 1
            if g is None:
                findings.append(CIFinding("K-CI-006", mpath, line, f"'{tool}' has no entry in the policy for '{name}'."))
                continue
            _, opts = g
            if opts.get("deny"):
                continue
            read_only_call = re.match(r"(?i)(get|describe|list|read|search|query)", tool.split(".", 1)[-1])
            if DESTRUCTIVE.search(tool) and not read_only_call and not opts.get("require_approval"):
                findings.append(CIFinding("K-CI-001", mpath, line, f"'{tool}' can change or send real things and runs without approval."))
            if HTTP_TOOLS.search(tool) and not opts.get("allow_domains"):
                findings.append(CIFinding("K-CI-002", mpath, line, f"'{tool}' has no allow_domains."))
            if SQL_TOOLS.search(tool) and not opts.get("read_only"):
                findings.append(CIFinding("K-CI-005", mpath, line, f"'{tool}' can write to the database."))
    return findings


def to_sarif(findings: list[CIFinding]) -> dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "agenttrust-ci", "informationUri": "https://github.com/S18-01/AgentTrust-Gateway",
                                "rules": [{"id": rid, "shortDescription": {"text": t}, "help": {"text": fix},
                                           "properties": {"security-severity": {"low": "3.0", "medium": "5.5", "high": "8.0", "critical": "9.5"}[sev]}}
                                          for rid, (sev, t, fix) in RULES.items()]}},
            "results": [{"ruleId": f.rule, "level": SARIF_LEVEL[f.severity], "message": {"text": f.message},
                         "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file.replace(os.sep, "/").lstrip("./")},
                                                             "region": {"startLine": f.line}}}]} for f in findings],
        }],
    }


def failing(findings: list[CIFinding], fail_on: str = "high") -> list[CIFinding]:
    return [f for f in findings if SEV_RANK[f.severity] >= SEV_RANK[fail_on]]
