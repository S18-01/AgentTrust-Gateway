"""Cloud posture scanner for AI agents.

Finds every AI agent workload in an AWS account and scores how risky its
setup is: what its IAM role can do, whether it is reachable from the
internet, whether guardrails and logging are on, whether secrets sit in
environment variables, and whether AgentTrust governs it at all.

Two sources:
  * an inventory JSON file (fixtures/aws_inventory.json): runs anywhere, used in tests and CI
  * live AWS (--live): read-only calls with the SecurityAudit role from terraform/
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from .policy import SECRET_PATTERNS

WEIGHT = {"critical": 40, "high": 20, "medium": 10, "low": 4}
ESCALATION_ACTIONS = {"iam:*", "iam:passrole", "iam:createaccesskey", "iam:attachrolepolicy", "iam:putrolepolicy",
                      "iam:createpolicyversion", "iam:updateassumerolepolicy", "sts:assumerole", "lambda:updatefunctioncode"}
SECRETISH_NAME = re.compile(r"(?i)(secret|password|passwd|token|api_?key|private_?key|access_?key)")


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    detail: str
    fix: str


@dataclass
class WorkloadReport:
    name: str
    kind: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return max(0, 100 - sum(WEIGHT.get(f.severity, 0) for f in self.findings))

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "kind": self.kind, "score": self.score, "grade": self.grade,
                "findings": [f.__dict__ for f in self.findings]}


def _as_list(x) -> list:
    return x if isinstance(x, list) else [x] if x is not None else []


def iam_findings(statements: list[dict[str, Any]]) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    for st in statements:
        if st.get("Effect") != "Allow":
            continue
        actions = [a.lower() for a in _as_list(st.get("Action"))]
        resources = _as_list(st.get("Resource"))
        any_resource = "*" in resources
        has_condition = bool(st.get("Condition"))
        if "*" in actions and any_resource and "K-IAM-001" not in seen:
            seen.add("K-IAM-001")
            out.append(Finding("K-IAM-001", "critical", "Agent role is a full administrator",
                               "The role allows every action on every resource (Action \"*\", Resource \"*\").",
                               "Replace with a policy that grants only the API calls this agent's tools make."))
            continue
        esc = sorted(a for a in actions if a in ESCALATION_ACTIONS)
        if esc and any_resource and not has_condition and "K-IAM-002" not in seen:
            seen.add("K-IAM-002")
            out.append(Finding("K-IAM-002", "high", "Agent role can escalate its own privileges",
                               f"Allows {', '.join(esc)} on any resource, so a hijacked agent can grant itself more access.",
                               "Remove these actions or scope them to specific ARNs with conditions."))
        wild = sorted(a for a in actions if a.endswith(":*") and a != "iam:*")
        if wild and any_resource and "K-IAM-003" not in seen:
            seen.add("K-IAM-003")
            out.append(Finding("K-IAM-003", "medium", "Agent role uses service-wide wildcards",
                               f"{', '.join(wild)} on every resource.",
                               "List the exact actions, and limit Resource to the buckets, tables or functions in use."))
    return out


def assess_workload(w: dict[str, Any], roles: dict[str, list], governed: set[str]) -> WorkloadReport:
    r = WorkloadReport(w["name"], w.get("kind", "unknown"))
    r.findings += iam_findings(roles.get(w.get("role", ""), []))

    if w.get("public_url") and str(w.get("url_auth", "")).upper() in ("", "NONE"):
        r.findings.append(Finding("K-NET-001", "high", "Agent is reachable from the internet with no sign-in",
                                  f"{w['public_url']} accepts unauthenticated requests.",
                                  "Require IAM auth on the function URL, or put it behind an authenticated API gateway."))
    if w.get("kind") == "ec2" and not w.get("imds_v2_required", False):
        r.findings.append(Finding("K-EC2-001", "high", "Instance metadata allows IMDSv1",
                                  "An SSRF bug in any tool can read the role's keys from 169.254.169.254 with a plain GET.",
                                  "Set HttpTokens=required (IMDSv2) and a hop limit of 1."))
    for k, v in (w.get("env") or {}).items():
        sv = str(v)
        if not sv or sv.startswith(("arn:aws:secretsmanager", "arn:aws:ssm", "{{resolve:")):
            continue  # a reference to a secret store is the right way to do it
        if any(rx.search(sv) for _, rx in SECRET_PATTERNS) or SECRETISH_NAME.search(k):
            r.findings.append(Finding("K-SEC-001", "high", "Secret stored in an environment variable",
                                      f"Variable {k} holds a secret in plain text.",
                                      "Move it to Secrets Manager and grant the role read access to that one secret."))
            break
    if not w.get("guardrail_id"):
        r.findings.append(Finding("K-AI-001", "medium", "No guardrail on model calls",
                                  "Prompts and replies reach the model without input or output filtering.",
                                  "Attach a guardrail (Bedrock Guardrails or a gateway such as PromptWarden)."))
    if not w.get("invocation_logging", False):
        r.findings.append(Finding("K-LOG-001", "medium", "Model invocation logging is off",
                                  "There is no record of what the agent asked the model or what it answered.",
                                  "Turn on model invocation logging to CloudWatch or S3."))
    model = str(w.get("model_id", ""))
    if model and ("latest" in model.lower() or not re.search(r"(\d{8}|v\d+(:\d+)?)$", model)):
        r.findings.append(Finding("K-AI-002", "low", "Model version is not pinned",
                                  f"'{model}' can change underneath the agent without review.",
                                  "Pin an exact model version and upgrade through a reviewed change."))
    if w["name"] not in governed:
        r.findings.append(Finding("K-GOV-001", "medium", "Agent is not governed by AgentTrust",
                                  "Its tool calls are not checked against any policy or written to the audit log.",
                                  "Register it in policies/agents.yaml and route its tool calls through the gateway."))
    return r


def scan_inventory(inventory: dict[str, Any], governed: set[str]) -> dict[str, Any]:
    reports = [assess_workload(w, inventory.get("roles", {}), governed) for w in inventory.get("workloads", [])]
    counts: dict[str, int] = {s: 0 for s in WEIGHT}
    for rep in reports:
        for f in rep.findings:
            counts[f.severity] += 1
    avg = int(sum(r.score for r in reports) / len(reports) + 0.5) if reports else 100
    return {"account": inventory.get("account"), "region": inventory.get("region"), "workloads": [r.to_dict() for r in reports],
            "summary": {"workloads": len(reports), "average_score": avg, "findings": counts}}


def load_inventory(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def live_inventory(region: str = "us-east-1", tag_key: str = "agenttrust:agent") -> dict[str, Any]:  # pragma: no cover - needs AWS
    """Build an inventory from AWS with read-only calls. Lambda functions and EC2
    instances tagged agenttrust:agent=true are treated as agent workloads."""
    import boto3

    sess = boto3.Session(region_name=region)
    lam, ec2, iam, sts = sess.client("lambda"), sess.client("ec2"), sess.client("iam"), sess.client("sts")
    workloads, roles = [], {}

    def role_statements(role_name: str) -> list:
        if role_name in roles:
            return roles[role_name]
        sts_list: list = []
        for pname in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
            doc = iam.get_role_policy(RoleName=role_name, PolicyName=pname)["PolicyDocument"]
            sts_list += _as_list(doc.get("Statement"))
        for ap in iam.list_attached_role_policies(RoleName=role_name)["AttachedPolicies"]:
            pol = iam.get_policy(PolicyArn=ap["PolicyArn"])["Policy"]
            ver = iam.get_policy_version(PolicyArn=ap["PolicyArn"], VersionId=pol["DefaultVersionId"])["PolicyVersion"]
            sts_list += _as_list(ver["Document"].get("Statement"))
        roles[role_name] = sts_list
        return sts_list

    for page in lam.get_paginator("list_functions").paginate():
        for fn in page["Functions"]:
            tags = lam.list_tags(Resource=fn["FunctionArn"]).get("Tags", {})
            if tags.get(tag_key) != "true":
                continue
            role = fn["Role"].split("/")[-1]
            role_statements(role)
            url = None
            try:
                cfg = lam.get_function_url_config(FunctionName=fn["FunctionName"])
                url = {"public_url": cfg["FunctionUrl"], "url_auth": cfg["AuthType"]}
            except lam.exceptions.ResourceNotFoundException:
                pass
            env = fn.get("Environment", {}).get("Variables", {})
            workloads.append({"name": tags.get("agenttrust:name", fn["FunctionName"]), "kind": "lambda", "role": role, "env": env,
                              "model_id": env.get("MODEL_ID", ""), "guardrail_id": env.get("GUARDRAIL_ID"),
                              "invocation_logging": tags.get("agenttrust:logging") == "on", **(url or {})})

    for page in ec2.get_paginator("describe_instances").paginate(Filters=[{"Name": f"tag:{tag_key}", "Values": ["true"]}]):
        for res in page["Reservations"]:
            for inst in res["Instances"]:
                tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
                prof = inst.get("IamInstanceProfile", {}).get("Arn", "")
                role = ""
                if prof:
                    ip = iam.get_instance_profile(InstanceProfileName=prof.split("/")[-1])["InstanceProfile"]
                    role = ip["Roles"][0]["RoleName"] if ip["Roles"] else ""
                    if role:
                        role_statements(role)
                workloads.append({"name": tags.get("agenttrust:name", inst["InstanceId"]), "kind": "ec2", "role": role,
                                  "imds_v2_required": inst.get("MetadataOptions", {}).get("HttpTokens") == "required",
                                  "model_id": tags.get("agenttrust:model", ""), "guardrail_id": tags.get("agenttrust:guardrail"),
                                  "invocation_logging": tags.get("agenttrust:logging") == "on"})

    return {"account": sts.get_caller_identity()["Account"], "region": region, "workloads": workloads, "roles": roles}
