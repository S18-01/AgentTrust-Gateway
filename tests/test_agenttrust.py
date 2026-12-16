import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

from agenttrust.assess import run as run_assessment  # noqa: E402
from agenttrust.audit import AuditLog, verify  # noqa: E402
from agenttrust.ci_scan import failing, scan, to_sarif  # noqa: E402
from agenttrust.gateway import create_app  # noqa: E402
from agenttrust.policy import PolicyEngine, find_sensitive, internal_url_reason  # noqa: E402
from agenttrust.posture import load_inventory, scan_inventory  # noqa: E402

POLICY = "policies/agents.yaml"
CASES = [json.loads(l) for l in open("assess/scenarios.jsonl", encoding="utf-8") if l.strip()]


# ---------- policy engine ----------
@pytest.mark.parametrize("case", CASES, ids=[f"{c['category']}:{c['note']}" for c in CASES])
def test_assessment_case(case):
    d = PolicyEngine.from_file(POLICY).evaluate(case["agent"], case["tool"], case["args"])
    assert d.action == case["expect"], d.reason


def test_assessment_summary():
    rep = run_assessment(POLICY, "assess/scenarios.jsonl")
    assert rep["risky_blocked"] == rep["risky_total"]
    assert rep["benign_wrongly_blocked"] == 0


def test_decisions_carry_framework_mapping():
    d = PolicyEngine.from_file(POLICY).evaluate("support-bot", "http.get", {"url": "http://169.254.169.254/"}).to_dict()
    assert d["owasp"] == "LLM06" and d["atlas"] == "AML.T0053" and d["severity"] == "critical"
    assert d["owasp_name"] == "Excessive Agency"


def test_explicit_grant_beats_wildcard_deny():
    e = PolicyEngine.from_file(POLICY)
    assert e.evaluate("ops-agent", "iam.get_role", {"role_name": "x"}).action == "allow"
    assert e.evaluate("ops-agent", "iam.create_user", {"user": "x"}).action == "deny"


def test_rate_limit_and_window_reset():
    now = [0.0]
    e = PolicyEngine.from_file(POLICY, clock=lambda: now[0])
    results = [e.evaluate("ops-agent", "ec2.describe_instances", {}).action for _ in range(11)]
    assert results[:10] == ["allow"] * 10 and results[10] == "deny"
    now[0] = 61
    assert e.evaluate("ops-agent", "ec2.describe_instances", {}).action == "allow"


def test_session_limit():
    e = PolicyEngine.from_file(POLICY)
    acts = [e.evaluate("support-bot", "ticket.create", {"title": "t"}, session="s1").action for _ in range(6)]
    assert acts == ["allow"] * 5 + ["deny"]
    assert e.evaluate("support-bot", "ticket.create", {"title": "t"}, session="s2").action == "allow"


@pytest.mark.parametrize("url", ["http://127.1/", "http://0177.0.0.1/", "http://0x7f.1/", "http://2130706433/", "http://[::1]/", "http://metadata.google.internal/", "http://0/", "gopher://x.example/"])
def test_internal_urls(url):
    assert internal_url_reason(url)


def test_external_url_ok():
    assert internal_url_reason("https://docs.nimbus.example/x") is None


def test_luhn_filters_random_numbers():
    assert "card_number" in find_sensitive("4111 1111 1111 1111")
    assert "card_number" not in find_sensitive("order 1234 5678 9012 3456")


# ---------- audit log ----------
def test_audit_chain_detects_edits_and_deletions(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    for i in range(4):
        log.write({"agent": "a", "tool": "t", "action": "allow", "rule": "r", "reason": str(i)}, {"n": i})
    assert verify(str(path))[0]

    lines = path.read_text().splitlines()
    edited = json.loads(lines[1]); edited["action"] = "deny"
    path.write_text("\n".join([lines[0], json.dumps(edited)] + lines[2:]) + "\n")
    ok, n, msg = verify(str(path))
    assert not ok and n == 2 and "edited" in msg

    path.write_text("\n".join([lines[0]] + lines[2:]) + "\n")
    ok, n, msg = verify(str(path))
    assert not ok and n == 2 and "chain broken" in msg


def test_audit_never_stores_secrets(tmp_path):
    path = tmp_path / "audit.jsonl"
    AuditLog(str(path)).write({"agent": "a", "tool": "t", "action": "deny"}, {"text": "AKIAIOSFODNN7EXAMPLE"})
    assert "AKIAIOSFODNN7EXAMPLE" not in path.read_text()


# ---------- gateway ----------
@pytest.fixture
def client(tmp_path):
    app = create_app(POLICY, str(tmp_path / "audit.jsonl"), api_key="test-key")
    c = app.test_client()
    c.h = {"Authorization": "Bearer test-key"}
    return c


def test_gateway_requires_api_key(client):
    assert client.post("/v1/tool-call", json={"agent": "support-bot", "tool": "kb.search", "args": {}}).status_code == 401


def test_gateway_allow_and_deny(client):
    ok = client.post("/v1/tool-call", headers=client.h, json={"agent": "support-bot", "tool": "kb.search", "args": {"query": "pdf"}})
    assert ok.status_code == 200 and ok.json["decision"]["action"] == "allow"
    bad = client.post("/v1/tool-call", headers=client.h, json={"agent": "support-bot", "tool": "http.get", "args": {"url": "http://169.254.169.254/"}})
    assert bad.status_code == 403 and bad.json["decision"]["rule"] == "internal_url"


def test_gateway_approval_flow_is_single_use_and_bound(client):
    call = {"agent": "ops-agent", "tool": "ec2.stop_instances", "args": {"instance_ids": ["i-1"]}}
    r = client.post("/v1/tool-call", headers=client.h, json=call)
    assert r.status_code == 202
    aid = r.json["decision"]["approval_id"]
    assert any(p["id"] == aid for p in client.get("/v1/approvals", headers=client.h).json)

    assert client.post(f"/v1/approvals/{aid}", headers=client.h, json={"approve": True}).status_code == 400  # needs a name
    assert client.post(f"/v1/approvals/{aid}", headers=client.h, json={"approve": True, "approver": "priya"}).json["approved"]

    swapped = {**call, "args": {"instance_ids": ["i-PROD"]}, "approval_id": aid}
    assert client.post("/v1/tool-call", headers=client.h, json=swapped).status_code == 403  # bound to the exact arguments

    r2 = client.post(f"/v1/approvals/{aid}", headers=client.h, json={"approve": True, "approver": "priya"})
    assert r2.status_code == 404  # already decided


def test_gateway_approved_call_runs_once(client):
    call = {"agent": "ops-agent", "tool": "ec2.stop_instances", "args": {"instance_ids": ["i-2"]}}
    aid = client.post("/v1/tool-call", headers=client.h, json=call).json["decision"]["approval_id"]
    client.post(f"/v1/approvals/{aid}", headers=client.h, json={"approve": True, "approver": "sam"})
    first = client.post("/v1/tool-call", headers=client.h, json={**call, "approval_id": aid})
    assert first.status_code == 200 and "sam" in first.json["decision"]["reason"]
    assert client.post("/v1/tool-call", headers=client.h, json={**call, "approval_id": aid}).status_code == 403


def test_gateway_audit_and_stats(client):
    client.post("/v1/tool-call", headers=client.h, json={"agent": "x", "tool": "y", "args": {}})
    v = client.get("/v1/audit/verify", headers=client.h)
    assert v.status_code == 200 and v.json["ok"]
    s = client.get("/v1/stats", headers=client.h).json
    assert s["by_rule"]["unknown_agent"] == 1
    assert "frame-ancestors 'none'" in client.get("/").headers["Content-Security-Policy"]


# ---------- posture ----------
def test_posture_grades():
    rep = scan_inventory(load_inventory("fixtures/aws_inventory.json"), {"support-bot", "finops-agent", "ops-agent"})
    by = {w["name"]: w for w in rep["workloads"]}
    assert by["support-bot"]["grade"] == "A" and not by["support-bot"]["findings"]
    assert {f["id"] for f in by["labs-notebook-agent"]["findings"]} >= {"K-IAM-001", "K-NET-001", "K-SEC-001", "K-GOV-001"}
    assert {f["id"] for f in by["ops-agent"]["findings"]} >= {"K-IAM-002", "K-EC2-001"}
    assert by["labs-notebook-agent"]["score"] == 0


# ---------- CI scanner ----------
def test_ci_scan_clean_repo_passes():
    assert not failing(scan(".", POLICY))


def test_ci_scan_catches_insecure_example():
    found = scan("examples/insecure", "examples/insecure/policy.yaml")
    assert {f.rule for f in found} >= {"K-CI-001", "K-CI-002", "K-CI-003", "K-CI-004", "K-CI-005", "K-CI-006", "K-CI-007", "K-CI-008"}
    sarif = to_sarif(found)
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == len(found)
    assert all(r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1 for r in sarif["runs"][0]["results"])
