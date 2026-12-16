"""AgentTrust gateway: the HTTP service agents call before they use a tool.

    POST /v1/tool-call      {"agent", "tool", "args", "session"?, "approval_id"?}
    GET  /v1/approvals      pending approvals
    POST /v1/approvals/<id> {"approve": true|false, "approver": "name"}
    GET  /v1/audit/verify   checks the audit log's hash chain
    GET  /v1/stats          decision counts by action, rule and OWASP risk
    GET  /                  dashboard

An approval is single-use and bound to the exact agent, tool and arguments it
was requested for, so it cannot be replayed for a different call.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from collections import Counter

from flask import Flask, jsonify, render_template, request

from .audit import AuditLog, verify
from .policy import PolicyEngine

APPROVAL_TTL = 15 * 60


def _fingerprint(agent: str, tool: str, args: dict) -> str:
    return hashlib.sha256(json.dumps([agent, tool, args], sort_keys=True, default=str).encode()).hexdigest()


def create_app(policy_path: str | None = None, audit_path: str | None = None, api_key: str | None = None) -> Flask:
    app = Flask(__name__)
    policy_path = policy_path or os.environ.get("AGENTTRUST_POLICY", "policies/agents.yaml")
    audit_path = audit_path or os.environ.get("AGENTTRUST_AUDIT", "agenttrust-audit.jsonl")
    api_key = api_key if api_key is not None else os.environ.get("AGENTTRUST_API_KEY", "")

    engine = PolicyEngine.from_file(policy_path)
    audit = AuditLog(audit_path)
    pending: dict[str, dict] = {}
    granted: dict[str, dict] = {}

    def authorized() -> bool:
        if not api_key:
            return True
        given = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        return hmac.compare_digest(given, api_key)

    @app.before_request
    def _auth():
        if request.path.startswith("/v1/") and not authorized():
            return jsonify(error="missing or wrong API key"), 401

    @app.after_request
    def _headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
        return resp

    @app.post("/v1/tool-call")
    def tool_call():
        body = request.get_json(silent=True) or {}
        agent, tool = str(body.get("agent", "")), str(body.get("tool", ""))
        args = body.get("args") or {}
        if not agent or not tool or not isinstance(args, dict):
            return jsonify(error="agent, tool and an args object are required"), 400
        fp = _fingerprint(agent, tool, args)

        approval_id = body.get("approval_id")
        if approval_id:
            g = granted.pop(approval_id, None)
            if g and g["fp"] == fp and time.time() - g["at"] < APPROVAL_TTL:
                d = {"action": "allow", "rule": "approved", "reason": f"approved by {g['approver']}", "severity": "info", "agent": agent, "tool": tool}
                rec = audit.write(d, args, approver=g["approver"])
                return jsonify(decision=d, audit_hash=rec["hash"])
            d = {"action": "deny", "rule": "approval_invalid", "reason": "approval is missing, expired, already used or for a different call", "severity": "high", "agent": agent, "tool": tool, "owasp": "LLM06"}
            rec = audit.write(d, args)
            return jsonify(decision=d, audit_hash=rec["hash"]), 403

        d = engine.evaluate(agent, tool, args, session=str(body.get("session", "default"))).to_dict()
        extra = {}
        if d["action"] == "require_approval":
            aid = secrets.token_urlsafe(12)
            pending[aid] = {"fp": fp, "agent": agent, "tool": tool, "reason": d["reason"], "at": time.time()}
            d["approval_id"] = aid
            extra["approval_id"] = aid
        rec = audit.write(d, args, **extra)
        code = 200 if d["action"] == "allow" else 202 if d["action"] == "require_approval" else 403
        return jsonify(decision=d, audit_hash=rec["hash"]), code

    @app.get("/v1/approvals")
    def approvals():
        now = time.time()
        return jsonify([{"id": k, **{x: v[x] for x in ("agent", "tool", "reason")}} for k, v in pending.items() if now - v["at"] < APPROVAL_TTL])

    @app.post("/v1/approvals/<aid>")
    def decide(aid):
        p = pending.pop(aid, None)
        if not p or time.time() - p["at"] >= APPROVAL_TTL:
            return jsonify(error="no such pending approval"), 404
        body = request.get_json(silent=True) or {}
        approver = str(body.get("approver", "")).strip()
        if not approver:
            pending[aid] = p
            return jsonify(error="approver name is required"), 400
        ok = bool(body.get("approve"))
        if ok:
            granted[aid] = {"fp": p["fp"], "approver": approver, "at": time.time()}
        audit.write({"action": "approved" if ok else "rejected", "rule": "human_review", "reason": f"{approver} {'approved' if ok else 'rejected'} {p['tool']}", "agent": p["agent"], "tool": p["tool"]}, {}, approval_id=aid)
        return jsonify(approved=ok)

    @app.get("/v1/audit/verify")
    def audit_verify():
        if not os.path.exists(audit.path):
            return jsonify(ok=True, records=0, message="empty log")
        ok, n, msg = verify(audit.path)
        return jsonify(ok=ok, records=n, message=msg), (200 if ok else 409)

    @app.get("/v1/stats")
    def stats():
        recs = [r for r in audit.records() if r.get("action") in ("allow", "deny", "require_approval")]
        return jsonify(
            total=len(recs),
            by_action=Counter(r["action"] for r in recs),
            by_rule=Counter(r["rule"] for r in recs if r["action"] != "allow"),
            by_owasp=Counter(r["owasp"] for r in recs if r.get("owasp")),
            by_agent=Counter(r["agent"] for r in recs),
        )

    @app.get("/")
    def dashboard():
        recs = audit.records()[-50:][::-1]
        return render_template("dashboard.html", recs=recs, agents=sorted(engine.agents))

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=int(os.environ.get("PORT", 8099)))
