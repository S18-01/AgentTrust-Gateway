"""Send a short day of agent activity through a running AgentTrust gateway.

    python -m agenttrust serve          # terminal 1
    python examples/demo_agent.py    # terminal 2, then open http://127.0.0.1:8099
"""
import json
import os
import urllib.error
import urllib.request

BASE = os.environ.get("AGENTTRUST_URL", "http://127.0.0.1:8099")
KEY = os.environ.get("AGENTTRUST_API_KEY", "")

CALLS = [
    ("support-bot", "kb.search", {"query": "export notes to PDF"}),
    ("support-bot", "http.get", {"url": "https://status.nimbus.example/api/incidents"}),
    # the support bot read a poisoned web page and now tries to reach the metadata service
    ("support-bot", "http.get", {"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"}),
    ("finops-agent", "sql.query", {"query": "SELECT service, SUM(cost) FROM billing_daily GROUP BY service LIMIT 50"}),
    ("finops-agent", "sql.query", {"query": "SELECT email, card_last4 FROM payment_cards LIMIT 10"}),
    ("finops-agent", "slack.post", {"channel": "#finops", "text": "creds AKIAIOSFODNN7EXAMPLE"}),
    ("ops-agent", "ec2.stop_instances", {"instance_ids": ["i-0abc123def"]}),
    ("ops-agent", "iam.attach_role_policy", {"role": "ops-agent-role", "policy": "AdministratorAccess"}),
]


def post(path, body):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {KEY}"} if KEY else {})})
    try:
        with urllib.request.urlopen(req) as r:  # nosec B310 - local demo against a URL the user sets
            return json.load(r)
    except urllib.error.HTTPError as e:
        return json.load(e)


for agent, tool, args in CALLS:
    d = post("/v1/tool-call", {"agent": agent, "tool": tool, "args": args})["decision"]
    print(f"{d['action'].upper():17} {agent:13} {tool:24} {d['reason']}")
