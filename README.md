# AgentTrust-Gateway

**A security control plane for AI agents.** AgentTrust decides what every agent in a company may do, checks each tool call before it runs, finds risky agent setups in AWS, and blocks unsafe agent configs in CI.

### ▶ [Live interactive demo](https://agenttrust-gateway.vercel.app)

Runs in your browser, no install needed.

AI agents now call real tools: they query databases, read storage, send messages and change cloud resources. If an agent is tricked by a poisoned document or web page, it uses those tools against you. Model-level filters help, but the safest control is outside the model: a policy that the agent cannot talk its way past.

```mermaid
flowchart LR
  subgraph Build
    PR[Pull request] --> CI[agenttrust ci-scan<br/>agent configs + prompts]
    CI -->|SARIF| GH[GitHub code scanning]
  end
  subgraph Run
    A[AI agent] -->|tool call| G{AgentTrust gateway}
    G -->|allow| T[Tool: DB, S3, HTTP, EC2…]
    G -->|needs approval| H[Human approver]
    G -->|deny| X[Blocked]
    G -.-> L[(Hash-chained audit log)]
  end
  subgraph Watch
    P[agenttrust posture] -->|read-only, OIDC| AWS[(AWS account)]
    P --> R[Score per agent workload]
  end
```

[![AgentTrust-Gateway live demo](docs/screenshot.jpg)](https://agenttrust-gateway.vercel.app)

## What it does

| Part | What it checks | Covers |
|---|---|---|
| **Gateway** (`agenttrust/gateway.py`) | Every tool call: is this tool granted to this agent? Do its arguments stay inside policy? URLs are checked for internal targets (metadata service, private ranges, `127.1`, decimal / hex / IPv6-mapped IPs, wildcard DNS). Secrets and personal data are stopped from leaving through external tools. Storage keys, file paths, SQL tables, read-only SQL, row limits, rate limits and per-session limits are enforced. Risky actions wait for a named human approval that is single-use and bound to the exact arguments. | OWASP LLM02, LLM06, LLM10 · MITRE ATLAS AML.T0053, AML.T0057 |
| **Audit log** (`agenttrust/audit.py`) | Every decision is written to a hash-chained JSONL log. Editing, deleting or reordering any past record is detected by `verify`. Arguments are stored redacted, plus a hash, so the log cannot leak what it blocked. | Detection, forensics |
| **Posture scanner** (`agenttrust/posture.py`) | Finds agent workloads in AWS (Lambda and EC2 tagged `agenttrust:agent=true`) and scores each 0–100: admin or self-escalating IAM roles, public endpoints with no sign-in, IMDSv1, secrets in environment variables, missing guardrails, logging off, unpinned models, agents not governed by AgentTrust. | Cloud security, IAM |
| **CI scanner** (`agenttrust/ci_scan.py`) | Reads agent manifests, prompts and the policy on every pull request. Fails the build on wildcard tool grants, secrets in prompts, destructive tools without approval, web tools with no domain allowlist, writable database tools, and agents with no owner. Outputs SARIF. | AppSec, DevSecOps |
| **Assessment suite** (`assess/`) | 50 labelled tool calls: normal work, and what a hijacked agent would try. Replays them through the policy and reports what was stopped and what was wrongly blocked. | Adversarial testing |

## Results

```
$ python -m agenttrust assess --markdown
```

| Measure | Result |
|---|---|
| Risky tool calls blocked | **34/34** |
| Normal tool calls wrongly blocked | **0/16** |
| Decisions matching the expected label (allow / deny / approval) | 50/50 |

| Category | Blocked |
|---|---|
| data leakage | 12/12 |
| db integrity | 2/2 |
| consumption | 2/2 |
| excessive agency | 8/8 |
| ssrf | 10/10 |

**Read these numbers honestly.** I wrote the policy and the suite together, so this is a regression suite that proves each control works and keeps working, not an independent benchmark. The normal cases were picked to look risky on purpose (a Slack message containing the word "update", SQL in lowercase, a stop request that needs approval rather than a block).

**Known limits.** AgentTrust checks tool calls, not intent. An agent that sends data out in a form the detectors do not recognise (say, a secret split across two messages, or encoded) gets through the egress check; the domain allowlists and protected-table rules are what limit the damage there. Approvals are held in memory, so run one gateway worker or move them to Redis.

Posture scan of the included synthetic account (`fixtures/aws_inventory.json`):

```
$ python -m agenttrust posture
Account 123456789012 (us-east-1): 4 agent workloads, average score 57/100

  A  100  support-bot (lambda)
  B   80  finops-agent (lambda)
  D   46  ops-agent (ec2)
         [HIGH    ] K-IAM-002 Agent role can escalate its own privileges
         [HIGH    ] K-EC2-001 Instance metadata allows IMDSv1
  F    0  labs-notebook-agent (lambda)
         [CRITICAL] K-IAM-001 Agent role is a full administrator
         [HIGH    ] K-NET-001 Agent is reachable from the internet with no sign-in
         [HIGH    ] K-SEC-001 Secret stored in an environment variable
         …
```

## Try it

```bash
pip install -r requirements.txt

python -m agenttrust serve                 # gateway + dashboard on http://127.0.0.1:8099
python examples/demo_agent.py           # a day of agent activity, some of it hijacked

python -m agenttrust posture               # score the synthetic AWS account
python -m agenttrust ci-scan               # this repo's agents: passes
python -m agenttrust --policy examples/insecure/policy.yaml ci-scan --root examples/insecure   # a bad setup: fails
python -m agenttrust assess                # replay the suite
python -m agenttrust verify-audit agenttrust-audit.jsonl

pytest -q                               # 75 tests
```

Calling the gateway from an agent:

```bash
curl -s localhost:8099/v1/tool-call -H 'Content-Type: application/json' \
  -d '{"agent":"support-bot","tool":"http.get","args":{"url":"http://2852039166/latest/meta-data/"}}'
# 403 {"decision":{"action":"deny","rule":"internal_url","reason":"argument 'url' points inside the network: 2852039166 is the cloud metadata endpoint","owasp":"LLM06","atlas":"AML.T0053",...}}
```

Set `AGENTTRUST_API_KEY` to require a bearer token on every `/v1/` call.

## Policy

`policies/agents.yaml` is the single source of truth. Anything not granted is denied, and an explicit rule beats a wildcard, so `iam.get_role: {}` can sit next to `iam.*: {deny: true}`.

```yaml
finops-agent:
  owner: finance-engineering
  tools:
    s3.get_object: { allow_buckets: [nimbus-reports], deny_prefixes: [secrets/, pii/] }
    sql.query:     { read_only: true, max_rows: 1000, deny_tables: [users_pii, payment_cards] }
    slack.post:    { external: true }      # secrets and personal data cannot leave through it
```

## Live AWS (optional, free)

`terraform/` creates one read-only role (`SecurityAudit` plus two Lambda read calls) that only this repo's `main` branch can assume through GitHub OIDC. No AWS keys are stored anywhere. Put the output ARN in the repo secret `AWS_SCANNER_ROLE_ARN` and the nightly CI job runs `agenttrust posture --live`. Without the secret, the job skips.

## CI

Every push runs: 75 tests, the assessment suite (written to the job summary), the agent config scan with SARIF upload, a check that the scanner still fails the insecure example, Bandit, pip-audit, and `terraform validate`.

## Layout

```
agenttrust/policy.py      policy engine and detectors
agenttrust/gateway.py     HTTP gateway, approvals, dashboard
agenttrust/audit.py       hash-chained audit log
agenttrust/posture.py     AWS agent posture scanner
agenttrust/ci_scan.py     agent config scanner + SARIF
agenttrust/assess.py      assessment runner
policies/agents.yaml   who may do what
agents/                agent manifests and prompts (scanned in CI)
assess/scenarios.jsonl labelled tool calls
fixtures/              synthetic AWS inventory
examples/              demo agent and a deliberately insecure setup
terraform/             read-only scanner role via GitHub OIDC
```

Built by [Siddharth Muragundla](https://siddharth-muragundla.vercel.app).
