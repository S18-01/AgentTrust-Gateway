import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

from agenttrust.review import markdown, review  # noqa: E402

BAD = "examples/review/helpdesk-copilot"
GOOD = "examples/review/helpdesk-copilot-fixed"


def test_vulnerable_deployment_is_blocked_with_evidence():
    r = review(BAD)
    assert r["verdict"] == "Do not ship"
    ids = {f["id"] for f in r["findings"]}
    assert {"TRIFECTA", "K-CI-003", "MCP-CFG-inline_secret", "MCP-TOOL-hidden_instruction_block", "GOV-AUDIT", "NET-EGRESS"} <= ids
    assert all(f["evidence"] and f["fix"] for f in r["findings"])
    assert r["replay"]["risky_allowed"] == 5


def test_fixed_deployment_ships_but_keeps_human_questions():
    r = review(GOOD)
    assert r["verdict"] == "Ship" and r["counts"]["critical"] == r["counts"]["high"] == 0
    assert r["replay"]["risky_allowed"] == 0
    assert len(r["human_focus"]) >= 8          # automation never removes the human checks
    assert not any(all(v.values()) for v in r["trifecta"].values())


def test_review_is_repeatable_and_published_reports_are_current():
    assert markdown(review(BAD)) == markdown(review(BAD))
    for folder, doc in ((BAD, "docs/reviews/helpdesk-copilot.md"), (GOOD, "docs/reviews/helpdesk-copilot-fixed.md")):
        assert open(doc, encoding="utf-8").read() == markdown(review(folder)), doc


def test_report_never_prints_the_secrets_it_found():
    md = markdown(review(BAD))
    assert "zd_live_5b1c0e7a9d2f4e6b8c3a" not in md and "crm_live_9f8e7d6c5b4a" not in md
