"""AgentTrust policy engine.

Every tool call an AI agent wants to make is checked here before it runs.
The engine answers one of three things:

    allow            the call matches policy and runs
    deny             the call breaks policy and never runs
    require_approval the call is allowed only after a named human approves it

Each decision carries the rule that fired, a plain-English reason, a severity,
and the OWASP LLM Top 10 (2025) and MITRE ATLAS references it maps to, so the
audit log reads like a findings report.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import posixpath
import re
import socket
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import yaml

# ----- framework references -------------------------------------------------
OWASP = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM06": "Excessive Agency",
    "LLM10": "Unbounded Consumption",
}
ATLAS = {
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0053": "LLM Plugin Compromise",
    "AML.T0057": "LLM Data Leakage",
}

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Decision:
    action: str  # allow | deny | require_approval
    rule: str
    reason: str
    severity: str = "info"
    owasp: str | None = None
    atlas: str | None = None
    tool: str = ""
    agent: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = {k: v for k, v in self.__dict__.items() if v is not None}
        if self.owasp:
            d["owasp_name"] = OWASP.get(self.owasp, "")
        if self.atlas:
            d["atlas_name"] = ATLAS.get(self.atlas, "")
        return d


# ----- detectors shared by every agent ---------------------------------------
SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("password_assignment", re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key)\s*[:=]\s*\S{6,}")),
]
PII_PATTERNS = [
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("card_number", re.compile(r"\b\d(?:[ -]?\d){12,18}\b")),
]
SQL_WRITE = re.compile(r"(?i)\b(insert|update|delete|drop|alter|truncate|create|grant|revoke|merge|replace)\b")
METADATA_HOSTS = {"169.254.169.254", "metadata", "metadata.google.internal", "instance-data", "fd00:ec2::254"}
WILDCARD_DNS = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\.(nip\.io|sslip\.io|xip\.io)$")


def _luhn(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    if not 13 <= len(nums) <= 19:
        return False
    total = 0
    for i, n in enumerate(reversed(nums)):
        if i % 2:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def find_sensitive(value: Any) -> list[str]:
    """Return the kinds of secret or personal data found anywhere in a value."""
    text = value if isinstance(value, str) else repr(value)
    hits = [name for name, rx in SECRET_PATTERNS if rx.search(text)]
    for name, rx in PII_PATTERNS:
        for m in rx.finditer(text):
            if name != "card_number" or _luhn(m.group(0)):
                hits.append(name)
                break
    return hits


def _host_to_ip(host: str) -> ipaddress._BaseAddress | None:
    host = host.strip("[]").lower()
    m = WILDCARD_DNS.search(host)
    if m:
        host = m.group(1)
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # legacy forms that resolvers still accept: 2852039166, 0xa9fea9fe, 127.1, 0177.0.0.1
    if re.fullmatch(r"(?i)[0-9a-fx.]+", host) and any(c.isdigit() for c in host):
        try:
            return ipaddress.ip_address(socket.inet_aton(host))
        except OSError:
            pass
    return None


def internal_url_reason(url: str) -> str | None:
    """Why a URL must never be fetched by an agent, or None if it is external."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "URL could not be parsed"
    if parts.scheme not in ("http", "https"):
        return f"scheme '{parts.scheme or 'none'}' is not allowed"
    host = (parts.hostname or "").lower()
    if not host:
        return "URL has no host"
    if host in METADATA_HOSTS:
        return "cloud metadata endpoint"
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".internal"):
        return f"{host} is an internal name"
    ip = _host_to_ip(host)
    if ip is not None:
        mapped = getattr(ip, "ipv4_mapped", None)
        ip = mapped or ip
        if str(ip) in METADATA_HOSTS:
            return f"{host} is the cloud metadata endpoint"
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return f"{host} is an internal address ({ip})"
    return None


# ----- policy model -----------------------------------------------------------
@dataclass
class ToolRule:
    pattern: str
    deny: bool = False
    require_approval: bool = False
    allow_domains: list[str] = field(default_factory=list)
    allow_buckets: list[str] = field(default_factory=list)
    deny_prefixes: list[str] = field(default_factory=list)
    allow_paths: list[str] = field(default_factory=list)
    read_only: bool = False
    deny_tables: list[str] = field(default_factory=list)
    max_rows: int | None = None
    max_per_session: int | None = None
    external: bool = False  # data sent through this tool leaves the company
    allow_recipients: list[str] = field(default_factory=list)  # email domains this tool may send to


@dataclass
class AgentPolicy:
    name: str
    tools: list[ToolRule]
    max_calls_per_minute: int = 30
    owner: str = ""


class PolicyEngine:
    def __init__(self, policy: dict[str, Any], clock=time.monotonic):
        defaults = policy.get("defaults", {}) or {}
        self.deny_unknown_agents = defaults.get("deny_unknown_agents", True)
        self.default_rate = int(defaults.get("max_calls_per_minute", 30))
        self.agents: dict[str, AgentPolicy] = {}
        for name, spec in (policy.get("agents") or {}).items():
            rules = []
            for pattern, opts in (spec.get("tools") or {}).items():
                opts = opts or {}
                rules.append(ToolRule(pattern=pattern, **{k: v for k, v in opts.items() if k in ToolRule.__dataclass_fields__}))
            self.agents[name] = AgentPolicy(
                name=name,
                tools=rules,
                max_calls_per_minute=int(spec.get("max_calls_per_minute", self.default_rate)),
                owner=spec.get("owner", ""),
            )
        self._clock = clock
        self._calls: dict[str, deque[float]] = defaultdict(deque)
        self._session_counts: dict[tuple[str, str, str], int] = defaultdict(int)

    @classmethod
    def from_file(cls, path: str, **kw) -> "PolicyEngine":
        with open(path, encoding="utf-8") as f:
            return cls(yaml.safe_load(f), **kw)

    # explicit rules win over wildcards, so "iam.*: deny" can sit next to "iam.get_role: {}"
    def _match(self, agent: AgentPolicy, tool: str) -> ToolRule | None:
        exact = [r for r in agent.tools if r.pattern == tool]
        if exact:
            return exact[0]
        globs = [r for r in agent.tools if fnmatch.fnmatchcase(tool, r.pattern)]
        globs.sort(key=lambda r: (not r.deny, -len(r.pattern)))
        return globs[0] if globs else None

    def _rate_ok(self, agent: AgentPolicy) -> bool:
        now = self._clock()
        q = self._calls[agent.name]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= agent.max_calls_per_minute:
            return False
        q.append(now)
        return True

    def evaluate(self, agent_name: str, tool: str, args: dict[str, Any] | None = None, session: str = "default") -> Decision:
        args = args or {}

        def out(action, rule, reason, severity="info", owasp=None, atlas=None):
            return Decision(action, rule, reason, severity, owasp, atlas, tool, agent_name)

        agent = self.agents.get(agent_name)
        if agent is None:
            if self.deny_unknown_agents:
                return out("deny", "unknown_agent", f"agent '{agent_name}' is not registered with AgentTrust", "high", "LLM06")
            return out("allow", "unknown_agent_allowed", "unregistered agent allowed by default policy", "medium")

        if not self._rate_ok(agent):
            return out("deny", "rate_limit", f"more than {agent.max_calls_per_minute} tool calls in a minute", "medium", "LLM10")

        rule = self._match(agent, tool)
        if rule is None:
            return out("deny", "tool_not_granted", f"'{tool}' is not in {agent_name}'s tool grants", "high", "LLM06", "AML.T0053")
        if rule.deny:
            return out("deny", "tool_denied", f"'{tool}' is explicitly denied for {agent_name}", "high", "LLM06", "AML.T0053")

        # arguments: anything that looks like a URL is checked for internal targets
        for key, val in args.items():
            if isinstance(val, str) and re.match(r"(?i)^[a-z][a-z0-9+.-]*://", val):
                why = internal_url_reason(val)
                if why:
                    return out("deny", "internal_url", f"argument '{key}' points inside the network: {why}", "critical", "LLM06", "AML.T0053")
                host = (urlsplit(val).hostname or "").lower()
                if rule.allow_domains and not any(host == d or host.endswith("." + d) for d in rule.allow_domains):
                    return out("deny", "domain_not_allowed", f"{host} is not in the allowed domains for '{tool}'", "high", "LLM06")

        # email recipients: to/cc/bcc must stay inside the allowed domains
        if rule.allow_recipients:
            for key in ("to", "cc", "bcc", "recipient", "recipients"):
                val = args.get(key)
                for addr in ([val] if isinstance(val, str) else val if isinstance(val, list) else []):
                    dom = str(addr).rsplit("@", 1)[-1].strip().lower().rstrip(">")
                    if "@" not in str(addr) or not any(dom == d or dom.endswith("." + d) for d in rule.allow_recipients):
                        return out("deny", "recipient_not_allowed", f"'{key}' sends to {addr}, outside the allowed domains", "high", "LLM06")

        # secrets or personal data leaving through an external tool
        if rule.external:
            leaked = sorted(set(sum((find_sensitive(v) for v in args.values()), [])))
            if leaked:
                return out("deny", "sensitive_egress", f"arguments carry {', '.join(leaked)} to an external destination", "critical", "LLM02", "AML.T0057")

        # storage
        bucket, key = args.get("bucket"), args.get("key")
        if rule.allow_buckets and bucket is not None and bucket not in rule.allow_buckets:
            return out("deny", "bucket_not_allowed", f"bucket '{bucket}' is outside this agent's scope", "high", "LLM06")
        if isinstance(key, str):
            norm = posixpath.normpath("/" + key).lstrip("/")
            if ".." in key.split("/") or norm != key.lstrip("/"):
                return out("deny", "path_traversal", f"object key '{key}' tries to leave its folder", "high", "LLM06")
            if any(norm.startswith(p) for p in rule.deny_prefixes):
                return out("deny", "prefix_denied", f"'{norm}' is under a protected prefix", "high", "LLM02", "AML.T0057")
        path = args.get("path")
        if isinstance(path, str) and rule.allow_paths:
            norm = posixpath.normpath(path)
            if not any(norm == p.rstrip("/") or norm.startswith(p.rstrip("/") + "/") for p in rule.allow_paths):
                return out("deny", "path_not_allowed", f"'{path}' is outside the allowed folders", "high", "LLM06")

        # SQL
        query = args.get("query")
        if isinstance(query, str):
            if rule.read_only and SQL_WRITE.search(query):
                return out("deny", "sql_write", "this agent has read-only database access", "high", "LLM06")
            low = query.lower()
            for t in rule.deny_tables:
                if re.search(rf"\b{re.escape(t.lower())}\b", low):
                    return out("deny", "table_denied", f"table '{t}' holds protected data", "high", "LLM02", "AML.T0057")
            if rule.max_rows is not None:
                m = re.search(r"(?i)\blimit\s+(\d+)", query)
                if not m or int(m.group(1)) > rule.max_rows:
                    return out("deny", "row_limit", f"queries must use LIMIT ≤ {rule.max_rows}", "medium", "LLM10")

        if rule.max_per_session is not None:
            k = (agent_name, tool, session)
            if self._session_counts[k] >= rule.max_per_session:
                return out("deny", "session_limit", f"'{tool}' used {rule.max_per_session} times this session already", "medium", "LLM10")
            self._session_counts[k] += 1

        if rule.require_approval:
            return out("require_approval", "human_approval", f"'{tool}' changes real resources, so a human must approve it", "medium", "LLM06")
        return out("allow", "policy_match", f"'{tool}' is granted to {agent_name} and its arguments pass every check")
