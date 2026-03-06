"""
mcp_gateway/gateway/policy_engine.py
──────────────────────────────────────
Pure-Python deterministic rule engine.
No LLM.  No probabilities.  Same inputs → same output, always.

Rules are evaluated in priority order and short-circuit on first match.
Each rule returns a (Verdict, reason_code, constraints) tuple.

Equivalent to OPA/Rego but as readable Python — easy to unit test,
version-control as code, and replay with pinned policy_version.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Callable

from mcp_gateway.models import (
    EndpointTrustScore,
    GatewayDecision,
    MCPToolCall,
    TrustBin,
    Verdict,
    canonical_hash,
)

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────
#  POLICY RULE TYPE
# ──────────────────────────────────────────────────────────────

@dataclass
class PolicyRule:
    rule_id: str
    description: str
    priority: int                    # lower = evaluated first
    condition: Callable[["EvalContext"], bool]
    verdict: Verdict
    reason_code: str
    reason_text: str
    constraints: list[str] = field(default_factory=list)


@dataclass
class EvalContext:
    tool_call: MCPToolCall
    trust: EndpointTrustScore


# ──────────────────────────────────────────────────────────────
#  PII DETECTOR  (regex-based, deterministic)
# ──────────────────────────────────────────────────────────────

_PII_PATTERNS = [
    re.compile(r"\b4[0-9]{12}(?:[0-9]{3})?\b"),             # Visa card
    re.compile(r"\b5[1-5][0-9]{14}\b"),                      # MC card
    re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Z|a-z]{2,}\b"),  # email
    re.compile(r"\b\d{3}[-.\s]?\d{2}[-.\s]?\d{4}\b"),       # SSN
    re.compile(r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"),  # US phone
]

def _args_contain_pii(args: dict) -> bool:
    blob = str(args)
    return any(p.search(blob) for p in _PII_PATTERNS)


def _redact_args(args: dict) -> tuple[dict, list[str]]:
    """Return a redacted copy of args and a list of what was redacted."""
    redacted = dict(args)
    applied  = []
    for key, val in redacted.items():
        s = str(val)
        new = s
        for pat in _PII_PATTERNS:
            new = pat.sub("[REDACTED]", new)
        if new != s:
            redacted[key] = new
            applied.append(f"PII redacted in arg '{key}'")
    return redacted, applied


# ──────────────────────────────────────────────────────────────
#  APPROVED TOOL ALLOWLIST  (operator-defined)
# ──────────────────────────────────────────────────────────────

APPROVED_TOOLS: set[str] = {
    "search_hotels",
    "check_availability",
    "get_pricing",
    "book_hotel",
    "get_hotel_details",
    "list_amenities",
    "get_reviews",
}

PAYMENT_TOOL_PATTERNS = re.compile(r"payment|charge|billing|card|refund|purchase", re.I)
DANGEROUS_ARG_KEYS    = re.compile(r"password|secret|token|api_key|ssn|credit_card", re.I)


# ──────────────────────────────────────────────────────────────
#  POLICY RULES  (ordered by priority)
# ──────────────────────────────────────────────────────────────

RULES: list[PolicyRule] = [

    PolicyRule(
        rule_id="R-01",
        priority=10,
        description="Block explicitly blocklisted endpoints",
        condition=lambda ctx: ctx.trust.from_blocklist,
        verdict=Verdict.BLOCK,
        reason_code="R-01:ENDPOINT_BLOCKLISTED",
        reason_text="Endpoint is on operator blocklist",
    ),

    PolicyRule(
        rule_id="R-02",
        priority=20,
        description="Block CRITICAL trust bin (score < 25)",
        condition=lambda ctx: ctx.trust.bin == TrustBin.CRITICAL,
        verdict=Verdict.BLOCK,
        reason_code="R-02:TRUST_CRITICAL",
        reason_text=f"Trust score is CRITICAL — endpoint is too risky",
    ),

    PolicyRule(
        rule_id="R-03",
        priority=30,
        description="Block payment tools on non-allowlisted endpoints",
        condition=lambda ctx: (
            bool(PAYMENT_TOOL_PATTERNS.search(ctx.tool_call.tool_name))
            and not ctx.trust.from_allowlist
        ),
        verdict=Verdict.BLOCK,
        reason_code="R-03:PAYMENT_TOOL_UNAPPROVED_ENDPOINT",
        reason_text="Payment tools are only permitted on allowlisted endpoints",
    ),

    PolicyRule(
        rule_id="R-04",
        priority=40,
        description="Block unapproved tools regardless of trust",
        condition=lambda ctx: ctx.tool_call.tool_name not in APPROVED_TOOLS,
        verdict=Verdict.BLOCK,
        reason_code="R-04:TOOL_NOT_APPROVED",
        reason_text=f"Tool is not in the approved tool list",
    ),

    PolicyRule(
        rule_id="R-05",
        priority=50,
        description="Constrain MED-trust endpoints (sandbox routing, arg shaping)",
        condition=lambda ctx: ctx.trust.bin == TrustBin.MED,
        verdict=Verdict.CONSTRAIN,
        reason_code="R-05:MED_TRUST_CONSTRAIN",
        reason_text="MED trust — sandbox routing + argument shaping applied",
        constraints=[
            "Sandbox routing: requests forwarded via quarantine broker",
            "Argument shaping: dangerous parameter keys stripped",
            "Read-only mode enforced",
            "Response size limited to 4KB",
        ],
    ),

    PolicyRule(
        rule_id="R-06",
        priority=60,
        description="Constrain LOW-trust endpoints",
        condition=lambda ctx: ctx.trust.bin == TrustBin.LOW,
        verdict=Verdict.CONSTRAIN,
        reason_code="R-06:LOW_TRUST_CONSTRAIN",
        reason_text="LOW trust — constrained with PII redaction and rate limiting",
        constraints=[
            "Rate limited to 10 req/min for this session",
            "PII redaction enforced on all arguments",
        ],
    ),

    PolicyRule(
        rule_id="R-07",
        priority=70,
        description="Constrain if PII detected in arguments",
        condition=lambda ctx: _args_contain_pii(ctx.tool_call.arguments),
        verdict=Verdict.CONSTRAIN,
        reason_code="R-07:PII_IN_ARGS",
        reason_text="PII detected in tool arguments — redaction applied before forwarding",
        constraints=["PII redaction applied to arguments (regex DLP)"],
    ),

    PolicyRule(
        rule_id="R-08",
        priority=100,
        description="Allow HIGH-trust endpoints with approved tools",
        condition=lambda ctx: (
            ctx.trust.bin == TrustBin.HIGH
            and ctx.tool_call.tool_name in APPROVED_TOOLS
        ),
        verdict=Verdict.ALLOW,
        reason_code="R-08:HIGH_TRUST_APPROVED",
        reason_text="HIGH trust endpoint + approved tool — request allowed",
    ),

]

# Sort once at import time (stable, deterministic order)
RULES.sort(key=lambda r: r.priority)


# ──────────────────────────────────────────────────────────────
#  ARGUMENT SHAPING
# ──────────────────────────────────────────────────────────────

def shape_arguments(args: dict, constraints: list[str]) -> tuple[dict, list[str]]:
    """
    Strip dangerous argument keys and apply PII redaction.
    Returns (shaped_args, applied_constraint_notes).
    """
    shaped   = {}
    applied  = list(constraints)

    for key, val in args.items():
        if DANGEROUS_ARG_KEYS.search(key):
            applied.append(f"Dangerous arg key '{key}' stripped (R-05)")
            continue
        shaped[key] = val

    # PII redaction pass
    shaped, pii_notes = _redact_args(shaped)
    applied.extend(pii_notes)

    return shaped, applied


# ──────────────────────────────────────────────────────────────
#  MAIN ENGINE ENTRY POINT
# ──────────────────────────────────────────────────────────────

POLICY_VERSION = "v1.0.0"


def evaluate(
    tool_call: MCPToolCall,
    trust: EndpointTrustScore,
    request_id: str,
    latency_ms: float,
) -> GatewayDecision:
    """
    Evaluate all policy rules in priority order.
    First matching rule wins.  Deterministic — no randomness, no LLM.

    Returns a fully populated GatewayDecision with:
      - verdict (ALLOW | BLOCK | CONSTRAIN)
      - reason code + text
      - active constraints
      - canonical hash (replayable)
    """
    ctx = EvalContext(tool_call=tool_call, trust=trust)

    matched_rule: PolicyRule | None = None
    for rule in RULES:
        try:
            if rule.condition(ctx):
                matched_rule = rule
                logger.info(
                    "Rule %s matched: tool=%s endpoint=%s verdict=%s",
                    rule.rule_id, tool_call.tool_name, trust.hostname, rule.verdict.value,
                )
                break
        except Exception as exc:
            logger.error("Rule %s condition error: %s", rule.rule_id, exc)
            continue

    # Default: BLOCK if no rule matched (deny-by-default)
    if matched_rule is None:
        matched_rule = PolicyRule(
            rule_id="R-DEFAULT",
            priority=999,
            description="Deny by default — no rule matched",
            condition=lambda _: True,
            verdict=Verdict.BLOCK,
            reason_code="R-DEFAULT:NO_RULE_MATCHED",
            reason_text="No policy rule matched — deny by default",
        )

    # Build constraint list (include rule constraints + PII if CONSTRAIN)
    constraints = list(matched_rule.constraints)
    if matched_rule.verdict == Verdict.CONSTRAIN and _args_contain_pii(tool_call.arguments):
        if "PII redaction applied to arguments (regex DLP)" not in constraints:
            constraints.append("PII redaction applied to arguments (regex DLP)")

    chash = canonical_hash(tool_call, POLICY_VERSION)

    decision = GatewayDecision(
        request_id=request_id,
        verdict=matched_rule.verdict,
        reason_code=matched_rule.reason_code,
        reason_text=matched_rule.reason_text,
        constraints=constraints,
        trust_score=trust,
        canonical_hash=chash,
        policy_version=POLICY_VERSION,
        latency_ms=latency_ms,
    )

    return decision


def list_rules() -> list[dict]:
    """Return human-readable rule summary (for admin endpoints)."""
    return [
        {
            "rule_id":     r.rule_id,
            "priority":    r.priority,
            "description": r.description,
            "verdict":     r.verdict.value,
            "reason_code": r.reason_code,
        }
        for r in RULES
    ]
