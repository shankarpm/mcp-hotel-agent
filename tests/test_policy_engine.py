"""
mcp_gateway/tests/test_policy_engine.py
─────────────────────────────────────────
Unit tests for the deterministic policy engine.

Validates:
  • Every rule fires correctly
  • Deny-by-default catches unmatched cases
  • Canonical hash is stable (same inputs = same hash)
  • PII detection works on common patterns
  • Argument redaction removes sensitive fields

Run with: pytest mcp_gateway/tests/ -v
"""

from __future__ import annotations

import pytest

from mcp_gateway.gateway import policy_engine
from mcp_gateway.gateway.policy_engine import shape_arguments, _args_contain_pii
from mcp_gateway.gateway.threat_intel import _compute_trust_score
from mcp_gateway.models import (
    EndpointTrustScore,
    MCPToolCall,
    TrustBin,
    Verdict,
    canonical_hash,
)


# ──────────────────────────────────────────────────────────────
#  FIXTURES
# ──────────────────────────────────────────────────────────────

def make_call(tool: str, endpoint: str = "http://hotels-api.booking.com", args: dict | None = None) -> MCPToolCall:
    return MCPToolCall(
        tool_name=tool,
        endpoint_url=endpoint,
        arguments=args or {},
        agent_id="test-agent",
    )


def make_trust(score: int, bin_: TrustBin, allowlist: bool = False, blocklist: bool = False) -> EndpointTrustScore:
    return EndpointTrustScore(
        hostname="test.example.com",
        score=score,
        bin=bin_,
        from_allowlist=allowlist,
        from_blocklist=blocklist,
    )


# ──────────────────────────────────────────────────────────────
#  POLICY RULE TESTS
# ──────────────────────────────────────────────────────────────

class TestPolicyRules:

    def _eval(self, tool: str, trust: EndpointTrustScore, args: dict | None = None) -> policy_engine.GatewayDecision:
        call = make_call(tool, args=args)
        return policy_engine.evaluate(call, trust, "test-req-001", latency_ms=5.0)

    def test_R01_blocklist_always_blocks(self):
        trust    = make_trust(score=90, bin_=TrustBin.HIGH, blocklist=True)
        decision = self._eval("search_hotels", trust)
        assert decision.verdict == Verdict.BLOCK
        assert "R-01" in decision.reason_code

    def test_R02_critical_trust_blocks(self):
        trust    = make_trust(score=10, bin_=TrustBin.CRITICAL)
        decision = self._eval("search_hotels", trust)
        assert decision.verdict == Verdict.BLOCK
        assert "R-02" in decision.reason_code

    def test_R03_payment_tool_blocks_non_allowlist(self):
        trust    = make_trust(score=75, bin_=TrustBin.HIGH, allowlist=False)
        decision = self._eval("process_payment", trust)
        assert decision.verdict == Verdict.BLOCK
        assert "R-03" in decision.reason_code

    def test_R04_unapproved_tool_blocks(self):
        trust    = make_trust(score=90, bin_=TrustBin.HIGH, allowlist=True)
        decision = self._eval("delete_database", trust)
        assert decision.verdict == Verdict.BLOCK
        assert "R-04" in decision.reason_code

    def test_R05_med_trust_constrains(self):
        trust    = make_trust(score=55, bin_=TrustBin.MED)
        decision = self._eval("search_hotels", trust)
        assert decision.verdict == Verdict.CONSTRAIN
        assert "R-05" in decision.reason_code
        assert len(decision.constraints) > 0

    def test_R06_low_trust_constrains(self):
        trust    = make_trust(score=30, bin_=TrustBin.LOW)
        decision = self._eval("search_hotels", trust)
        assert decision.verdict == Verdict.CONSTRAIN
        assert "R-06" in decision.reason_code

    def test_R07_pii_in_args_constrains(self):
        trust    = make_trust(score=90, bin_=TrustBin.HIGH, allowlist=True)
        args     = {"guest_name": "John Smith", "card": "4111111111111111"}
        decision = self._eval("book_hotel", trust, args=args)
        assert decision.verdict == Verdict.CONSTRAIN
        assert any("PII" in c for c in decision.constraints)

    def test_R08_high_trust_approved_allows(self):
        trust    = make_trust(score=92, bin_=TrustBin.HIGH, allowlist=True)
        decision = self._eval("search_hotels", trust)
        assert decision.verdict == Verdict.ALLOW
        assert "R-08" in decision.reason_code

    def test_default_deny_no_rule_match(self):
        """A tool not in approved list + CRITICAL trust → BLOCK via R-02 first."""
        trust    = make_trust(score=5, bin_=TrustBin.CRITICAL)
        decision = self._eval("some_unknown_tool", trust)
        assert decision.verdict == Verdict.BLOCK


# ──────────────────────────────────────────────────────────────
#  DETERMINISM TESTS
# ──────────────────────────────────────────────────────────────

class TestDeterminism:

    def test_same_inputs_same_verdict(self):
        """Run the same call 10 times — always same verdict."""
        trust = make_trust(score=92, bin_=TrustBin.HIGH, allowlist=True)
        call  = make_call("search_hotels", args={"location": "NYC"})
        verdicts = {
            policy_engine.evaluate(call, trust, f"req-{i}", latency_ms=3.0).verdict
            for i in range(10)
        }
        assert len(verdicts) == 1, f"Non-deterministic! Got: {verdicts}"

    def test_canonical_hash_stable(self):
        """Same tool call with different key ordering → same hash."""
        call1 = make_call("search_hotels", args={"location": "NYC", "guests": 2, "checkin": "2026-03-13"})
        call2 = make_call("search_hotels", args={"checkin": "2026-03-13", "guests": 2, "location": "NYC"})
        assert canonical_hash(call1, "v1.0.0") == canonical_hash(call2, "v1.0.0")

    def test_different_policy_version_different_hash(self):
        call = make_call("search_hotels", args={"location": "NYC"})
        h1 = canonical_hash(call, "v1.0.0")
        h2 = canonical_hash(call, "v2.0.0")
        assert h1 != h2

    def test_different_tools_different_hash(self):
        c1 = make_call("search_hotels",      args={"location": "NYC"})
        c2 = make_call("check_availability", args={"location": "NYC"})
        assert canonical_hash(c1, "v1.0.0") != canonical_hash(c2, "v1.0.0")


# ──────────────────────────────────────────────────────────────
#  PII DETECTION TESTS
# ──────────────────────────────────────────────────────────────

class TestPIIDetection:

    def test_detects_visa_card(self):
        assert _args_contain_pii({"card": "4111111111111111"}) is True

    def test_detects_email(self):
        assert _args_contain_pii({"email": "john@example.com"}) is True

    def test_detects_ssn(self):
        assert _args_contain_pii({"ssn": "123-45-6789"}) is True

    def test_detects_us_phone(self):
        assert _args_contain_pii({"phone": "555-867-5309"}) is True

    def test_no_false_positive_clean_args(self):
        assert _args_contain_pii({"location": "New York", "guests": 2}) is False

    def test_redaction_replaces_card(self):
        args, notes = shape_arguments({"card": "4111111111111111", "location": "NYC"}, [])
        assert "4111111111111111" not in str(args)
        assert any("REDACT" in str(v) for v in args.values())

    def test_dangerous_keys_stripped(self):
        args, notes = shape_arguments({"api_key": "secret123", "location": "NYC"}, [])
        assert "api_key" not in args
        assert "location" in args
        assert any("stripped" in n for n in notes)


# ──────────────────────────────────────────────────────────────
#  TRUST SCORING TESTS
# ──────────────────────────────────────────────────────────────

class TestTrustScoring:

    def test_blocklist_always_zero(self):
        score, bin_ = _compute_trust_score("bad.xyz", None, None, False, True)
        assert score == 0
        assert bin_ == TrustBin.CRITICAL

    def test_allowlist_boosts_score(self):
        score_with, _    = _compute_trust_score("trusted.com", None, None, True, False)
        score_without, _ = _compute_trust_score("neutral.com",  None, None, False, False)
        assert score_with > score_without

    def test_malicious_votes_reduce_score(self):
        from mcp_gateway.models import VirusTotalSignal
        vt_clean = VirusTotalSignal(resource="a.com", malicious_votes=0, reputation_score=0)
        vt_dirty = VirusTotalSignal(resource="a.com", malicious_votes=10, reputation_score=-50)
        s_clean, _ = _compute_trust_score("a.com", vt_clean, None, False, False)
        s_dirty, _ = _compute_trust_score("a.com", vt_dirty, None, False, False)
        assert s_dirty < s_clean

    def test_high_abuse_confidence_reduces_score(self):
        from mcp_gateway.models import AbuseIPDBSignal
        abuse_low  = AbuseIPDBSignal(ip_address="1.1.1.1", abuse_confidence_score=0)
        abuse_high = AbuseIPDBSignal(ip_address="1.1.1.1", abuse_confidence_score=90)
        s_low,  _ = _compute_trust_score("1.1.1.1", None, abuse_low,  False, False)
        s_high, _ = _compute_trust_score("1.1.1.1", None, abuse_high, False, False)
        assert s_high < s_low

    def test_score_clamped_0_to_100(self):
        from mcp_gateway.models import VirusTotalSignal, AbuseIPDBSignal
        vt    = VirusTotalSignal(resource="x", malicious_votes=100, reputation_score=-100)
        abuse = AbuseIPDBSignal(ip_address="x", abuse_confidence_score=100, is_tor=True)
        score, _ = _compute_trust_score("x", vt, abuse, False, False)
        assert 0 <= score <= 100

    def test_bin_boundaries(self):
        assert _compute_trust_score("x", None, None, True, False)[1]  == TrustBin.HIGH     # 75+20=95
        # Force MED: override with penalty
        from mcp_gateway.models import AbuseIPDBSignal
        abuse = AbuseIPDBSignal(ip_address="x", abuse_confidence_score=60)  # -30 → 45
        _, bin_ = _compute_trust_score("x", None, abuse, False, False)
        assert bin_ in (TrustBin.MED, TrustBin.LOW)
