"""
mcp_gateway/models.py
─────────────────────
Shared Pydantic models for MCP messages, trust scoring,
gateway decisions, and audit records.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


# ──────────────────────────────────────────────────────────────
#  MCP PROTOCOL TYPES
# ──────────────────────────────────────────────────────────────

class MCPToolCall(BaseModel):
    """Represents a single MCP tool invocation from an AI agent."""
    tool_name: str
    endpoint_url: str                       # MCP server base URL
    arguments: dict[str, Any] = Field(default_factory=dict)
    session_id: str = ""
    agent_id: str = "default-agent"
    request_id: str = ""                    # filled by gateway


class MCPToolResult(BaseModel):
    """Result returned from an MCP tool after gateway processing."""
    request_id: str
    tool_name: str
    verdict: str                            # ALLOW | BLOCK | CONSTRAIN
    payload: dict[str, Any] | None = None   # None when BLOCK
    constraints_applied: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
    error: str | None = None


# ──────────────────────────────────────────────────────────────
#  TRUST / THREAT INTELLIGENCE
# ──────────────────────────────────────────────────────────────

class TrustBin(str, Enum):
    LOW      = "LOW"
    MED      = "MED"
    HIGH     = "HIGH"
    CRITICAL = "CRITICAL"


class VirusTotalSignal(BaseModel):
    """Parsed VirusTotal scan result for a URL or IP."""
    resource: str
    malicious_votes: int = 0
    suspicious_votes: int = 0
    harmless_votes: int = 0
    undetected_votes: int = 0
    categories: list[str] = Field(default_factory=list)
    reputation_score: int = 0              # VT's own [-100, 100]
    from_cache: bool = False


class AbuseIPDBSignal(BaseModel):
    """Parsed AbuseIPDB result for an IP address."""
    ip_address: str
    abuse_confidence_score: int = 0        # 0-100, higher = worse
    total_reports: int = 0
    country_code: str = ""
    isp: str = ""
    is_tor: bool = False
    from_cache: bool = False


class EndpointTrustScore(BaseModel):
    """
    Deterministic trust score for an MCP endpoint.
    score: 0–100 (higher = more trusted)
    bin:   CRITICAL / LOW / MED / HIGH
    """
    hostname: str
    score: int                              # 0–100
    bin: TrustBin
    vt_signal: VirusTotalSignal | None = None
    abuse_signal: AbuseIPDBSignal | None = None
    from_allowlist: bool = False
    from_blocklist: bool = False
    computed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def trust_color(self) -> str:
        return {
            TrustBin.HIGH: "green",
            TrustBin.MED: "yellow",
            TrustBin.LOW: "orange",
            TrustBin.CRITICAL: "red",
        }[self.bin]


# ──────────────────────────────────────────────────────────────
#  GATEWAY DECISION
# ──────────────────────────────────────────────────────────────

class Verdict(str, Enum):
    ALLOW     = "ALLOW"
    BLOCK     = "BLOCK"
    CONSTRAIN = "CONSTRAIN"


class GatewayDecision(BaseModel):
    """
    Final deterministic decision for a single MCP tool call.
    Same canonical_hash + policy_version always yields same verdict.
    """
    request_id: str
    verdict: Verdict
    reason_code: str                        # e.g. "R-02:TRUST_CRITICAL"
    reason_text: str
    constraints: list[str] = Field(default_factory=list)
    trust_score: EndpointTrustScore
    canonical_hash: str                     # SHA-256 of normalized request
    policy_version: str
    latency_ms: float
    decided_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# ──────────────────────────────────────────────────────────────
#  AUDIT LOG
# ──────────────────────────────────────────────────────────────

class AuditRecord(BaseModel):
    """Immutable audit entry written after every gateway decision."""
    request_id: str
    agent_id: str
    tool_name: str
    endpoint_url: str
    canonical_hash: str
    policy_version: str
    verdict: str
    reason_code: str
    trust_score: int
    trust_bin: str
    constraints_applied: list[str]
    latency_ms: float
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    # PII-safe: raw arguments are never stored in the audit record
    args_redacted: bool = False


# ──────────────────────────────────────────────────────────────
#  CANONICAL HASHING  (deterministic + replayable)
# ──────────────────────────────────────────────────────────────

def canonical_hash(tool_call: MCPToolCall, policy_version: str) -> str:
    """
    Produces a stable SHA-256 hash over:
      - tool_name (lowercased)
      - endpoint hostname (lowercased, scheme stripped)
      - arguments dict (keys sorted, values normalised)
      - policy_version

    Same inputs always → same hash, regardless of argument key order.
    """
    from urllib.parse import urlparse
    hostname = urlparse(tool_call.endpoint_url).hostname or tool_call.endpoint_url
    stable = {
        "tool": tool_call.tool_name.lower().strip(),
        "endpoint": hostname.lower().strip(),
        "args": _deep_sort(tool_call.arguments),
        "policy_version": policy_version,
    }
    blob = json.dumps(stable, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(blob.encode()).hexdigest()


def _deep_sort(obj: Any) -> Any:
    """Recursively sort dict keys for stable serialization."""
    if isinstance(obj, dict):
        return {k: _deep_sort(v) for k, v in sorted(obj.items())}
    if isinstance(obj, list):
        return [_deep_sort(i) for i in obj]
    return obj
