"""
mcp_gateway/gateway/interceptor.py
────────────────────────────────────
The MCP Security Gateway interceptor.

Sits inline between AI agents and MCP servers.
Every tool call passes through here synchronously before forwarding.

Decision path (no LLM):
  MCPToolCall
    → extract hostname
    → enrich_endpoint()   (VirusTotal + AbuseIPDB, parallel, cached)
    → policy_engine.evaluate()  (deterministic rule engine)
    → ALLOW  → forward to MCP server, return result
       BLOCK  → return error immediately, no forwarding
       CONSTRAIN → shape args, forward to sandbox, return constrained result

Guarantees:
  • Synchronous: caller is held until decision is returned
  • Deterministic: same canonical hash + policy version → same verdict
  • Deadline-enforced: hard timeout fallback to BLOCK if TI is too slow
  • Auditable: every decision emits an AuditRecord
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
import uuid
from urllib.parse import urlparse

import httpx

from mcp_gateway.gateway import policy_engine, threat_intel
from mcp_gateway.models import (
    AuditRecord,
    GatewayDecision,
    MCPToolCall,
    MCPToolResult,
    Verdict,
)
from mcp_gateway.gateway.policy_engine import shape_arguments

logger = logging.getLogger(__name__)

GATEWAY_MODE  = os.getenv("GATEWAY_MODE", "enforce")   # enforce | audit | passthrough
TI_TIMEOUT_MS = int(os.getenv("TI_TIMEOUT_MS", "5000"))

# In-memory audit log (replace with async DB/Kafka in production)
_audit_log: list[AuditRecord] = []


# ──────────────────────────────────────────────────────────────
#  SANDBOX BROKER  (stub — swap for real quarantine routing)
# ──────────────────────────────────────────────────────────────

async def _forward_sandboxed(
    tool_call: MCPToolCall,
    shaped_args: dict,
    client: httpx.AsyncClient,
) -> dict:
    """
    Forward a CONSTRAINED request through the quarantine broker.
    In production: route to an isolated sidecar / sandbox proxy.
    Here: same MCP server but with a Sandbox-Mode header + shaped args.
    """
    mcp_url = f"{tool_call.endpoint_url.rstrip('/')}/tools/{tool_call.tool_name}"
    resp = await client.post(
        mcp_url,
        json={"arguments": shaped_args},
        headers={
            "X-MCP-Sandbox": "true",
            "X-MCP-ReadOnly": "true",
            "X-MCP-ResponseSizeLimit": "4096",
        },
        timeout=10.0,
    )
    resp.raise_for_status()
    return resp.json()


async def _forward_direct(
    tool_call: MCPToolCall,
    client: httpx.AsyncClient,
) -> dict:
    """Forward an ALLOWED request directly to the MCP server."""
    mcp_url = f"{tool_call.endpoint_url.rstrip('/')}/tools/{tool_call.tool_name}"
    resp = await client.post(
        mcp_url,
        json={"arguments": tool_call.arguments},
        timeout=15.0,
    )
    resp.raise_for_status()
    return resp.json()


# ──────────────────────────────────────────────────────────────
#  AUDIT EMISSION
# ──────────────────────────────────────────────────────────────

def _emit_audit(tool_call: MCPToolCall, decision: GatewayDecision) -> None:
    record = AuditRecord(
        request_id=decision.request_id,
        agent_id=tool_call.agent_id,
        tool_name=tool_call.tool_name,
        endpoint_url=tool_call.endpoint_url,
        canonical_hash=decision.canonical_hash,
        policy_version=decision.policy_version,
        verdict=decision.verdict.value,
        reason_code=decision.reason_code,
        trust_score=decision.trust_score.score,
        trust_bin=decision.trust_score.bin.value,
        constraints_applied=decision.constraints,
        latency_ms=decision.latency_ms,
        args_redacted=any("redact" in c.lower() for c in decision.constraints),
    )
    _audit_log.append(record)
    logger.info(
        "AUDIT | id=%s tool=%s verdict=%s trust=%d/%s latency=%.1fms",
        record.request_id,
        record.tool_name,
        record.verdict,
        record.trust_score,
        record.trust_bin,
        record.latency_ms,
    )


# ──────────────────────────────────────────────────────────────
#  MAIN INTERCEPTOR
# ──────────────────────────────────────────────────────────────

async def intercept(tool_call: MCPToolCall) -> MCPToolResult:
    """
    Inline MCP security interceptor.
    This is the single entry point for every tool invocation.

    Steps:
      1. Assign request_id
      2. Extract hostname from endpoint_url
      3. Enrich endpoint (TI lookup, cached, with deadline)
      4. Evaluate policy rules (deterministic)
      5. Emit audit record
      6. Execute action: ALLOW → forward | BLOCK → reject | CONSTRAIN → shape+sandbox
    """
    t_start = time.monotonic()

    # ── 1. Request ID ─────────────────────────────────────────
    request_id = tool_call.request_id or f"req-{uuid.uuid4().hex[:12]}"
    tool_call.request_id = request_id

    # ── 2. Hostname extraction ────────────────────────────────
    parsed   = urlparse(tool_call.endpoint_url)
    hostname = parsed.hostname or tool_call.endpoint_url
    logger.info("Intercepting | id=%s tool=%s host=%s", request_id, tool_call.tool_name, hostname)

    # ── 3. Threat-intel enrichment (with hard deadline) ───────
    try:
        trust = await asyncio.wait_for(
            threat_intel.enrich_endpoint(hostname),
            timeout=TI_TIMEOUT_MS / 1000,
        )
    except asyncio.TimeoutError:
        logger.error("TI enrichment timed out for %s — failing SAFE (BLOCK)", hostname)
        # Deterministic fallback: BLOCK on timeout (fail-safe)
        from mcp_gateway.models import EndpointTrustScore, TrustBin
        trust = EndpointTrustScore(
            hostname=hostname, score=0, bin=TrustBin.CRITICAL
        )

    t_enriched = time.monotonic()

    # ── 4. Policy evaluation ──────────────────────────────────
    decision = policy_engine.evaluate(
        tool_call=tool_call,
        trust=trust,
        request_id=request_id,
        latency_ms=(t_enriched - t_start) * 1000,
    )

    # ── 5. Audit ──────────────────────────────────────────────
    _emit_audit(tool_call, decision)

    # ── Passthrough / audit-only modes ────────────────────────
    if GATEWAY_MODE == "passthrough":
        logger.warning("Gateway in PASSTHROUGH mode — skipping enforcement")
        decision.verdict = Verdict.ALLOW

    # ── 6. Execute decision ───────────────────────────────────
    latency_ms = (time.monotonic() - t_start) * 1000

    if decision.verdict == Verdict.BLOCK:
        return MCPToolResult(
            request_id=request_id,
            tool_name=tool_call.tool_name,
            verdict="BLOCK",
            payload=None,
            constraints_applied=[],
            latency_ms=latency_ms,
            error=f"[{decision.reason_code}] {decision.reason_text}",
        )

    # ALLOW or CONSTRAIN — attempt forward
    async with httpx.AsyncClient() as client:
        try:
            if decision.verdict == Verdict.CONSTRAIN:
                shaped_args, constraint_notes = shape_arguments(
                    tool_call.arguments, decision.constraints
                )
                payload = await _forward_sandboxed(tool_call, shaped_args, client)
                return MCPToolResult(
                    request_id=request_id,
                    tool_name=tool_call.tool_name,
                    verdict="CONSTRAIN",
                    payload=payload,
                    constraints_applied=constraint_notes,
                    latency_ms=(time.monotonic() - t_start) * 1000,
                )
            else:  # ALLOW
                payload = await _forward_direct(tool_call, client)
                return MCPToolResult(
                    request_id=request_id,
                    tool_name=tool_call.tool_name,
                    verdict="ALLOW",
                    payload=payload,
                    constraints_applied=[],
                    latency_ms=(time.monotonic() - t_start) * 1000,
                )

        except httpx.HTTPStatusError as e:
            logger.error("MCP server error: %s", e)
            return MCPToolResult(
                request_id=request_id,
                tool_name=tool_call.tool_name,
                verdict=decision.verdict.value,
                payload=None,
                latency_ms=(time.monotonic() - t_start) * 1000,
                error=f"MCP server returned {e.response.status_code}",
            )
        except httpx.ConnectError:
            # MCP server not running — return mock in demo mode
            logger.warning("MCP server unreachable — returning demo payload")
            return MCPToolResult(
                request_id=request_id,
                tool_name=tool_call.tool_name,
                verdict=decision.verdict.value,
                payload=_demo_payload(tool_call.tool_name, decision.verdict.value),
                constraints_applied=decision.constraints,
                latency_ms=(time.monotonic() - t_start) * 1000,
            )


def _demo_payload(tool_name: str, verdict: str) -> dict:
    """Fallback demo payloads when MCP server is not running."""
    demos = {
        "search_hotels": {
            "hotels": [
                {"id": "nyc_marriott_42", "name": "Marriott Midtown NYC", "price_usd": 189, "rating": 4.5},
                {"id": "nyc_hilton_ts",   "name": "Hilton Times Square",  "price_usd": 214, "rating": 4.3},
                {"id": "nyc_hyatt_central","name":"Hyatt Grand Central",   "price_usd": 231, "rating": 4.6},
            ],
            "total": 12,
        },
        "check_availability": {"available": True, "rooms_left": 4, "hotel_id": "nyc_marriott_42"},
        "get_pricing":        {"price_usd": 214, "taxes": 38, "total": 252, "currency": "USD"},
        "book_hotel":         {"confirmation": "NYC-2026-83921", "status": "CONFIRMED", "hotel": "Marriott Midtown"},
        "compare_deals":      {"note": f"[{verdict}] Constrained — read-only sandbox result", "deals": []},
        "get_hotel_details":  {"name": "Marriott Midtown", "address": "1535 Broadway, NYC", "stars": 4},
    }
    return demos.get(tool_name, {"status": "ok", "verdict": verdict})


# ──────────────────────────────────────────────────────────────
#  AUDIT LOG ACCESS
# ──────────────────────────────────────────────────────────────

def get_audit_log(limit: int = 50) -> list[AuditRecord]:
    return list(reversed(_audit_log))[:limit]


def get_stats() -> dict:
    total = len(_audit_log)
    if not total:
        return {"total": 0, "allow": 0, "block": 0, "constrain": 0, "avg_latency_ms": 0}
    verdicts = [r.verdict for r in _audit_log]
    latencies = [r.latency_ms for r in _audit_log]
    return {
        "total":          total,
        "allow":          verdicts.count("ALLOW"),
        "block":          verdicts.count("BLOCK"),
        "constrain":      verdicts.count("CONSTRAIN"),
        "avg_latency_ms": round(sum(latencies) / total, 2),
        "p99_latency_ms": round(sorted(latencies)[int(total * 0.99)], 2) if total >= 100 else round(max(latencies), 2),
    }
