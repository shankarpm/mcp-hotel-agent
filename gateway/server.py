"""
mcp_gateway/gateway/server.py
──────────────────────────────
FastAPI application that exposes the MCP Security Gateway.

Endpoints:
  POST /invoke          ← main interceptor (AI agents call this)
  GET  /health          ← liveness probe
  GET  /admin/audit     ← audit log (last N decisions)
  GET  /admin/stats     ← aggregated metrics
  GET  /admin/rules     ← active policy rules
  GET  /admin/circuit-breakers  ← TI provider circuit breaker status
  GET  /admin/trust/{hostname}  ← on-demand trust score lookup
"""

from __future__ import annotations

import logging
import os
import time

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from mcp_gateway.gateway import interceptor, policy_engine, threat_intel
from mcp_gateway.models import MCPToolCall, MCPToolResult

# ── Logging setup ─────────────────────────────────────────────
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="MCP Security Gateway",
    description=(
        "Inline deterministic security interceptor for Model Context Protocol tool calls. "
        "Every invocation is classified as ALLOW / BLOCK / CONSTRAIN using "
        "VirusTotal + AbuseIPDB threat intelligence and a rule-based policy engine. "
        "No LLM in the decision path."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Request timing middleware ─────────────────────────────────
@app.middleware("http")
async def add_timing_header(request: Request, call_next):
    t0 = time.monotonic()
    response = await call_next(request)
    elapsed_ms = (time.monotonic() - t0) * 1000
    response.headers["X-Gateway-Latency-Ms"] = f"{elapsed_ms:.2f}"
    return response


# ──────────────────────────────────────────────────────────────
#  MAIN INVOKE ENDPOINT
# ──────────────────────────────────────────────────────────────

@app.post(
    "/invoke",
    response_model=MCPToolResult,
    summary="Intercept and evaluate an MCP tool call",
    tags=["Gateway"],
)
async def invoke_tool(tool_call: MCPToolCall) -> MCPToolResult:
    """
    Primary gateway endpoint.

    AI agents POST their MCP tool invocations here.
    The gateway intercepts, enriches, evaluates, and either:
      - ALLOW:     forwards to the real MCP server and returns result
      - BLOCK:     returns an error immediately (no forwarding)
      - CONSTRAIN: shapes arguments, forwards to sandbox, returns limited result

    The decision is synchronous — the response is only returned after
    a final verdict has been reached.
    """
    logger.info("Invoke | tool=%s endpoint=%s agent=%s",
                tool_call.tool_name, tool_call.endpoint_url, tool_call.agent_id)
    result = await interceptor.intercept(tool_call)
    return result


# ──────────────────────────────────────────────────────────────
#  ADMIN ENDPOINTS
# ──────────────────────────────────────────────────────────────

@app.get("/health", tags=["Operations"])
async def health():
    """Liveness probe."""
    return {
        "status":         "ok",
        "gateway_mode":   os.getenv("GATEWAY_MODE", "enforce"),
        "policy_version": policy_engine.POLICY_VERSION,
    }


@app.get("/admin/stats", tags=["Admin"])
async def get_stats():
    """Aggregated decision metrics."""
    return interceptor.get_stats()


@app.get("/admin/audit", tags=["Admin"])
async def get_audit(limit: int = 20):
    """
    Last N audit records.
    Raw arguments are never stored — only redaction flags.
    """
    records = interceptor.get_audit_log(limit=limit)
    return {"count": len(records), "records": [r.model_dump() for r in records]}


@app.get("/admin/rules", tags=["Admin"])
async def get_rules():
    """List all active policy rules in evaluation order."""
    return {"policy_version": policy_engine.POLICY_VERSION, "rules": policy_engine.list_rules()}


@app.get("/admin/circuit-breakers", tags=["Admin"])
async def get_circuit_breakers():
    """Current state of TI provider circuit breakers."""
    return {"circuit_breakers": threat_intel.circuit_breaker_status()}


@app.get("/admin/trust/{hostname:path}", tags=["Admin"])
async def get_trust(hostname: str):
    """
    On-demand trust score lookup for any hostname.
    Uses the same cache and TI providers as the live interceptor.
    """
    trust = await threat_intel.enrich_endpoint(hostname)
    return trust.model_dump()


# ──────────────────────────────────────────────────────────────
#  ENTRY POINT
# ──────────────────────────────────────────────────────────────

def start():
    host = os.getenv("GATEWAY_HOST", "localhost")
    port = int(os.getenv("GATEWAY_PORT", "8000"))
    logger.info("Starting MCP Security Gateway on %s:%d", host, port)
    uvicorn.run(
        "mcp_gateway.gateway.server:app",
        host=host,
        port=port,
        reload=False,
        log_level="info",
    )


if __name__ == "__main__":
    start()
