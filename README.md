# MCP Security Gateway — Hotel Booking Agent

Inline deterministic security interceptor for MCP tool calls.

```
AI Agent  →  MCP Security Gateway  →  Hotel MCP Server
              • VirusTotal + AbuseIPDB (threat intel)
              • Pure-Python rule engine (deterministic)
              • ALLOW / BLOCK / CONSTRAIN
```

---

## Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                     AI Agent                                  │
│               (agent/hotel_agent.py)                         │
└──────────────────────┬───────────────────────────────────────┘
                       │  POST /invoke
                       ▼
┌──────────────────────────────────────────────────────────────┐
│           MCP Security Gateway  :8000                         │
│                                                               │
│  Interceptor → Threat Intel → Policy Engine → Audit          │
│                                                               │
│  Threat Intel (threat_intel.py)                               │
│    • VirusTotal  — URL reputation + malware votes             │
│    • AbuseIPDB   — IP abuse confidence score                  │
│    • L1 TTL cache + circuit breakers per provider             │
│    • Parallel async lookups with hard deadline                │
│                                                               │
│  Policy Engine (policy_engine.py)                             │
│    • R-01..R-08 + deny-by-default                             │
│    • Pure Python — no LLM, no randomness                      │
│    • Canonical SHA-256 hash for replay                        │
│    • PII regex detection + argument redaction                 │
└──────────────────────┬───────────────────────────────────────┘
                       │  ALLOW → direct | CONSTRAIN → sandbox
                       ▼
┌──────────────────────────────────────────────────────────────┐
│           Hotel MCP Server  :8001                             │
│  search_hotels, check_availability, get_pricing,              │
│  book_hotel, get_hotel_details, get_reviews                   │
└──────────────────────────────────────────────────────────────┘
```

---

## Tech Stack vs Job Spec

| Requirement         | This project             | Job spec equivalent       |
|---------------------|--------------------------|---------------------------|
| URL/IP reputation   | VirusTotal + AbuseIPDB   | Cyren URL + IP APIs       |
| Policy engine       | Pure Python rules        | OPA / Rego                |
| Gateway layer       | FastAPI async middleware  | Envoy sidecar             |
| Caching             | L1 in-process TTL dict   | L1/L2 custom cache        |
| Observability       | structlog + latency hdrs | OpenTelemetry             |

---

## Policy Rules

| Rule    | Condition                                      | Verdict    |
|---------|------------------------------------------------|------------|
| R-01    | Endpoint on blocklist                          | BLOCK      |
| R-02    | Trust bin = CRITICAL (score < 25)              | BLOCK      |
| R-03    | Payment tool on non-allowlisted endpoint       | BLOCK      |
| R-04    | Tool not in approved list                      | BLOCK      |
| R-05    | Trust bin = MED → sandbox + arg shaping        | CONSTRAIN  |
| R-06    | Trust bin = LOW → rate limit + PII redact      | CONSTRAIN  |
| R-07    | PII detected in arguments                      | CONSTRAIN  |
| R-08    | HIGH trust + approved tool                     | ALLOW      |
| DEFAULT | No rule matched                                | BLOCK      |

---

## Trust Score Formula

```
score = 75 (baseline)
      + 20  if on allowlist
      - 5 x (VT malicious votes)      max -50
      - 2 x (VT suspicious votes)     max -20
      + 0.15 x (VT reputation score)  range ±15
      - 0.5 x (AbuseIPDB confidence)  max -50
      - 20  if TOR node

Bins: HIGH >= 70 | MED >= 45 | LOW >= 25 | CRITICAL < 25
```

---

## Quick Start

```bash
# 1. Install
pip install -r requirements.txt

# 2. Configure (or leave DEMO_KEY to use synthetic signals)
cp .env.example .env

# 3. Start Hotel MCP Server
python -m mcp_gateway.mcp_servers.hotel_server   # :8001

# 4. Start Gateway
python -m mcp_gateway.gateway.server             # :8000
# API docs: http://localhost:8000/docs

# 5. Run agent demo
python -m mcp_gateway.agent.hotel_agent

# 6. Run tests
pytest mcp_gateway/tests/ -v
```

---

## Admin API

```
GET  /health                    liveness probe
GET  /admin/stats               ALLOW/BLOCK/CONSTRAIN counts + latency
GET  /admin/audit               last N decisions (no raw PII stored)
GET  /admin/rules               active policy rules
GET  /admin/circuit-breakers    VT + AbuseIPDB breaker states
GET  /admin/trust/{hostname}    on-demand trust score
```

---

## Free API Keys

- **VirusTotal**: virustotal.com — 4 req/min, 500/day free
- **AbuseIPDB**: abuseipdb.com — 1000 checks/day free
- Leave as `DEMO_KEY` to run on synthetic signals only
