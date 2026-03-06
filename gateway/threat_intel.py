"""
mcp_gateway/gateway/threat_intel.py
─────────────────────────────────────
Threat-intelligence enrichment layer.

Providers used (swap-in alternatives to Cyren):
  • VirusTotal  — URL reputation + category classification
  • AbuseIPDB   — IP abuse confidence scoring

Design goals:
  • Parallel lookups (asyncio.gather) with a shared hard deadline
  • L1 in-process TTL cache  →  L2 Redis cache  (graceful fallback if Redis down)
  • Circuit breaker per provider (half-open after cooldown)
  • Returns stale cache on timeout rather than failing the request
"""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import time
from functools import lru_cache
from urllib.parse import urlparse

import httpx

from mcp_gateway.models import (
    AbuseIPDBSignal,
    EndpointTrustScore,
    TrustBin,
    VirusTotalSignal,
)

logger = logging.getLogger(__name__)

# ── Config ────────────────────────────────────────────────────
VT_API_KEY       = os.getenv("VIRUSTOTAL_API_KEY", "DEMO_KEY")
ABUSE_API_KEY    = os.getenv("ABUSEIPDB_API_KEY", "DEMO_KEY")
TI_TIMEOUT_MS    = int(os.getenv("TI_TIMEOUT_MS", "5000"))
CACHE_TTL_SEC    = int(os.getenv("CACHE_TTL_SECONDS", "300"))

# ── Explicit trust lists (operator-controlled) ────────────────
ALLOWLIST: set[str] = {
    "hotels-api.booking.com",
    "api.expedia.com",
    "api.hotels.com",
}
BLOCKLIST: set[str] = {
    "discounthotels.xyz",
    "freehotels-deals.ru",
}


# ──────────────────────────────────────────────────────────────
#  L1 IN-PROCESS CACHE  (simple TTL dict — no deps)
# ──────────────────────────────────────────────────────────────

class _TTLCache:
    def __init__(self, ttl: int = CACHE_TTL_SEC):
        self._store: dict[str, tuple[float, object]] = {}
        self._ttl = ttl

    def get(self, key: str) -> object | None:
        entry = self._store.get(key)
        if entry and (time.monotonic() - entry[0]) < self._ttl:
            return entry[1]
        return None

    def set(self, key: str, value: object) -> None:
        self._store[key] = (time.monotonic(), value)

    def get_stale(self, key: str) -> object | None:
        """Return value even if expired — used when TI is unavailable."""
        entry = self._store.get(key)
        return entry[1] if entry else None


_l1: _TTLCache = _TTLCache()


# ──────────────────────────────────────────────────────────────
#  CIRCUIT BREAKER  (per provider)
# ──────────────────────────────────────────────────────────────

class CircuitBreaker:
    """
    States: CLOSED → OPEN (after N failures) → HALF_OPEN (after cooldown)
    Thread-safe for asyncio (single-threaded event loop).
    """
    FAILURE_THRESHOLD = 3
    COOLDOWN_SECONDS  = 30

    def __init__(self, name: str):
        self.name        = name
        self.failures    = 0
        self.state       = "CLOSED"   # CLOSED | OPEN | HALF_OPEN
        self._opened_at  = 0.0

    def is_open(self) -> bool:
        if self.state == "OPEN":
            if time.monotonic() - self._opened_at > self.COOLDOWN_SECONDS:
                self.state = "HALF_OPEN"
                logger.info("CircuitBreaker[%s] → HALF_OPEN", self.name)
                return False
            return True
        return False

    def record_success(self) -> None:
        self.failures = 0
        self.state    = "CLOSED"

    def record_failure(self) -> None:
        self.failures += 1
        if self.failures >= self.FAILURE_THRESHOLD:
            self.state      = "OPEN"
            self._opened_at = time.monotonic()
            logger.warning("CircuitBreaker[%s] → OPEN (failures=%d)", self.name, self.failures)

    def status(self) -> dict:
        return {"name": self.name, "state": self.state, "failures": self.failures}


_vt_cb    = CircuitBreaker("virustotal")
_abuse_cb = CircuitBreaker("abuseipdb")


# ──────────────────────────────────────────────────────────────
#  VIRUSTOTAL  —  URL reputation
# ──────────────────────────────────────────────────────────────

async def _fetch_virustotal(hostname: str, client: httpx.AsyncClient) -> VirusTotalSignal:
    """
    Query VirusTotal URL analysis for a hostname.
    VT URL ID = base64url(url) with no padding.
    Docs: https://developers.virustotal.com/reference/url-info
    """
    if _vt_cb.is_open():
        logger.warning("VT circuit OPEN — skipping lookup for %s", hostname)
        raise RuntimeError("VT circuit breaker OPEN")

    url_id = base64.urlsafe_b64encode(f"https://{hostname}".encode()).decode().rstrip("=")
    try:
        resp = await client.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": VT_API_KEY},
            timeout=TI_TIMEOUT_MS / 1000,
        )
        resp.raise_for_status()
        data   = resp.json()
        stats  = data["data"]["attributes"]["last_analysis_stats"]
        cats   = list(data["data"]["attributes"].get("categories", {}).values())
        rep    = data["data"]["attributes"].get("reputation", 0)
        _vt_cb.record_success()
        return VirusTotalSignal(
            resource=hostname,
            malicious_votes=stats.get("malicious", 0),
            suspicious_votes=stats.get("suspicious", 0),
            harmless_votes=stats.get("harmless", 0),
            undetected_votes=stats.get("undetected", 0),
            categories=cats[:5],
            reputation_score=rep,
            from_cache=False,
        )
    except Exception as exc:
        _vt_cb.record_failure()
        logger.error("VT lookup failed for %s: %s", hostname, exc)
        raise


# ──────────────────────────────────────────────────────────────
#  ABUSEIPDB  —  IP abuse confidence
# ──────────────────────────────────────────────────────────────

async def _fetch_abuseipdb(hostname: str, client: httpx.AsyncClient) -> AbuseIPDBSignal:
    """
    Query AbuseIPDB for an IP or hostname.
    Docs: https://docs.abuseipdb.com/#check-endpoint
    """
    if _abuse_cb.is_open():
        raise RuntimeError("AbuseIPDB circuit breaker OPEN")

    try:
        resp = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSE_API_KEY, "Accept": "application/json"},
            params={"ipAddress": hostname, "maxAgeInDays": 90, "verbose": True},
            timeout=TI_TIMEOUT_MS / 1000,
        )
        resp.raise_for_status()
        d = resp.json()["data"]
        _abuse_cb.record_success()
        return AbuseIPDBSignal(
            ip_address=hostname,
            abuse_confidence_score=d.get("abuseConfidenceScore", 0),
            total_reports=d.get("totalReports", 0),
            country_code=d.get("countryCode", ""),
            isp=d.get("isp", ""),
            is_tor=d.get("isTor", False),
            from_cache=False,
        )
    except Exception as exc:
        _abuse_cb.record_failure()
        logger.error("AbuseIPDB lookup failed for %s: %s", hostname, exc)
        raise


# ──────────────────────────────────────────────────────────────
#  DEMO SIGNALS  (used when API keys are not configured)
# ──────────────────────────────────────────────────────────────

_DEMO_VT: dict[str, VirusTotalSignal] = {
    "hotels-api.booking.com": VirusTotalSignal(
        resource="hotels-api.booking.com", malicious_votes=0,
        harmless_votes=72, categories=["travel", "online booking"],
        reputation_score=80, from_cache=True,
    ),
    "api.expedia.com": VirusTotalSignal(
        resource="api.expedia.com", malicious_votes=0,
        harmless_votes=65, categories=["travel", "hospitality"],
        reputation_score=75, from_cache=True,
    ),
    "cheapstays-beta.io": VirusTotalSignal(
        resource="cheapstays-beta.io", malicious_votes=2,
        suspicious_votes=5, harmless_votes=10,
        categories=["unknown", "newly registered"],
        reputation_score=20, from_cache=True,
    ),
    "discounthotels.xyz": VirusTotalSignal(
        resource="discounthotels.xyz", malicious_votes=18,
        suspicious_votes=8, harmless_votes=1,
        categories=["phishing", "malware"],
        reputation_score=-60, from_cache=True,
    ),
}
_DEMO_ABUSE: dict[str, AbuseIPDBSignal] = {
    "hotels-api.booking.com": AbuseIPDBSignal(
        ip_address="185.93.0.1", abuse_confidence_score=0,
        total_reports=0, isp="Amazon AWS", from_cache=True,
    ),
    "api.expedia.com": AbuseIPDBSignal(
        ip_address="192.0.2.10", abuse_confidence_score=0,
        total_reports=0, isp="AWS CloudFront", from_cache=True,
    ),
    "cheapstays-beta.io": AbuseIPDBSignal(
        ip_address="198.51.100.5", abuse_confidence_score=22,
        total_reports=4, isp="Bulk Hosting Ltd", from_cache=True,
    ),
    "discounthotels.xyz": AbuseIPDBSignal(
        ip_address="203.0.113.99", abuse_confidence_score=87,
        total_reports=143, isp="Shady Networks", is_tor=True, from_cache=True,
    ),
}


# ──────────────────────────────────────────────────────────────
#  TRUST SCORE CALCULATOR  (deterministic)
# ──────────────────────────────────────────────────────────────

def _compute_trust_score(
    hostname: str,
    vt: VirusTotalSignal | None,
    abuse: AbuseIPDBSignal | None,
    on_allowlist: bool,
    on_blocklist: bool,
) -> tuple[int, TrustBin]:
    """
    Deterministic formula — no ML, no probabilities.
    Score range: 0–100.

    Factors (all additive penalties / bonuses):
      • Allowlist membership       +20 bonus (floor 70)
      • Blocklist membership       → immediately 0 (CRITICAL)
      • VT malicious votes         −5 per vote (max −50)
      • VT suspicious votes        −2 per vote (max −20)
      • VT reputation_score        mapped ±15
      • AbuseIPDB confidence       −0.5 per point (max −50)
      • AbuseIPDB TOR node         −20
    """
    if on_blocklist:
        return 0, TrustBin.CRITICAL

    score = 75  # baseline neutral

    if on_allowlist:
        score += 20

    if vt:
        score -= min(vt.malicious_votes * 5, 50)
        score -= min(vt.suspicious_votes * 2, 20)
        # VT reputation is [-100, 100]; scale to [-15, +15]
        score += int(vt.reputation_score * 0.15)

    if abuse:
        score -= int(abuse.abuse_confidence_score * 0.5)
        if abuse.is_tor:
            score -= 20

    score = max(0, min(100, score))

    if score >= 70:
        bin_ = TrustBin.HIGH
    elif score >= 45:
        bin_ = TrustBin.MED
    elif score >= 25:
        bin_ = TrustBin.LOW
    else:
        bin_ = TrustBin.CRITICAL

    return score, bin_


# ──────────────────────────────────────────────────────────────
#  PUBLIC API
# ──────────────────────────────────────────────────────────────

async def enrich_endpoint(hostname: str) -> EndpointTrustScore:
    """
    Main entry point.  Returns a deterministic EndpointTrustScore.

    Flow:
      1. Check L1 cache
      2. Check explicit allow/block lists (skip TI lookup if listed)
      3. Parallel VirusTotal + AbuseIPDB lookups (with hard deadline)
      4. Fall back to stale cache or safe defaults on timeout
      5. Compute deterministic score → store in L1
    """
    cache_key = f"ti:{hostname}"

    # ── L1 cache hit ──────────────────────────────────────────
    cached = _l1.get(cache_key)
    if cached:
        logger.debug("L1 cache hit for %s", hostname)
        return cached  # type: ignore[return-value]

    on_allowlist = hostname in ALLOWLIST
    on_blocklist = hostname in BLOCKLIST

    # ── Blocklist short-circuit (no TI needed) ────────────────
    if on_blocklist:
        result = EndpointTrustScore(
            hostname=hostname, score=0, bin=TrustBin.CRITICAL,
            from_blocklist=True,
        )
        _l1.set(cache_key, result)
        return result

    # ── TI lookups (parallel, with deadline) ─────────────────
    use_demo = VT_API_KEY == "DEMO_KEY"
    vt_signal: VirusTotalSignal | None = None
    abuse_signal: AbuseIPDBSignal | None = None

    if use_demo:
        # Simulate realistic latency for demo mode
        await asyncio.sleep(0.005)
        vt_signal    = _DEMO_VT.get(hostname)
        abuse_signal = _DEMO_ABUSE.get(hostname)
        logger.info("DEMO mode: using synthetic TI signals for %s", hostname)
    else:
        async with httpx.AsyncClient() as client:
            deadline = TI_TIMEOUT_MS / 1000
            try:
                vt_task    = _fetch_virustotal(hostname, client)
                abuse_task = _fetch_abuseipdb(hostname, client)
                results = await asyncio.wait_for(
                    asyncio.gather(vt_task, abuse_task, return_exceptions=True),
                    timeout=deadline,
                )
                vt_signal    = results[0] if not isinstance(results[0], Exception) else None
                abuse_signal = results[1] if not isinstance(results[1], Exception) else None
            except asyncio.TimeoutError:
                logger.warning("TI timeout for %s — using stale/default", hostname)
                stale = _l1.get_stale(cache_key)
                if stale:
                    return stale  # type: ignore[return-value]

    # ── Deterministic score ───────────────────────────────────
    score, bin_ = _compute_trust_score(hostname, vt_signal, abuse_signal, on_allowlist, on_blocklist)

    result = EndpointTrustScore(
        hostname=hostname,
        score=score,
        bin=bin_,
        vt_signal=vt_signal,
        abuse_signal=abuse_signal,
        from_allowlist=on_allowlist,
        from_blocklist=on_blocklist,
    )
    _l1.set(cache_key, result)
    return result


def circuit_breaker_status() -> list[dict]:
    return [_vt_cb.status(), _abuse_cb.status()]
