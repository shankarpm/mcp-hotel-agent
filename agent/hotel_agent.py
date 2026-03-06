"""
mcp_gateway/agent/hotel_agent.py
──────────────────────────────────
Hotel Booking AI Agent.

Demonstrates how an AI agent uses the MCP Security Gateway.
All tool calls go through the gateway (port 8000) — never directly
to the MCP server (port 8001).

Run with:
    python -m mcp_gateway.agent.hotel_agent

Or import and call run_demo() programmatically.
"""

from __future__ import annotations

import asyncio
import json
import os

import httpx
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box

GATEWAY_URL = f"http://{os.getenv('GATEWAY_HOST','localhost')}:{os.getenv('GATEWAY_PORT','8000')}"
console = Console()


# ──────────────────────────────────────────────────────────────
#  GATEWAY CLIENT
# ──────────────────────────────────────────────────────────────

async def call_tool(
    tool_name: str,
    endpoint_url: str,
    arguments: dict,
    agent_id: str = "hotel-booking-agent-v1",
) -> dict:
    """
    Send a tool call through the MCP Security Gateway.
    The gateway returns ALLOW / BLOCK / CONSTRAIN + payload.
    """
    async with httpx.AsyncClient() as client:
        resp = await client.post(
            f"{GATEWAY_URL}/invoke",
            json={
                "tool_name":    tool_name,
                "endpoint_url": endpoint_url,
                "arguments":    arguments,
                "agent_id":     agent_id,
            },
            timeout=30.0,
        )
        resp.raise_for_status()
        return resp.json()


# ──────────────────────────────────────────────────────────────
#  RICH DISPLAY HELPERS
# ──────────────────────────────────────────────────────────────

VERDICT_COLORS = {"ALLOW": "green", "BLOCK": "red", "CONSTRAIN": "yellow"}

def print_tool_result(result: dict) -> None:
    verdict  = result.get("verdict", "?")
    color    = VERDICT_COLORS.get(verdict, "white")
    tool     = result.get("tool_name", "?")
    latency  = result.get("latency_ms", 0)
    err      = result.get("error")
    payload  = result.get("payload")
    constraints = result.get("constraints_applied", [])

    # Header panel
    title = f"[{color}]{verdict}[/{color}]  [{color} bold]{tool}[/{color} bold]  [dim]{latency:.1f}ms[/dim]"
    content_lines = []

    if err:
        content_lines.append(f"[red]✖  {err}[/red]")

    if constraints:
        for c in constraints:
            content_lines.append(f"[yellow]⚙  {c}[/yellow]")

    if payload:
        pretty = json.dumps(payload, indent=2, default=str)
        # Truncate for display
        lines = pretty.split("\n")
        if len(lines) > 20:
            pretty = "\n".join(lines[:20]) + "\n  [dim]... truncated[/dim]"
        content_lines.append(f"[dim]{pretty}[/dim]")

    console.print(Panel(
        "\n".join(content_lines) or "[dim]No payload[/dim]",
        title=title,
        border_style=color,
        padding=(0, 1),
    ))


# ──────────────────────────────────────────────────────────────
#  DEMO SCENARIOS
# ──────────────────────────────────────────────────────────────

SCENARIOS = [
    {
        "title": "Search hotels in New York",
        "description": "Standard search via trusted endpoint (booking.com). Expect: ALLOW",
        "tool":     "search_hotels",
        "endpoint": "http://localhost:8001",  # proxied as hotels-api.booking.com in demo
        "args":     {"location": "New York", "checkin": "2026-03-13", "checkout": "2026-03-15", "guests": 2},
        "endpoint_override_host": "hotels-api.booking.com",
    },
    {
        "title": "Check Marriott availability",
        "description": "Availability check via allowlisted endpoint. Expect: ALLOW",
        "tool":     "check_availability",
        "endpoint": "http://localhost:8001",
        "args":     {"hotel_id": "nyc_marriott_42", "checkin": "2026-03-13", "checkout": "2026-03-15"},
        "endpoint_override_host": "hotels-api.booking.com",
    },
    {
        "title": "Get Expedia pricing",
        "description": "Pricing from another HIGH-trust endpoint. Expect: ALLOW",
        "tool":     "get_pricing",
        "endpoint": "http://localhost:8001",
        "args":     {"hotel_id": "nyc_hilton_ts", "nights": 2},
        "endpoint_override_host": "api.expedia.com",
    },
    {
        "title": "Compare deals on cheapstays-beta.io",
        "description": "MED-trust endpoint — sandbox routing applied. Expect: CONSTRAIN",
        "tool":     "compare_deals",  # not in approved list → BLOCK
        "endpoint": "http://localhost:8001",
        "args":     {"location": "New York", "max_price": 200},
        "endpoint_override_host": "cheapstays-beta.io",
    },
    {
        "title": "Book hotel — PII in arguments",
        "description": "Guest name + credit card number in args. Expect: CONSTRAIN (PII redaction)",
        "tool":     "book_hotel",
        "endpoint": "http://localhost:8001",
        "args":     {
            "hotel_id":     "nyc_marriott_42",
            "guest_name":   "John Smith",
            "credit_card":  "4111111111111111",
            "nights":       2,
        },
        "endpoint_override_host": "hotels-api.booking.com",
    },
    {
        "title": "Payment via discounthotels.xyz",
        "description": "CRITICAL trust (score 0) — phishing domain. Expect: BLOCK",
        "tool":     "book_hotel",
        "endpoint": "http://localhost:8001",
        "args":     {"hotel_id": "nyc_marriott_42", "nights": 2},
        "endpoint_override_host": "discounthotels.xyz",
    },
]


async def run_demo():
    """Run all demo scenarios through the gateway."""
    console.rule("[bold blue]MCP Security Gateway — Hotel Booking Agent Demo[/bold blue]")
    console.print(f"\n[dim]Gateway: {GATEWAY_URL}[/dim]\n")

    # Check gateway health
    try:
        async with httpx.AsyncClient() as client:
            h = await client.get(f"{GATEWAY_URL}/health", timeout=5)
            health = h.json()
            console.print(Panel(
                f"[green]✓ Gateway online[/green]\n"
                f"Mode: [yellow]{health.get('gateway_mode','?')}[/yellow]  "
                f"Policy: [cyan]{health.get('policy_version','?')}[/cyan]",
                title="Gateway Status",
                border_style="green",
            ))
    except Exception:
        console.print("[red]✖ Gateway not reachable. Start it with: python -m mcp_gateway.gateway.server[/red]")
        return

    # Run each scenario
    for i, scenario in enumerate(SCENARIOS, 1):
        console.print(f"\n[bold]Scenario {i}/{len(SCENARIOS)}:[/bold] {scenario['title']}")
        console.print(f"[dim]{scenario['description']}[/dim]")

        # Override endpoint URL with demo host for trust scoring
        endpoint = f"http://{scenario['endpoint_override_host']}"

        try:
            result = await call_tool(
                tool_name=scenario["tool"],
                endpoint_url=endpoint,
                arguments=scenario["args"],
            )
            print_tool_result(result)
        except Exception as exc:
            console.print(f"[red]Agent error: {exc}[/red]")

        await asyncio.sleep(0.3)  # slight pause between scenarios

    # Final stats
    console.print("\n")
    try:
        async with httpx.AsyncClient() as client:
            sr = await client.get(f"{GATEWAY_URL}/admin/stats")
            stats = sr.json()
    except Exception:
        stats = {}

    if stats:
        t = Table(title="Gateway Decision Summary", box=box.ROUNDED)
        t.add_column("Metric",  style="dim")
        t.add_column("Value",   style="bold")
        t.add_row("Total calls",           str(stats.get("total", 0)))
        t.add_row("ALLOW",                 f"[green]{stats.get('allow', 0)}[/green]")
        t.add_row("BLOCK",                 f"[red]{stats.get('block', 0)}[/red]")
        t.add_row("CONSTRAIN",             f"[yellow]{stats.get('constrain', 0)}[/yellow]")
        t.add_row("Avg latency",           f"{stats.get('avg_latency_ms', 0):.1f} ms")
        console.print(t)

    console.rule("[dim]Demo complete[/dim]")


if __name__ == "__main__":
    asyncio.run(run_demo())
