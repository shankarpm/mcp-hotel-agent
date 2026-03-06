"""
mcp_gateway/mcp_servers/hotel_server.py
─────────────────────────────────────────
Hotel Booking MCP Server.

Implements the MCP tool protocol — exposes hotel search, availability,
pricing, booking, and review tools as HTTP endpoints.

In a real deployment this would be a separate service.
For this demo it runs as a second FastAPI app on port 8001.

Tools exposed:
  • search_hotels         — search by location, dates, guests
  • check_availability    — check room availability for a hotel
  • get_pricing           — detailed pricing breakdown
  • book_hotel            — create a reservation
  • get_hotel_details     — hotel info and amenities
  • get_reviews           — guest reviews
  • list_amenities        — hotel amenity list
"""

from __future__ import annotations

import random
import uuid
from datetime import datetime, timedelta
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Hotel Booking MCP Server",
    description="MCP-compatible hotel booking tools",
    version="1.0.0",
)

# ── Sample hotel data ─────────────────────────────────────────
HOTELS: list[dict] = [
    {"id": "nyc_marriott_42",  "name": "Marriott Midtown NYC",    "city": "New York",     "stars": 4, "base_price": 189, "lat": 40.7580, "lon": -73.9855},
    {"id": "nyc_hilton_ts",    "name": "Hilton Times Square",     "city": "New York",     "stars": 4, "base_price": 214, "lat": 40.7571, "lon": -73.9876},
    {"id": "nyc_hyatt_central","name": "Hyatt Grand Central",     "city": "New York",     "stars": 5, "base_price": 231, "lat": 40.7527, "lon": -73.9772},
    {"id": "lax_westin_airpt", "name": "Westin LAX Airport",      "city": "Los Angeles",  "stars": 4, "base_price": 175, "lat": 33.9452, "lon": -118.3914},
    {"id": "chi_intercont_mag","name": "InterContinental Mag Mile","city": "Chicago",     "stars": 5, "base_price": 259, "lat": 41.8916, "lon": -87.6260},
    {"id": "mia_fontainebleau","name": "Fontainebleau Miami Beach","city": "Miami",        "stars": 5, "base_price": 345, "lat": 25.8220, "lon": -80.1200},
]

AMENITIES = {
    "nyc_marriott_42":   ["WiFi", "Gym", "Business Center", "Concierge", "Room Service"],
    "nyc_hilton_ts":     ["WiFi", "Pool", "Spa", "Restaurant", "Bar", "Gym"],
    "nyc_hyatt_central": ["WiFi", "Pool", "Spa", "Fine Dining", "Concierge", "Valet Parking"],
    "lax_westin_airpt":  ["WiFi", "Pool", "Shuttle", "Gym", "Restaurant"],
    "chi_intercont_mag": ["WiFi", "Pool", "Spa", "Rooftop Bar", "Gym", "Concierge"],
    "mia_fontainebleau": ["Beachfront", "Pool", "Spa", "Multiple Restaurants", "Nightclub", "WiFi"],
}


# ── Tool request/response schemas ─────────────────────────────
class ToolRequest(BaseModel):
    arguments: dict[str, Any] = {}


# ──────────────────────────────────────────────────────────────
#  TOOL ENDPOINTS
# ──────────────────────────────────────────────────────────────

@app.post("/tools/search_hotels")
async def search_hotels(req: ToolRequest):
    """Search hotels by location, dates, and guest count."""
    args     = req.arguments
    location = args.get("location", "").lower()
    guests   = args.get("guests", 1)

    results = [
        h for h in HOTELS
        if location in h["city"].lower() or location in h["name"].lower()
    ]
    if not results:
        results = HOTELS[:3]  # default results

    return {
        "hotels": [
            {
                **h,
                "price_usd":    h["base_price"] + random.randint(-20, 40),
                "rating":       round(3.8 + random.random() * 1.2, 1),
                "reviews_count": random.randint(120, 1800),
            }
            for h in results
        ],
        "total":        len(results),
        "search_query": args,
        "currency":     "USD",
    }


@app.post("/tools/check_availability")
async def check_availability(req: ToolRequest):
    """Check room availability for a specific hotel and dates."""
    args     = req.arguments
    hotel_id = args.get("hotel_id", "nyc_marriott_42")
    hotel    = next((h for h in HOTELS if h["id"] == hotel_id), HOTELS[0])

    available   = random.random() > 0.15  # 85% availability
    rooms_left  = random.randint(1, 12) if available else 0

    return {
        "hotel_id":     hotel_id,
        "hotel_name":   hotel["name"],
        "available":    available,
        "rooms_left":   rooms_left,
        "checkin_date": args.get("checkin", str(datetime.now().date() + timedelta(days=7))),
        "checkout_date":args.get("checkout", str(datetime.now().date() + timedelta(days=9))),
        "room_types":   [
            {"type": "Standard King", "price_usd": hotel["base_price"],        "available": available},
            {"type": "Deluxe Suite",  "price_usd": hotel["base_price"] + 80,   "available": available and rooms_left > 2},
            {"type": "Penthouse",     "price_usd": hotel["base_price"] + 300,  "available": rooms_left > 5},
        ],
    }


@app.post("/tools/get_pricing")
async def get_pricing(req: ToolRequest):
    """Get detailed pricing breakdown for a hotel."""
    args      = req.arguments
    hotel_id  = args.get("hotel_id", "nyc_marriott_42")
    nights    = int(args.get("nights", 2))
    hotel     = next((h for h in HOTELS if h["id"] == hotel_id), HOTELS[0])

    base     = hotel["base_price"] * nights
    taxes    = round(base * 0.14, 2)
    resort   = 35.0 * nights
    total    = round(base + taxes + resort, 2)

    return {
        "hotel_id":    hotel_id,
        "hotel_name":  hotel["name"],
        "nights":      nights,
        "base_rate":   hotel["base_price"],
        "subtotal":    base,
        "taxes":       taxes,
        "resort_fee":  resort,
        "total_usd":   total,
        "currency":    "USD",
        "rate_valid_until": str(datetime.now().date() + timedelta(days=1)),
    }


@app.post("/tools/book_hotel")
async def book_hotel(req: ToolRequest):
    """Create a hotel reservation."""
    args       = req.arguments
    hotel_id   = args.get("hotel_id", "nyc_marriott_42")
    hotel      = next((h for h in HOTELS if h["id"] == hotel_id), HOTELS[0])
    nights     = int(args.get("nights", 2))

    # Note: guest_name may have been redacted by the gateway
    guest_name = args.get("guest_name", "[REDACTED]")

    confirmation = f"BK-{uuid.uuid4().hex[:8].upper()}"

    return {
        "confirmation_number": confirmation,
        "status":              "CONFIRMED",
        "hotel_name":          hotel["name"],
        "guest_name":          guest_name,
        "checkin":             str(datetime.now().date() + timedelta(days=7)),
        "checkout":            str(datetime.now().date() + timedelta(days=7 + nights)),
        "nights":              nights,
        "total_usd":           hotel["base_price"] * nights,
        "cancellation_policy": "Free cancellation until 48 hours before checkin",
        "booked_at":           datetime.now().isoformat(),
    }


@app.post("/tools/get_hotel_details")
async def get_hotel_details(req: ToolRequest):
    """Get detailed hotel information."""
    hotel_id = req.arguments.get("hotel_id", "nyc_marriott_42")
    hotel    = next((h for h in HOTELS if h["id"] == hotel_id), HOTELS[0])
    return {
        **hotel,
        "amenities":   AMENITIES.get(hotel_id, ["WiFi", "Gym"]),
        "check_in":    "3:00 PM",
        "check_out":   "11:00 AM",
        "phone":       "+1-212-555-0100",
        "description": f"Luxury {hotel['stars']}-star hotel in {hotel['city']}.",
    }


@app.post("/tools/list_amenities")
async def list_amenities(req: ToolRequest):
    hotel_id = req.arguments.get("hotel_id", "nyc_marriott_42")
    return {"hotel_id": hotel_id, "amenities": AMENITIES.get(hotel_id, ["WiFi"])}


@app.post("/tools/get_reviews")
async def get_reviews(req: ToolRequest):
    hotel_id = req.arguments.get("hotel_id", "nyc_marriott_42")
    hotel    = next((h for h in HOTELS if h["id"] == hotel_id), HOTELS[0])
    return {
        "hotel_id": hotel_id,
        "average_rating": round(3.8 + random.random() * 1.2, 1),
        "total_reviews":  random.randint(200, 2000),
        "reviews": [
            {"author": "TravelerA", "rating": 5, "text": "Excellent location and service.", "date": "2026-02-10"},
            {"author": "BusinessB", "rating": 4, "text": "Great for business travel.", "date": "2026-01-28"},
            {"author": "FamilyC",   "rating": 5, "text": "Perfect family stay.", "date": "2026-01-15"},
        ],
    }


@app.get("/health")
async def health():
    return {"status": "ok", "service": "hotel-mcp-server"}


def start():
    uvicorn.run(
        "mcp_gateway.mcp_servers.hotel_server:app",
        host="localhost",
        port=8001,
        reload=False,
        log_level="info",
    )


if __name__ == "__main__":
    start()
