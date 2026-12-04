"""Country -> approximate centre coordinates, and great-circle distance.

Alerts only carry `geo_country`, and the app may make no network calls, so
impossible travel uses a small local table of approximate country centres.
This is coarse: two logins inside one country are 0 km apart, and distances
between neighbouring countries can be off by hundreds of km.
"""

from __future__ import annotations

import csv
import math
from functools import lru_cache
from pathlib import Path

CENTROIDS_PATH = Path(__file__).with_name("data") / "country_centroids.csv"
EARTH_RADIUS_KM = 6371.0


@lru_cache(maxsize=4)
def load_centroids(path: Path = CENTROIDS_PATH) -> dict[str, tuple[float, float]]:
    """Map both the ISO code and the name (upper-cased) to (lat, lon)."""
    lines = [line for line in path.read_text("utf-8").splitlines() if line and not line.startswith("#")]
    table: dict[str, tuple[float, float]] = {}
    for row in csv.DictReader(lines):
        point = (float(row["lat"]), float(row["lon"]))
        table[row["code"].strip().upper()] = point
        table[row["name"].strip().upper()] = point
    return table


def lookup(country: object) -> tuple[float, float] | None:
    if not isinstance(country, str) or not country.strip():
        return None
    return load_centroids().get(country.strip().upper())


def haversine_km(a: tuple[float, float], b: tuple[float, float]) -> float:
    lat1, lon1, lat2, lon2 = map(math.radians, (*a, *b))
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(math.sqrt(h))
