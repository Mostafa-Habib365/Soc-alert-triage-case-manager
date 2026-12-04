"""Correlation: group detections into incidents, in memory.

Two detections belong to the same incident when they share a value of any
link field (config correlation.group_by, e.g. host or user) and the newer one
is within `window` of the incident's latest detection. Links chain: alice on
ws-07, then ws-07 and dc-01, end up in one incident, and a detection that links
two open incidents merges them. A detection with no link values stays alone.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from datetime import timedelta
from typing import Any


def group_detections(
    items: Iterable[Mapping[str, Any]], window: timedelta, link_fields: Sequence[str]
) -> list[list[Mapping[str, Any]]]:
    """`items` need a datetime `timestamp` plus the link fields. Returns
    groups of items, oldest group first, each group in time order."""
    finished: list[dict] = []
    active: list[dict] = []
    for item in sorted(items, key=lambda i: i["timestamp"]):
        ts = item["timestamp"]
        still_open = []
        for group in active:
            (still_open if ts - group["last"] <= window else finished).append(group)
        active = still_open

        keys = {(f, item.get(f)) for f in link_fields if item.get(f) not in (None, "")}
        hits = [g for g in active if keys & g["keys"]]
        if hits:
            target = hits[0]
            for other in hits[1:]:  # this item bridges two incidents: merge them
                target["items"].extend(other["items"])
                target["keys"] |= other["keys"]
                target["last"] = max(target["last"], other["last"])
                active.remove(other)
        else:
            target = {"items": [], "keys": set(), "last": ts}
            active.append(target)
        target["items"].append(item)
        target["keys"] |= keys
        target["last"] = max(target["last"], ts)

    groups = [sorted(g["items"], key=lambda i: i["timestamp"]) for g in finished + active]
    return sorted(groups, key=lambda g: g[0]["timestamp"])
