"""GeoIP enrichment for endpoint addresses seen in real telemetry.

The console draws a world map of "top threat origins". A map of *invented*
origins would be worse than no map, so this module obeys three rules:

1. Only globally routable addresses are looked up. Private, loopback,
   link-local, CGNAT, multicast and reserved ranges are classified locally
   (``ipaddress``) and never sent to a third party - they are reported as
   ``private`` / ``loopback`` with no coordinates.
2. A lookup failure is reported as a result with no coordinates, never as a
   guessed location. The caller can then say "N addresses could not be
   geolocated" instead of drawing them somewhere.
3. Results are cached in the SOC state directory so a sweep does not hammer the
   provider and the map survives a restart. The cache holds only what a
   provider actually returned.

Provider: ``ipwho.is`` - the same free, key-less endpoint the Windows app
already uses in ``OutboundRadarService``, so both front ends agree on what an
address resolves to. Set ``BECETTI_SOC_GEOIP=0`` to run fully offline.
"""

from __future__ import annotations

import ipaddress
import json
import threading
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

PROVIDER = "ipwho.is"
LOOKUP_URL = "https://ipwho.is/{ip}?fields=success,country,country_code,region,city,latitude,longitude,connection"
#: A record is re-used for this long before the provider is asked again.
CACHE_TTL_SECONDS = 7 * 24 * 3600
#: Hard cap per sweep so a sweep can never hang on the network.
MAX_LOOKUPS_PER_SWEEP = 40
HTTP_TIMEOUT_SECONDS = 4.0

#: Ranges that must never be sent to a third party. ``ipaddress`` covers the
#: well-known ones; these are the extras Windows/Linux hosts actually show.
_EXTRA_PRIVATE = [
    ipaddress.ip_network("100.64.0.0/10"),   # CGNAT
    ipaddress.ip_network("192.0.0.0/24"),    # IETF protocol assignments
    ipaddress.ip_network("198.18.0.0/15"),   # benchmarking
    ipaddress.ip_network("240.0.0.0/4"),     # reserved
]


@dataclass
class GeoRecord:
    ip: str
    kind: str                      # global | private | loopback | link_local | ...
    country: str = ""
    country_code: str = ""
    region: str = ""
    city: str = ""
    org: str = ""
    lat: float | None = None
    lon: float | None = None
    source: str = ""               # provider name, or "local classification"
    error: str = ""
    fetched_at: float = 0.0

    @property
    def located(self) -> bool:
        return self.lat is not None and self.lon is not None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["located"] = self.located
        return d


def classify(ip: str) -> tuple[str, bool]:
    """Return ``(kind, globally_routable)`` for an address string.

    Malformed input is ``invalid`` and never routable, so nothing is ever sent
    for it.
    """
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return "invalid", False
    if addr.is_unspecified:
        return "unspecified", False
    if addr.is_loopback:
        return "loopback", False
    if addr.is_link_local:
        return "link_local", False
    if addr.is_multicast:
        return "multicast", False
    if addr.is_private:
        return "private", False
    if addr.is_reserved:
        return "reserved", False
    for net in _EXTRA_PRIVATE:
        if addr in net:
            return "private", False
    return ("global", True) if addr.is_global else ("reserved", False)


class GeoResolver:
    """Resolve real endpoint addresses, with an on-disk cache and hard limits."""

    def __init__(self, cache_path: Path, enabled: bool = True,
                 opener=None, clock=time.time) -> None:
        self.cache_path = cache_path
        self.enabled = enabled
        self._open = opener or urllib.request.urlopen
        self._clock = clock
        self._lock = threading.Lock()
        self._cache: dict[str, GeoRecord] = {}
        self.stats = {"cached": 0, "looked_up": 0, "failed": 0,
                      "skipped_local": 0, "budget_exhausted": 0}
        self._load()

    # ---------------------------------------------------------------- cache
    def _load(self) -> None:
        try:
            raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        for ip, payload in (raw.get("records") or {}).items():
            # to_dict() adds derived keys (``located``); only the dataclass fields
            # are accepted back, so a stale cache can never break a sweep.
            fields = {k: v for k, v in payload.items() if k in GeoRecord.__dataclass_fields__}
            try:
                self._cache[ip] = GeoRecord(**fields)
            except TypeError:
                continue

    def _save(self) -> None:
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.cache_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(
                {"provider": PROVIDER, "records": {k: v.to_dict() for k, v in self._cache.items()}},
                indent=1, sort_keys=True), encoding="utf-8")
            tmp.replace(self.cache_path)
        except OSError:
            pass

    # -------------------------------------------------------------- lookups
    def _fresh(self, rec: GeoRecord) -> bool:
        if not rec.fetched_at:
            return False
        return (self._clock() - rec.fetched_at) < CACHE_TTL_SECONDS

    def _from_provider(self, ip: str) -> GeoRecord:
        url = LOOKUP_URL.format(ip=ip)
        try:
            with self._open(url, timeout=HTTP_TIMEOUT_SECONDS) as resp:  # type: ignore[call-arg]
                doc = json.loads(resp.read().decode("utf-8", "replace"))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            self.stats["failed"] += 1
            return GeoRecord(ip=ip, kind="global", source=PROVIDER,
                             error=f"{type(exc).__name__}: {exc}", fetched_at=self._clock())
        if not doc.get("success", True):
            self.stats["failed"] += 1
            return GeoRecord(ip=ip, kind="global", source=PROVIDER,
                             error=str(doc.get("message") or "provider reported failure"),
                             fetched_at=self._clock())
        conn = doc.get("connection") or {}
        lat, lon = doc.get("latitude"), doc.get("longitude")
        record = GeoRecord(
            ip=ip, kind="global",
            country=str(doc.get("country") or ""), country_code=str(doc.get("country_code") or ""),
            region=str(doc.get("region") or ""), city=str(doc.get("city") or ""),
            org=str(conn.get("org") or conn.get("isp") or ""),
            lat=float(lat) if isinstance(lat, (int, float)) else None,
            lon=float(lon) if isinstance(lon, (int, float)) else None,
            source=PROVIDER, fetched_at=self._clock(),
        )
        self.stats["looked_up"] += 1
        if not record.located:
            record.error = "provider returned no coordinates"
            self.stats["failed"] += 1
        return record

    def resolve(self, ips: Iterable[str], budget: int = MAX_LOOKUPS_PER_SWEEP) -> dict[str, GeoRecord]:
        """Resolve addresses, never exceeding ``budget`` network calls."""
        out: dict[str, GeoRecord] = {}
        with self._lock:
            for raw in ips:
                ip = (raw or "").strip()
                if not ip or ip in out:
                    continue
                kind, routable = classify(ip)
                if not routable:
                    self.stats["skipped_local"] += 1
                    out[ip] = GeoRecord(ip=ip, kind=kind, source="local classification")
                    continue
                cached = self._cache.get(ip)
                if cached and self._fresh(cached) and (cached.located or cached.error):
                    self.stats["cached"] += 1
                    out[ip] = cached
                    continue
                if not self.enabled:
                    out[ip] = GeoRecord(ip=ip, kind=kind, source="",
                                        error="geolocation disabled (BECETTI_SOC_GEOIP=0)")
                    continue
                if budget <= 0:
                    self.stats["budget_exhausted"] += 1
                    out[ip] = GeoRecord(ip=ip, kind=kind, source="",
                                        error="lookup budget for this sweep exhausted")
                    continue
                record = self._from_provider(ip)
                budget -= 1
                # Only cache results that carry information; a timeout is retried
                # next sweep rather than being frozen into the cache for a week.
                if record.located:
                    self._cache[ip] = record
                out[ip] = record
            if self.stats["looked_up"]:
                self._save()
        return out

    def snapshot(self) -> dict[str, Any]:
        return {"provider": PROVIDER, "enabled": self.enabled,
                "cache_size": len(self._cache), "ttl_seconds": CACHE_TTL_SECONDS,
                **self.stats}
