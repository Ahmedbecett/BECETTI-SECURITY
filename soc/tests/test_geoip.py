"""GeoIP and forensic-bundle honesty tests.

The dashboard draws a world map of "threat origins", so the two ways it could
lie are pinned here:

* a private/loopback address must never be sent to a third party, and must
  never be given a location;
* a failed lookup must surface as "not located", never as a guessed country;
* the evidence bundle must be verifiable (manifest hashes over its own bytes).
"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest

from becetti_soc.geoip import MAX_LOOKUPS_PER_SWEEP, GeoRecord, GeoResolver, classify

PROVIDER_REPLY = {
    "success": True, "country": "Netherlands", "country_code": "NL",
    "region": "Noord-Holland", "city": "Amsterdam",
    "latitude": 52.374, "longitude": 4.8897,
    "connection": {"org": "Example Hosting B.V.", "isp": "Example"},
}


class FakeHTTP:
    """Stands in for urlopen; records every URL it is asked for."""

    def __init__(self, reply=None, raises=None):
        self.urls: list[str] = []
        self.reply = reply if reply is not None else PROVIDER_REPLY
        self.raises = raises

    def __call__(self, url, timeout=None):
        self.urls.append(url)
        if self.raises:
            raise self.raises
        body = json.dumps(self.reply).encode("utf-8")
        return io.BytesIO(body + b"")  # context manager protocol via BytesIO


def make_resolver(tmp_path: Path, http: FakeHTTP, **kw) -> GeoResolver:
    return GeoResolver(tmp_path / "geo.json", opener=http, **kw)


# ------------------------------------------------------------------ classify
@pytest.mark.parametrize("ip,kind,routable", [
    ("10.0.1.6", "private", False),
    ("192.168.0.4", "private", False),
    ("172.16.4.2", "private", False),
    ("100.64.1.1", "private", False),      # CGNAT: private, not routable
    ("127.0.0.1", "loopback", False),
    ("169.254.10.3", "link_local", False),
    ("224.0.0.1", "multicast", False),
    ("0.0.0.0", "unspecified", False),
    ("not-an-ip", "invalid", False),
    ("8.8.8.8", "global", True),
    ("185.220.101.7", "global", True),
])
def test_address_classification(ip, kind, routable):
    assert classify(ip) == (kind, routable)


def test_private_addresses_are_never_sent_to_the_provider(tmp_path):
    http = FakeHTTP()
    resolver = make_resolver(tmp_path, http)
    out = resolver.resolve(["10.0.1.6", "127.0.0.1", "192.168.0.4", "169.254.1.1"])
    assert http.urls == [], "a private address was sent to a third party"
    assert all(not r.located for r in out.values())
    assert resolver.snapshot()["skipped_local"] == 4


def test_a_resolved_address_carries_real_coordinates(tmp_path):
    http = FakeHTTP()
    resolver = make_resolver(tmp_path, http)
    rec = resolver.resolve(["185.220.101.7"])["185.220.101.7"]
    assert rec.located and rec.country_code == "NL"
    assert (round(rec.lat, 3), round(rec.lon, 3)) == (52.374, 4.89)
    assert rec.city == "Amsterdam" and rec.org.startswith("Example Hosting")
    assert len(http.urls) == 1 and "185.220.101.7" in http.urls[0]


def test_a_failed_lookup_is_reported_not_guessed(tmp_path):
    http = FakeHTTP(raises=TimeoutError("no route to host"))
    resolver = make_resolver(tmp_path, http)
    rec = resolver.resolve(["8.8.8.8"])["8.8.8.8"]
    assert not rec.located
    assert rec.lat is None and rec.lon is None
    assert "TimeoutError" in rec.error
    assert rec.country == ""
    assert resolver.snapshot()["failed"] == 1


def test_provider_that_admits_failure_is_not_a_location(tmp_path):
    http = FakeHTTP(reply={"success": False, "message": "invalid IP"})
    rec = make_resolver(tmp_path, http).resolve(["8.8.8.8"])["8.8.8.8"]
    assert not rec.located
    assert "invalid IP" in rec.error


def test_lookup_budget_is_enforced(tmp_path):
    http = FakeHTTP()
    resolver = make_resolver(tmp_path, http)
    ips = [f"9.9.9.{i}" for i in range(1, 12)]
    out = resolver.resolve(ips, budget=3)
    assert len(http.urls) == 3
    over = [r for r in out.values() if "budget" in r.error]
    assert len(over) == len(ips) - 3
    assert MAX_LOOKUPS_PER_SWEEP >= 3


def test_results_are_cached_and_survive_a_restart(tmp_path):
    first_http = FakeHTTP()
    make_resolver(tmp_path, first_http).resolve(["185.220.101.7"])
    assert len(first_http.urls) == 1

    second_http = FakeHTTP()
    second = make_resolver(tmp_path, second_http)   # new instance, same state file
    rec = second.resolve(["185.220.101.7"])["185.220.101.7"]
    assert rec.located and rec.country_code == "NL"
    assert second_http.urls == [], "a cached address was looked up again"
    assert second.snapshot()["looked_up"] == 0


def test_a_failure_is_not_frozen_into_the_cache(tmp_path):
    make_resolver(tmp_path, FakeHTTP(raises=TimeoutError("down"))).resolve(["8.8.8.8"])
    good = FakeHTTP()
    rec = make_resolver(tmp_path, good).resolve(["8.8.8.8"])["8.8.8.8"]
    assert rec.located, "a timeout was cached and never retried"
    assert len(good.urls) == 1


def test_disabled_lookup_makes_no_network_call(tmp_path):
    http = FakeHTTP()
    resolver = make_resolver(tmp_path, http, enabled=False)
    rec = resolver.resolve(["8.8.8.8"])["8.8.8.8"]
    assert http.urls == []
    assert not rec.located and "disabled" in rec.error


# ------------------------------------------------------------- geo endpoint
def _seed_store():
    """One Zeek conn event to a public address, one to a private one."""
    from becetti_soc.models import Event
    from becetti_soc.state import STORE

    STORE.events.clear()
    for i, (orig, resp) in enumerate([("10.0.1.6", "10.0.0.4"), ("10.0.1.6", "185.220.101.7")]):
        STORE.events.append(Event(
            id=f"ev{i}", source="zeek", channel="zeek:conn", event_id="conn", host="NASHUA",
            fields={"id_orig_h": orig, "id_resp_h": resp, "id_resp_p": 443},
        ))
    return STORE


def test_geo_payload_separates_private_from_public():
    from becetti_soc.server import _geo_payload

    _seed_store()
    payload = _geo_payload(refresh=False)
    ips = {p["ip"]: p for p in payload["points"]}
    assert ips["10.0.0.4"]["kind"] == "private"
    assert ips["185.220.101.7"]["kind"] == "global"
    # nothing is claimed to be located without a resolution
    assert payload["located"] == 0
    assert {u["ip"] for u in payload["unresolved"]} >= {"10.0.0.4", "185.220.101.7"}
    assert any("private" in line for line in payload["limits"])


def test_geo_payload_records_direction_and_engine():
    from becetti_soc.server import _geo_payload

    _seed_store()
    payload = _geo_payload(refresh=False)
    by_ip = {p["ip"]: p for p in payload["points"]}
    assert "outbound" in by_ip["10.0.1.6"]["directions"]
    assert "inbound" in by_ip["185.220.101.7"]["directions"]
    assert by_ip["185.220.101.7"]["engines"] == ["zeek"]


# ------------------------------------------------------------ evidence bundle
def test_evidence_bundle_is_self_verifying():
    import hashlib

    from becetti_soc.reporting import build_zip

    store = _seed_store()
    blob = build_zip(store)
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        names = set(zf.namelist())
        assert names == {"report.json", "findings.csv", "report.html", "MANIFEST.json"}
        manifest = json.loads(zf.read("MANIFEST.json"))
        for member, meta in manifest["members"].items():
            data = zf.read(member)
            assert hashlib.sha256(data).hexdigest() == meta["sha256"]
            assert len(data) == meta["bytes"]
        assert manifest["engine_health"]["total"] >= 1
        assert "Evidence bundle" in manifest["note"]


def test_geo_record_never_reports_located_without_coordinates():
    assert not GeoRecord(ip="1.2.3.4", kind="global", country="Nowhere").located
    assert GeoRecord(ip="1.2.3.4", kind="global", lat=1.0, lon=2.0).located
