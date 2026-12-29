"""enrich_iocs: what VPNDetection says an IP address is behind."""

from __future__ import annotations

from typing import Any

import pytest

from mulder.server.tools import enrichment
from mulder.server.tools.enrichment import _enrich_single_ioc, _query_vpndetection

_KEY = "not-a-real-key"
_ANSWER: dict[str, Any] = {
    "ip": "203.0.113.7",
    "is_bogon": False,
    "is_vpn": False,
    "is_relay": False,
    "is_tor": False,
    "is_anycast": False,
    "relay": {},
    "tor": {},
    "location": {"country": "AT", "country_name": "Austria"},
    "asn": {"asn": 64500, "name": "ACME Hosting", "prefix": "203.0.113.0/24"},
    "hostname": "",
}


class _Response:
    def __init__(self, status: int, payload: Any) -> None:
        self.status_code = status
        self._payload = payload

    def json(self) -> Any:
        return self._payload


class _Client:
    """Records each GET and answers with one canned response."""

    def __init__(self, status: int = 200, payload: Any = None) -> None:
        self.response = _Response(status, payload)
        self.calls: list[dict[str, Any]] = []

    async def get(self, url: str, **kwargs: Any) -> _Response:
        self.calls.append({"url": url, **kwargs})
        return self.response


@pytest.fixture(autouse=True)
def _fresh_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(enrichment, "_session_cache", enrichment._SessionCache())


async def test_a_vpn_is_a_tag_and_never_scores() -> None:
    client = _Client(payload={**_ANSWER, "is_vpn": True})

    result = await _query_vpndetection(client, "203.0.113.7", "ipv4", _KEY)  # type: ignore[arg-type]

    (call,) = client.calls
    assert call["url"] == "https://api.vpndetection.io/203.0.113.7"
    assert call["headers"]["Authorization"] == f"Bearer {_KEY}"
    assert (result.found, result.malicious, result.reputation_score) == (True, False, None)
    assert result.tags == ["vpn"]
    assert (result.country, result.asn) == ("Austria", "AS64500 ACME Hosting")


async def test_a_relay_and_a_paid_keys_flags_keep_their_names() -> None:
    client = _Client(
        payload={
            **_ANSWER,
            "is_relay": True,
            "relay": {"provider_name": "iCloud Private Relay"},
            "is_resproxy": True,
            "is_hosting": True,
        }
    )

    result = await _query_vpndetection(client, "203.0.113.7", "ipv4", _KEY)  # type: ignore[arg-type]

    assert result.tags == [
        "privacy-relay",
        "residential-proxy",
        "hosting",
        "provider:iCloud Private Relay",
    ]


async def test_an_address_behind_nothing_has_no_tags_and_no_blank_network() -> None:
    client = _Client(
        payload={**_ANSWER, "location": {"country_name": ""}, "asn": {"asn": 0, "name": ""}}
    )

    result = await _query_vpndetection(client, "203.0.113.7", "ipv4", _KEY)  # type: ignore[arg-type]

    assert (result.found, result.tags, result.country, result.asn) == (True, [], None, None)


async def test_a_reserved_address_is_not_found_and_not_an_error() -> None:
    client = _Client(payload={**_ANSWER, "ip": "10.0.0.1", "is_bogon": True})

    result = await _query_vpndetection(client, "10.0.0.1", "ipv4", _KEY)  # type: ignore[arg-type]

    assert result.found is False
    assert result.error is None


@pytest.mark.parametrize(("status", "payload"), [(401, {"error": "x"}), (429, {}), (500, None)])
async def test_http_errors_are_reported(status: int, payload: Any) -> None:
    client = _Client(status=status, payload=payload)

    result = await _query_vpndetection(client, "203.0.113.7", "ipv4", _KEY)  # type: ignore[arg-type]

    assert result.found is False
    assert result.error == f"HTTP {status}"


@pytest.mark.parametrize("payload", [[], {}, {"ip": "203.0.113.7", "is_tor": False}])
async def test_an_answer_without_the_vpn_flag_is_an_error(payload: Any) -> None:
    client = _Client(payload=payload)

    result = await _query_vpndetection(client, "203.0.113.7", "ipv4", _KEY)  # type: ignore[arg-type]

    assert result.found is False
    assert result.error


async def test_it_stays_off_without_a_key_and_asks_about_addresses_alone() -> None:
    client = _Client(payload=_ANSWER)

    no_key = await _enrich_single_ioc(client, "203.0.113.7", set(), {})  # type: ignore[arg-type]
    assert "vpndetection" not in [s["source"] for s in no_key["sources"]]

    enrichment._session_cache = enrichment._SessionCache()
    keys = {"vpndetection": _KEY}
    skip = {"ip-api"}
    domain = await _enrich_single_ioc(client, "c2.example", skip, keys)  # type: ignore[arg-type]
    skipped = await _enrich_single_ioc(client, "203.0.113.8", skip | {"vpndetection"}, keys)  # type: ignore[arg-type]
    assert (domain["sources"], skipped["sources"], client.calls) == ([], [], [])

    asked = await _enrich_single_ioc(client, "hxxp://203.0.113[.]7:8080/x", skip, keys)  # type: ignore[arg-type]
    assert [s["source"] for s in asked["sources"]] == ["vpndetection"]
    assert asked["aggregate_score"] is None
    (call,) = client.calls
    assert call["url"] == "https://api.vpndetection.io/203.0.113.7"
