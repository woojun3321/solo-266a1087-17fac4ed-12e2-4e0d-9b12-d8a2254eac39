"""Unit tests for PTR QNAME parsing and owner selection / release rules."""

from __future__ import annotations

import pytest

from app.auth_dns.ptr import (
    PtrDesignationError,
    canonical_ipv4,
    parse_ptr_qname,
    reverse_qname,
)
from app.auth_dns.state import ZoneState


# ------------------------------------------------------------------ QNAME forms
@pytest.mark.parametrize(
    "qname,expected",
    [
        ("10.20.0.11", "10.20.0.11"),
        ("10.20.0.11.", "10.20.0.11"),
        ("11.0.20.10.in-addr.arpa", "10.20.0.11"),
        ("11.0.20.10.IN-ADDR.ARPA.", "10.20.0.11"),
        ("10.0.0.1", "10.0.0.1"),
    ],
)
def test_parse_ptr_qname_accepts_literal_and_reverse(qname, expected):
    assert parse_ptr_qname(qname) == expected


@pytest.mark.parametrize(
    "qname",
    [
        "print.campus.local",
        "1.2.3.in-addr.arpa",
        "1.2.3.4.extra.in-addr.arpa",
        "300.20.0.10.in-addr.arpa",
        "256.0.0.1",
        "1.2.3.4.5",
        "",
    ],
)
def test_parse_ptr_qname_rejects_unrelated_names(qname):
    assert parse_ptr_qname(qname) is None


def test_reverse_qname_round_trip():
    assert reverse_qname("10.20.0.11") == "11.0.20.10.in-addr.arpa"
    assert parse_ptr_qname(reverse_qname("10.20.0.11")) == "10.20.0.11"


def test_canonical_ipv4_rejects_ipv6_and_junk():
    assert canonical_ipv4("10.20.0.11") == "10.20.0.11"
    with pytest.raises(ValueError):
        canonical_ipv4("::1")
    with pytest.raises(ValueError):
        canonical_ipv4("not-an-ip")


# ------------------------------------------------------------ selection rules
@pytest.fixture
def zone() -> ZoneState:
    state = ZoneState()
    state.upsert("printer-a.campus.local", ["10.20.0.11", "10.20.0.12"], ttl=30)
    state.upsert("printer-b.campus.local", ["10.20.0.11"], ttl=30)
    state.upsert("unrelated.campus.local", ["10.20.0.99"], ttl=30)
    return state


def test_publishers_lists_every_name_that_still_has_the_address(zone: ZoneState):
    assert zone.publishers("10.20.0.11") == [
        "printer-a.campus.local",
        "printer-b.campus.local",
    ]


def test_select_one_owner_among_shared_publishers(zone: ZoneState):
    binding = zone.set_ptr_owner("10.20.0.11", "printer-b.campus.local")
    assert binding.domain == "printer-b.campus.local"
    assert zone.ptr_owner("10.20.0.11").domain == "printer-b.campus.local"
    assert len([b for b in zone.ptr_owners.values() if b.address == "10.20.0.11"]) == 1


def test_selecting_second_owner_replaces_the_first(zone: ZoneState):
    zone.set_ptr_owner("10.20.0.11", "printer-a.campus.local")
    zone.set_ptr_owner("10.20.0.11", "printer-b.campus.local")
    assert zone.ptr_owner("10.20.0.11").domain == "printer-b.campus.local"
    assert zone.stats["ptr_owner_changes"] == 2


def test_failed_selection_keeps_previous_owner(zone: ZoneState):
    zone.set_ptr_owner("10.20.0.11", "printer-a.campus.local")
    with pytest.raises(PtrDesignationError) as err:
        zone.set_ptr_owner("10.20.0.11", "unrelated.campus.local")
    assert err.value.reason == "address_not_published"
    assert err.value.previous == "printer-a.campus.local"
    assert zone.ptr_owner("10.20.0.11").domain == "printer-a.campus.local"

    with pytest.raises(PtrDesignationError) as err:
        zone.set_ptr_owner("10.20.0.11", "ghost.campus.local")
    assert err.value.reason == "domain_unknown"
    assert zone.ptr_owner("10.20.0.11").domain == "printer-a.campus.local"


def test_removing_the_address_from_the_owner_releases_ptr(zone: ZoneState):
    zone.set_ptr_owner("10.20.0.11", "printer-a.campus.local")
    zone.upsert("printer-a.campus.local", ["10.20.0.12"], ttl=30)
    assert zone.ptr_owner("10.20.0.11") is None
    assert zone.stats["ptr_owner_released"] == 1


def test_revoking_the_owner_releases_ptr(zone: ZoneState):
    zone.set_ptr_owner("10.20.0.11", "printer-b.campus.local")
    zone.revoke("printer-b.campus.local")
    assert zone.ptr_owner("10.20.0.11") is None


def test_deleting_the_owner_releases_ptr(zone: ZoneState):
    zone.set_ptr_owner("10.20.0.11", "printer-b.campus.local")
    zone.delete("printer-b.campus.local")
    assert zone.ptr_owner("10.20.0.11") is None


def test_restoring_the_a_record_does_not_restore_ptr(zone: ZoneState):
    zone.set_ptr_owner("10.20.0.11", "printer-a.campus.local")
    zone.upsert("printer-a.campus.local", ["10.20.0.12"], ttl=30)
    assert zone.ptr_owner("10.20.0.11") is None

    zone.upsert("printer-a.campus.local", ["10.20.0.11", "10.20.0.12"], ttl=30)
    assert zone.ptr_owner("10.20.0.11") is None
    # ... and it can be designated again.
    zone.set_ptr_owner("10.20.0.11", "printer-a.campus.local")
    assert zone.ptr_owner("10.20.0.11").domain == "printer-a.campus.local"


def test_other_address_owner_is_not_touched_by_upsert(zone: ZoneState):
    zone.set_ptr_owner("10.20.0.11", "printer-a.campus.local")
    zone.upsert("printer-b.campus.local", ["10.20.0.98"], ttl=30)
    assert zone.ptr_owner("10.20.0.11").domain == "printer-a.campus.local"


def test_ptr_delay_survives_release_and_redisignation(zone: ZoneState):
    zone.set_ptr_delay("10.20.0.11", 1.5)
    assert zone.ptr_delay("10.20.0.11") == 1.5
    zone.set_ptr_owner("10.20.0.11", "printer-a.campus.local")
    assert zone.ptr_delay("10.20.0.11") == 1.5
    zone.revoke("printer-a.campus.local")
    assert zone.ptr_owner("10.20.0.11") is None
    assert zone.ptr_delay("10.20.0.11") == 1.5


def test_snapshot_reports_owners_and_publishers(zone: ZoneState):
    zone.set_ptr_owner("10.20.0.11", "printer-b.campus.local")
    snap = zone.snapshot()["ptr"]
    assert snap["owners"] == [
        {
            "address": "10.20.0.11",
            "domain": "printer-b.campus.local",
            "delay_seconds": 0.0,
            "updated_at": snap["owners"][0]["updated_at"],
        }
    ]
    assert snap["publishers"]["10.20.0.11"] == [
        "printer-a.campus.local",
        "printer-b.campus.local",
    ]
