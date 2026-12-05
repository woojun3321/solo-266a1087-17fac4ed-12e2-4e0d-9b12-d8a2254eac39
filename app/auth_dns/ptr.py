"""PTR ownership helpers for the authoritative DNS server.

An IPv4 address may be published by several A-record names (e.g. a printer
cluster and a queue alias).  On-call staff reverse-looking-up an address from
a print-gateway failure log still need *one* agreed print name, so the
authoritative zone keeps at most one explicit PTR owner per IPv4 address.

The owner is selected by an administrator from the names that currently
publish that address.  A failed selection never mutates the existing owner.
When the selected name stops publishing the address (A record removed) or is
revoked, the PTR ownership is released; restoring the A record does not
restore the PTR — it has to be selected again.

PTR queries may use either the literal address as QNAME (``10.20.0.11``,
which is what ``dig -t PTR 10.20.0.11`` sends) or the conventional reverse
form (``11.0.20.10.in-addr.arpa``).  Both are parsed here.
"""

from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass, field


class PtrDesignationError(ValueError):
    """A PTR owner selection was rejected; the previous owner is untouched."""

    def __init__(
        self,
        reason: str,
        message: str,
        address: str | None = None,
        domain: str | None = None,
        candidates: list[str] | None = None,
        previous: str | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.address = address
        self.domain = domain
        self.candidates = list(candidates or [])
        self.previous = previous


def canonical_ipv4(value: str) -> str:
    """Validate and canonicalize an IPv4 address string."""
    try:
        parsed = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise ValueError(f"invalid IPv4 address: {value!r}") from exc
    if parsed.version != 4:
        raise ValueError(f"only IPv4 PTR ownership is supported: {value!r}")
    return str(parsed)


def parse_ptr_qname(qname: str) -> str | None:
    """Return the canonical IPv4 address a PTR QNAME refers to, if any.

    Accepts both ``10.20.0.11`` and ``11.0.20.10.in-addr.arpa`` (with or
    without a trailing dot, any case).
    """
    if qname is None:
        return None
    name = str(qname).strip().strip(".").lower()
    if not name:
        return None

    labels = name.split(".")
    if len(labels) == 4 and all(label.isdigit() for label in labels):
        try:
            return canonical_ipv4(name)
        except ValueError:
            return None

    labels = name.split(".")
    if len(labels) >= 5 and labels[-2:] == ["in-addr", "arpa"]:
        core = labels[:-2]
        if len(core) != 4 or not all(label.isdigit() for label in core):
            return None
        octets = [int(label) for label in reversed(core)]
        if any(octet < 0 or octet > 255 for octet in octets):
            return None
        return canonical_ipv4(".".join(str(octet) for octet in octets))
    return None


def reverse_qname(address: str) -> str:
    """Conventional reverse-DNS name for an IPv4 address (no trailing dot)."""
    octets = canonical_ipv4(address).split(".")
    return ".".join(reversed(octets)) + ".in-addr.arpa"


@dataclass
class PtrBinding:
    address: str
    domain: str
    #: Per-address reply delay.  It lets an administrator queue PTR replies and
    #: then exercise "ownership changed while an old reply is in flight".
    delay: float = 0.0
    updated_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "domain": self.domain,
            "delay_seconds": self.delay,
            "updated_at": self.updated_at,
        }
