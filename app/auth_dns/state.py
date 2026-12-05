"""Authoritative zone state for the local UDP DNS server.

The state is owned by a single asyncio event loop (the DNS datagram endpoint,
the FastAPI admin plane and the delay scheduler all run in that loop), so the
mutators below do not need locking.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

from .ptr import PtrBinding, PtrDesignationError, canonical_ipv4


def normalize_name(name: str) -> str:
    """Lower-case a DNS name and drop a single trailing dot / whitespace."""
    if name is None:
        raise ValueError("domain is required")
    out = str(name).strip().strip(".").lower()
    if not out:
        raise ValueError("domain must not be empty")
    return out


@dataclass
class DomainState:
    name: str
    addresses: list[str] = field(default_factory=list)
    ttl: int = 60
    #: Delay (seconds) applied to *every* reply built for this domain.
    delay: float = 0.0
    revoked: bool = False
    updated_at: float = field(default_factory=time.time)


class ZoneState:
    """In-memory authoritative zone plus runtime counters."""

    def __init__(self, default_delay: float = 0.0) -> None:
        self.domains: dict[str, DomainState] = {}
        #: Explicit PTR owner per canonical IPv4 address (at most one per IP).
        self.ptr_owners: dict[str, PtrBinding] = {}
        #: PTR replies currently queued for delayed transmission, by IP.
        self.ptr_inflight: dict[str, int] = {}
        self._ptr_drained: dict[str, asyncio.Event] = {}
        self.default_delay = max(0.0, float(default_delay))
        self.started_at = time.time()
        self.stats: dict[str, int] = {
            "queries_received": 0,
            "positive_replies_built": 0,
            "nxdomain_replies_built": 0,
            "responses_sent": 0,
            "delayed_scheduled": 0,
            "delayed_in_flight": 0,
            "ptr_queries_received": 0,
            "ptr_replies_built": 0,
            "ptr_nxdomain_replies_built": 0,
            "ptr_scheduled": 0,
            "ptr_owner_released": 0,
            "ptr_owner_changes": 0,
        }

    # ------------------------------------------------------------------ admin
    def upsert(
        self,
        name: str,
        addresses: list[str],
        ttl: int = 60,
        delay: float | None = None,
    ) -> DomainState:
        key = normalize_name(name)
        domain = self.domains.get(key)
        if domain is None:
            domain = DomainState(name=key)
            self.domains[key] = domain
        domain.addresses = [str(ip) for ip in addresses]
        domain.ttl = int(ttl)
        if delay is not None:
            domain.delay = max(0.0, float(delay))
        # Re-adding a name clears a previous revocation tombstone.
        domain.revoked = False
        domain.updated_at = time.time()
        # Ownership is derived from what the name publishes *now*: if the new
        # record set no longer contains its owned address, the PTR is released.
        self._prune_ptr_ownership_for(domain)
        return domain

    def revoke(self, name: str) -> DomainState:
        """Revoke a name: drop its A records and install an NXDOMAIN tombstone."""
        key = normalize_name(name)
        domain = self.domains.get(key)
        if domain is None:
            domain = DomainState(name=key, revoked=True)
            self.domains[key] = domain
        domain.addresses = []
        domain.revoked = True
        domain.updated_at = time.time()
        self._prune_ptr_ownership_for(domain)
        return domain

    def delete(self, name: str) -> bool:
        removed = self.domains.pop(normalize_name(name), None)
        if removed is not None:
            # The name no longer exists, so it cannot own any PTR target.
            self._release_ptr_for_name(removed.name)
        return removed is not None

    def set_delay(self, domain: str | None, seconds: float) -> dict[str, Any]:
        seconds = max(0.0, float(seconds))
        if domain is None or str(domain).strip() == "":
            self.default_delay = seconds
            return {"scope": "global", "delay_seconds": seconds}
        key = normalize_name(domain)
        item = self.domains.setdefault(key, DomainState(name=key))
        item.delay = seconds
        item.updated_at = time.time()
        return {"scope": key, "delay_seconds": seconds}

    def delay_for(self, name: str) -> float:
        item = self.domains.get(normalize_name(name))
        if item is not None and item.delay > 0:
            return item.delay
        return self.default_delay

    def lookup(self, name: str) -> DomainState | None:
        return self.domains.get(normalize_name(name))

    # ------------------------------------------------------------------- PTR
    def publishers(self, address: str) -> list[str]:
        """Names whose *current* A records still publish ``address``."""
        ip = canonical_ipv4(address)
        return sorted(
            item.name
            for item in self.domains.values()
            if not item.revoked and ip in item.addresses
        )

    def ptr_owner(self, address: str) -> PtrBinding | None:
        binding = self.ptr_owners.get(canonical_ipv4(address))
        if binding is None or not binding.domain:
            return None
        return binding

    def set_ptr_owner(
        self, address: str, domain: str, delay: float | None = None
    ) -> PtrBinding:
        """Select the unique PTR name for ``address``.

        The name must currently publish the address as an active A record.  A
        rejection raises :class:`PtrDesignationError` and leaves the previous
        owner unchanged.
        """
        ip = canonical_ipv4(address)
        key = normalize_name(domain)
        candidates = self.publishers(ip)
        # An explicit selection may re-use an owner-less binding so that its
        # configured per-address reply delay survives.
        previous_binding = self.ptr_owners.get(ip)
        previous = previous_binding.domain or "" if previous_binding else ""

        if key not in candidates:
            known = self.domains.get(key)
            if known is not None and known.revoked:
                reason = "domain_revoked"
                message = f"{key} 已被撤名，不能作为 {ip} 的 PTR 归属"
            elif known is None:
                reason = "domain_unknown"
                message = f"{key} 不在权威区中，不能作为 {ip} 的 PTR 归属"
            else:
                reason = "address_not_published"
                message = f"{key} 当前 A 记录不含 {ip}，不能作为其 PTR 归属"
            raise PtrDesignationError(
                reason, message, address=ip, domain=key,
                candidates=candidates, previous=previous or None,
            )

        binding = previous_binding or PtrBinding(address=ip, domain=key)
        binding.domain = key
        if delay is not None:
            binding.delay = max(0.0, float(delay))
        binding.updated_at = time.time()
        self.ptr_owners[ip] = binding
        self.stats["ptr_owner_changes"] += 1
        return binding

    def clear_ptr_owner(self, address: str) -> PtrBinding | None:
        """Explicitly release an owner; the address's reply delay is kept."""
        binding = self.ptr_owners.get(canonical_ipv4(address))
        if binding is None or not binding.domain:
            return None
        binding.domain = ""
        binding.updated_at = time.time()
        return binding

    def set_ptr_delay(self, address: str, seconds: float) -> float:
        """Queue-delay for PTR replies of an address (owner-independent)."""
        ip = canonical_ipv4(address)
        binding = self.ptr_owners.get(ip)
        if binding is None:
            # Keep an empty-delay binding so a queued-query experiment survives a
            # later release/re-designation of this address.
            binding = PtrBinding(address=ip, domain="")
            self.ptr_owners[ip] = binding
        binding.delay = max(0.0, float(seconds))
        return binding.delay

    def ptr_delay(self, address: str) -> float:
        binding = self.ptr_owners.get(canonical_ipv4(address))
        return binding.delay if binding is not None else 0.0

    # ------------------------------------------------ queued PTR reply tracking
    def _ptr_event(self, ip: str) -> asyncio.Event:
        event = self._ptr_drained.get(ip)
        if event is None:
            event = asyncio.Event()
            event.set()
            self._ptr_drained[ip] = event
        return event

    def ptr_queue_begin(self, address: str) -> None:
        ip = canonical_ipv4(address)
        self.ptr_inflight[ip] = self.ptr_inflight.get(ip, 0) + 1
        self._ptr_event(ip).clear()

    def ptr_queue_end(self, address: str) -> None:
        ip = canonical_ipv4(address)
        remaining = self.ptr_inflight.get(ip, 1) - 1
        if remaining > 0:
            self.ptr_inflight[ip] = remaining
        else:
            self.ptr_inflight.pop(ip, None)
            self._ptr_event(ip).set()

    def ptr_queued(self, address: str | None = None) -> int:
        if address is None:
            return sum(self.ptr_inflight.values())
        return self.ptr_inflight.get(canonical_ipv4(address), 0)

    async def wait_ptr_queues_drained(
        self, timeout: float, address: str | None = None
    ) -> bool:
        """Wait for queued PTR replies (one address, or all addresses)."""
        if address is not None:
            ip = canonical_ipv4(address)
            try:
                await asyncio.wait_for(self._ptr_event(ip).wait(), timeout)
            except TimeoutError:
                return False
            return True
        try:
            async with asyncio.timeout(timeout):
                if self.ptr_inflight:
                    await asyncio.gather(
                        *(self._ptr_event(ip).wait() for ip in list(self.ptr_inflight))
                    )
        except TimeoutError:
            return False
        return True

    def _prune_ptr_ownership_for(self, domain: DomainState) -> None:
        """Release PTR owners that this name no longer backs with an A record."""
        if not self.ptr_owners or not domain.name:
            return
        published = set(domain.addresses) if not domain.revoked else set()
        for ip, binding in list(self.ptr_owners.items()):
            if binding.domain == domain.name and ip not in published:
                # Keep the binding (and its configured reply delay) but drop
                # the owner: subsequent PTR queries see no designated name.
                binding.domain = ""
                binding.updated_at = time.time()
                self.stats["ptr_owner_released"] += 1

    def _release_ptr_for_name(self, name: str) -> None:
        if not self.ptr_owners or not name:
            return
        for binding in list(self.ptr_owners.values()):
            if binding.domain == name:
                binding.domain = ""
                binding.updated_at = time.time()
                self.stats["ptr_owner_released"] += 1

    def reset(self) -> None:
        self.domains.clear()
        self.ptr_owners.clear()
        self.ptr_inflight.clear()
        self._ptr_drained.clear()
        self.default_delay = 0.0
        for key in self.stats:
            self.stats[key] = 0
        self.started_at = time.time()

    def ptr_snapshot(self) -> dict[str, Any]:
        publishers: dict[str, list[str]] = {}
        for item in self.domains.values():
            if item.revoked:
                continue
            for ip in item.addresses:
                publishers.setdefault(ip, []).append(item.name)
        return {
            "owners": [
                binding.to_dict()
                for binding in sorted(self.ptr_owners.values(), key=lambda b: b.address)
                if binding.domain
            ],            "publishers": {
                ip: sorted(names) for ip, names in sorted(publishers.items())
            },
            "queued_replies": self.ptr_queued(),
        }

    def snapshot(self) -> dict[str, Any]:
        return {
            "service": "auth-dns",
            "default_delay_seconds": self.default_delay,
            "uptime_seconds": round(time.time() - self.started_at, 3),
            "domains": [
                {
                    "name": item.name,
                    "addresses": list(item.addresses),
                    "ttl": item.ttl,
                    "delay_seconds": item.delay,
                    "revoked": item.revoked,
                    "updated_at": item.updated_at,
                }
                for item in sorted(self.domains.values(), key=lambda d: d.name)
            ],
            "ptr": self.ptr_snapshot(),
            "ptr_queued_by_address": dict(sorted(self.ptr_inflight.items())),
            "stats": dict(self.stats),
        }
