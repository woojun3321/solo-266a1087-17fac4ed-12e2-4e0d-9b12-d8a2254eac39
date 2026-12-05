"""One-shot PTR lookup over UDP for the proxy API / demo page.

PTR lookups are administrative (reverse lookup by on-call staff), not part of
the cached A-record path, so this uses a short-lived UDP socket per call rather
than the resolver's shared A-query dispatcher.
"""

from __future__ import annotations

import asyncio
import random

from dnslib import CLASS, QTYPE, DNSHeader, DNSQuestion, DNSRecord

from app.auth_dns.ptr import canonical_ipv4, parse_ptr_qname, reverse_qname


class PtrLookupError(RuntimeError):
    pass


async def lookup_ptr(
    address: str,
    server_host: str,
    server_port: int,
    timeout: float = 2.0,
    reverse: bool = False,
) -> dict:
    """Send a real UDP PTR query and return rcode + owner names."""
    ip = canonical_ipv4(address)
    qname = reverse_qname(ip) if reverse else ip

    request = DNSRecord(DNSHeader(id=random.randint(1, 0xFFFF), qr=0, rd=1))
    request.add_question(DNSQuestion(qname, QTYPE.PTR, CLASS.IN))
    packet = request.pack()

    loop = asyncio.get_running_loop()
    future: asyncio.Future = loop.create_future()

    class _Protocol(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr) -> None:  # type: ignore[override]
            if not future.done():
                future.set_result(data)

    transport, _ = await loop.create_datagram_endpoint(
        _Protocol, local_addr=("0.0.0.0", 0)
    )
    try:
        transport.sendto(packet, (server_host, int(server_port)))
        try:
            data = await asyncio.wait_for(future, timeout)
        except TimeoutError as exc:
            raise PtrLookupError(
                f"PTR query for {ip} timed out after {timeout}s"
            ) from exc
        try:
            message = DNSRecord.parse(data)
        except Exception as exc:
            raise PtrLookupError(f"malformed PTR reply: {exc}") from exc
        rcode = int(message.header.rcode)
        owners = [
            str(rr.rdata).rstrip(".")
            for rr in message.rr
            if rr.rtype == QTYPE.PTR
        ]
        return {
            "address": ip,
            "qname": qname,
            "rcode": rcode,
            "result": "nxdomain" if rcode == 3 else ("ok" if owners else "empty"),
            "owners": owners,
            "answer": owners[0] if owners else None,
            "parsed_address": parse_ptr_qname(
                str(message.questions[0].qname) if message.questions else qname
            ),
        }
    finally:
        transport.close()
