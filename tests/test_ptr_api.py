"""In-process integration tests: real UDP authoritative server + proxy HTTP API.

These boot the same FastAPI admin app and UDP protocol used by the deliverable
(on ephemeral loopback ports) and send genuine dnslib PTR/A packets.
"""

from __future__ import annotations

import asyncio
import random
import socket

import httpx
import pytest
from dnslib import CLASS, QTYPE, DNSHeader, DNSQuestion, DNSRecord

from app.auth_dns.server import AuthDnsProtocol, create_admin_app
from app.auth_dns.state import ZoneState


def free_port(kind: int) -> int:
    sock = socket.socket(socket.AF_INET, kind)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def dns_query(port: int, name: str, qtype: int, timeout: float = 3.0):
    request = DNSRecord(DNSHeader(id=random.randint(1, 0xFFFF), qr=0, rd=1))
    request.add_question(DNSQuestion(name, qtype, CLASS.IN))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(request.pack(), ("127.0.0.1", port))
        data, _ = sock.recvfrom(4096)
        message = DNSRecord.parse(data)
        answers = [str(rr.rdata) for rr in message.rr if rr.rtype == qtype]
        return int(message.header.rcode), answers
    finally:
        sock.close()


@pytest.fixture
async def stack():
    """A live UDP authoritative server plus its admin API (same as process)."""
    state = ZoneState()
    state.upsert("printer-a.campus.local", ["10.20.0.11", "10.20.0.12"], ttl=30)
    state.upsert("printer-b.campus.local", ["10.20.0.11"], ttl=30)
    state.upsert("print.campus.local", ["10.20.0.50"], ttl=30)
    state.upsert("other.campus.local", ["10.20.0.50"], ttl=30)
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: AuthDnsProtocol(state, loop), local_addr=("127.0.0.1", 0)
    )
    dns_port = transport.get_extra_info("socket").getsockname()[1]
    admin_app = create_admin_app(state, webhook_url=None, http_client=None)
    transport_http = await loop.create_task(_serve(admin_app, state))
    try:
        yield state, dns_port, transport_http
    finally:
        transport.close()
        transport_http.close()
        await asyncio.sleep(0.05)


async def _serve(app, *_):
    import uvicorn

    port = free_port(socket.SOCK_STREAM)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning",
                            access_log=False, lifespan="off")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.01)
    admin_app = app

    async def closing() -> None:
        server.should_exit = True
        await task

    class _Handle:
        def __init__(self) -> None:
            self.port = port
            self.server = server
            self.task = task

        def close(self) -> None:
            server.should_exit = True

    return _Handle()


@pytest.fixture
async def http(stack):
    state, dns_port, handle = stack
    async with httpx.AsyncClient(
        base_url=f"http://127.0.0.1:{handle.port}", timeout=5.0
    ) as client:
        yield client, dns_port, state


async def test_ptr_returns_designated_owner_over_udp(http):
    client, dns_port, _state = http
    resp = await client.put(
        "/admin/ptr/10.20.0.11", json={"domain": "printer-b.campus.local"}
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["owner"] == "printer-b.campus.local"

    for qname in ("10.20.0.11", "11.0.20.10.in-addr.arpa"):
        rcode, answers = await asyncio.to_thread(
            dns_query, dns_port, qname, QTYPE.PTR
        )
        assert rcode == 0
        assert answers == ["printer-b.campus.local."]


async def test_no_owner_returns_nxdomain_then_owner_adds_answer(http):
    client, dns_port, _state = http
    rcode, answers = await asyncio.to_thread(dns_query, dns_port, "10.20.0.11", QTYPE.PTR)
    assert rcode == 3 and answers == []

    await client.put("/admin/ptr/10.20.0.11", json={"domain": "printer-a.campus.local"})
    rcode, answers = await asyncio.to_thread(dns_query, dns_port, "10.20.0.11", QTYPE.PTR)
    assert rcode == 0 and answers == ["printer-a.campus.local."]

    await client.delete("/admin/ptr/10.20.0.11")
    rcode, answers = await asyncio.to_thread(dns_query, dns_port, "10.20.0.11", QTYPE.PTR)
    assert rcode == 3 and answers == []


async def test_selection_failure_keeps_previous_owner(http):
    client, dns_port, _state = http
    await client.put("/admin/ptr/10.20.0.11", json={"domain": "printer-a.campus.local"})
    resp = await client.put(
        "/admin/ptr/10.20.0.11", json={"domain": "print.campus.local"}
    )
    assert resp.status_code == 409
    body = resp.json()
    assert body["error"] == "address_not_published"
    assert body["previous_owner"] == "printer-a.campus.local"

    rcode, answers = await asyncio.to_thread(dns_query, dns_port, "10.20.0.11", QTYPE.PTR)
    assert rcode == 0 and answers == ["printer-a.campus.local."]


async def test_delayed_ptr_answers_from_send_time_owner(http):
    """Queued old reply keeps the owner at send time; later queries see the new one."""
    client, dns_port, state = http
    await client.put("/admin/ptr/10.20.0.11", json={"domain": "printer-b.campus.local"})
    await client.post("/admin/ptr/10.20.0.11/delay", json={"seconds": 1.0})

    first = asyncio.create_task(
        asyncio.to_thread(dns_query, dns_port, "10.20.0.11", QTYPE.PTR, 5.0)
    )
    await asyncio.sleep(0.35)
    assert state.ptr_queued("10.20.0.11") == 1

    # Ownership changes while the first reply is still queued.
    await client.put("/admin/ptr/10.20.0.11", json={"domain": "printer-a.campus.local"})
    # A different address's PTR and the original A query are not held back.
    await client.put("/admin/ptr/10.20.0.50", json={"domain": "print.campus.local"})
    rcode, answers = await asyncio.to_thread(dns_query, dns_port, "10.20.0.50", QTYPE.PTR)
    assert rcode == 0 and answers == ["print.campus.local."]
    rcode, answers = await asyncio.to_thread(dns_query, dns_port, "printer-a.campus.local", QTYPE.A)
    assert rcode == 0 and set(answers) == {"10.20.0.11", "10.20.0.12"}

    rcode, answers = await first
    assert rcode == 0 and answers == ["printer-b.campus.local."]  # send-time owner

    await client.post("/admin/ptr/10.20.0.11/delay", json={"seconds": 0})
    rcode, answers = await asyncio.to_thread(dns_query, dns_port, "10.20.0.11", QTYPE.PTR)
    assert rcode == 0 and answers == ["printer-a.campus.local."]


async def test_await_queued_confirms_after_queued_replies_drain(http):
    client, dns_port, _state = http
    await client.put("/admin/ptr/10.20.0.11", json={"domain": "printer-b.campus.local"})
    await client.post("/admin/ptr/10.20.0.11/delay", json={"seconds": 0.6})

    first = asyncio.create_task(
        asyncio.to_thread(dns_query, dns_port, "10.20.0.11", QTYPE.PTR, 5.0)
    )
    await asyncio.sleep(0.2)
    resp = await client.put(
        "/admin/ptr/10.20.0.11",
        json={"domain": "printer-a.campus.local", "await_queued": True,
              "await_timeout_seconds": 2.0},
    )
    assert resp.status_code == 200, resp.text

    rcode, answers = await first
    assert rcode == 0 and answers == ["printer-b.campus.local."]  # queued old answer

    await client.post("/admin/ptr/10.20.0.11/delay", json={"seconds": 0})
    rcode, answers = await asyncio.to_thread(dns_query, dns_port, "10.20.0.11", QTYPE.PTR)
    assert rcode == 0 and answers == ["printer-a.campus.local."]


async def test_removing_address_releases_and_restore_needs_redesignation(http):
    client, dns_port, _state = http
    await client.put("/admin/ptr/10.20.0.11", json={"domain": "printer-a.campus.local"})
    resp = await client.put(
        "/admin/domains/printer-a.campus.local", json={"addresses": ["10.20.0.12"], "ttl": 30}
    )
    assert resp.status_code == 200

    rcode, answers = await asyncio.to_thread(dns_query, dns_port, "10.20.0.11", QTYPE.PTR)
    assert rcode == 3 and answers == []

    resp = await client.put(
        "/admin/domains/printer-a.campus.local",
        json={"addresses": ["10.20.0.11", "10.20.0.12"], "ttl": 30},
    )
    assert resp.status_code == 200
    rcode, answers = await asyncio.to_thread(dns_query, dns_port, "10.20.0.11", QTYPE.PTR)
    assert rcode == 3 and answers == []  # restoring the A record must not restore PTR

    await client.put("/admin/ptr/10.20.0.11", json={"domain": "printer-a.campus.local"})
    rcode, answers = await asyncio.to_thread(dns_query, dns_port, "10.20.0.11", QTYPE.PTR)
    assert rcode == 0 and answers == ["printer-a.campus.local."]


async def test_revoking_owner_releases_ptr(http):
    client, dns_port, _state = http
    await client.put("/admin/ptr/10.20.0.11", json={"domain": "printer-b.campus.local"})
    resp = await client.post("/admin/domains/printer-b.campus.local/revoke")
    assert resp.status_code == 200
    rcode, answers = await asyncio.to_thread(dns_query, dns_port, "10.20.0.11", QTYPE.PTR)
    assert rcode == 3 and answers == []


async def test_await_queued_timeout_keeps_previous_owner(http):
    client, dns_port, state = http
    await client.put("/admin/ptr/10.20.0.11", json={"domain": "printer-b.campus.local"})
    await client.post("/admin/ptr/10.20.0.11/delay", json={"seconds": 5.0})
    # Queue one reply (client gives up after 0.3s; the server reply stays queued).
    with pytest.raises(TimeoutError):
        await asyncio.to_thread(dns_query, dns_port, "10.20.0.11", QTYPE.PTR, 0.3)
    assert state.ptr_queued("10.20.0.11") == 1

    resp = await client.put(
        "/admin/ptr/10.20.0.11",
        json={"domain": "printer-a.campus.local", "await_queued": True,
              "await_timeout_seconds": 0.1},
    )
    assert resp.status_code == 409
    assert resp.json()["detail"]["previous_owner"] == "printer-b.campus.local"
    assert state.ptr_queued("10.20.0.11") == 1

    # Previous ownership is intact for queries answered without delay.
    await client.post("/admin/ptr/10.20.0.11/delay", json={"seconds": 0})
    rcode, answers = await asyncio.to_thread(dns_query, dns_port, "10.20.0.11", QTYPE.PTR)
    assert rcode == 0 and answers == ["printer-b.campus.local."]


async def test_await_queued_on_other_address_is_not_blocked(http):
    """Draining one address must not hold back designation of another address."""
    client, dns_port, state = http
    await client.put("/admin/ptr/10.20.0.50", json={"domain": "print.campus.local"})
    await client.post("/admin/ptr/10.20.0.50/delay", json={"seconds": 5.0})
    with pytest.raises(TimeoutError):
        await asyncio.to_thread(dns_query, dns_port, "10.20.0.50", QTYPE.PTR, 0.3)
    assert state.ptr_queued("10.20.0.50") == 1

    await client.put("/admin/ptr/10.20.0.11", json={"domain": "printer-a.campus.local"})
    resp = await client.put(
        "/admin/ptr/10.20.0.11",
        json={"domain": "printer-b.campus.local", "await_queued": True,
              "await_timeout_seconds": 0.2},
    )
    assert resp.status_code == 200, resp.text
    assert state.ptr_queued("10.20.0.11") == 0
    # The other address's queue is untouched.
    assert state.ptr_queued("10.20.0.50") == 1


async def test_invalid_ptr_inputs_return_422(http):
    client, _dns_port, _state = http
    assert (await client.put("/admin/ptr/::1", json={"domain": "printer-a.campus.local"})).status_code == 422
    assert (await client.put("/admin/ptr/not-an-ip", json={"domain": "printer-a.campus.local"})).status_code == 422
    assert (await client.delete("/admin/ptr/::1")).status_code == 422
    assert (await client.post("/admin/ptr/::1/delay", json={"seconds": 1})).status_code == 422
