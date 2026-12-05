"""Async HTTP client for the authoritative server's admin plane."""

from __future__ import annotations

from typing import Any

import httpx


class AuthAdminClient:
    def __init__(self, base_url: str, timeout: float = 5.0) -> None:
        self.base_url = base_url.rstrip("/")
        self._client = httpx.AsyncClient(base_url=self.base_url, timeout=timeout)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def health(self) -> dict[str, Any]:
        response = await self._client.get("/admin/health")
        response.raise_for_status()
        return response.json()

    async def state(self) -> dict[str, Any]:
        response = await self._client.get("/admin/state")
        response.raise_for_status()
        return response.json()

    async def upsert_domain(
        self,
        name: str,
        addresses: list[str],
        ttl: int,
        delay: float | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"addresses": addresses, "ttl": ttl}
        if delay is not None:
            body["delay"] = delay
        response = await self._client.put(f"/admin/domains/{name}", json=body)
        response.raise_for_status()
        return response.json()

    async def revoke_domain(self, name: str) -> dict[str, Any]:
        response = await self._client.post(f"/admin/domains/{name}/revoke")
        response.raise_for_status()
        return response.json()

    async def set_delay(self, domain: str | None, seconds: float) -> dict[str, Any]:
        response = await self._client.post(
            "/admin/delay", json={"domain": domain, "seconds": seconds}
        )
        response.raise_for_status()
        return response.json()

    async def reset(self) -> dict[str, Any]:
        response = await self._client.post("/admin/reset")
        response.raise_for_status()
        return response.json()

    # ------------------------------------------------------------------- PTR
    async def ptr_state(self) -> dict[str, Any]:
        response = await self._client.get("/admin/ptr")
        response.raise_for_status()
        return response.json()

    async def designate_ptr(
        self,
        address: str,
        domain: str,
        delay: float | None = None,
        await_queued: bool = False,
        await_timeout_seconds: float = 2.0,
    ) -> tuple[dict[str, Any], int]:
        """Select the PTR owner; returns (body, status_code) without raising.

        409 means the selection was rejected (previous owner preserved) or the
        drain wait timed out — both are reportable outcomes, not transport
        failures.
        """
        payload: dict[str, Any] = {
            "domain": domain,
            "await_queued": await_queued,
            "await_timeout_seconds": await_timeout_seconds,
        }
        if delay is not None:
            payload["delay"] = delay
        response = await self._client.put(f"/admin/ptr/{address}", json=payload)
        body: Any
        try:
            body = response.json()
        except Exception:
            body = {"detail": response.text[:300]}
        return body, response.status_code

    async def release_ptr(self, address: str) -> tuple[dict[str, Any], int]:
        response = await self._client.delete(f"/admin/ptr/{address}")
        try:
            body = response.json()
        except Exception:
            body = {"detail": response.text[:300]}
        return body, response.status_code

    async def set_ptr_delay(self, address: str, seconds: float) -> dict[str, Any]:
        response = await self._client.post(
            f"/admin/ptr/{address}/delay", json={"seconds": seconds}
        )
        response.raise_for_status()
        return response.json()
