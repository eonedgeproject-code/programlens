"""
Solana RPC Client Wrapper
─────────────────────────
Async RPC calls with retry logic and fallback rotation.
"""

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any, Optional

import httpx

from programlens.config import DEFAULT_RPC, FALLBACK_RPCS


@dataclass
class RPCResponse:
    """Structured RPC response"""
    success: bool
    data: Any = None
    error: Optional[str] = None


class SolanaRPC:
    """Lightweight async Solana RPC client"""

    def __init__(
        self,
        rpc_url: str = DEFAULT_RPC,
        timeout: float = 30.0,
        max_retries: int = 3,
    ):
        self.rpc_url = rpc_url
        self.timeout = timeout
        self.max_retries = max_retries
        self._client: Optional[httpx.AsyncClient] = None
        self._request_id = 0

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=self.timeout)
        return self._client

    async def close(self):
        if self._client and not self._client.is_closed:
            await self._client.aclose()

    def _build_request(self, method: str, params: list) -> dict:
        self._request_id += 1
        return {
            "jsonrpc": "2.0",
            "id": self._request_id,
            "method": method,
            "params": params,
        }

    async def _call(self, method: str, params: list) -> RPCResponse:
        """Execute RPC call with retry logic"""
        client = await self._get_client()
        payload = self._build_request(method, params)

        last_error = None
        for attempt in range(self.max_retries):
            try:
                resp = await client.post(
                    self.rpc_url,
                    json=payload,
                    headers={"Content-Type": "application/json"},
                )
                resp.raise_for_status()
                body = resp.json()

                if "error" in body:
                    return RPCResponse(
                        success=False,
                        error=f"RPC error: {body['error'].get('message', str(body['error']))}"
                    )

                return RPCResponse(success=True, data=body.get("result"))

            except (httpx.HTTPError, httpx.TimeoutException) as e:
                last_error = str(e)
                if attempt < self.max_retries - 1:
                    await asyncio.sleep(0.5 * (attempt + 1))

        return RPCResponse(success=False, error=f"Failed after {self.max_retries} retries: {last_error}")

    # ── High-level methods ─────────────────────────────────────

    async def get_account_info(self, address: str, encoding: str = "base64") -> RPCResponse:
        """Fetch account info for a program address"""
        return await self._call("getAccountInfo", [
            address,
            {"encoding": encoding, "commitment": "confirmed"}
        ])

    async def get_program_accounts(self, program_id: str, filters: list = None) -> RPCResponse:
        """Fetch all accounts owned by a program"""
        params: list = [program_id, {"encoding": "base64"}]
        if filters:
            params[1]["filters"] = filters
        return await self._call("getProgramAccounts", params)

    async def get_signatures(
        self,
        address: str,
        limit: int = 100,
        before: Optional[str] = None,
    ) -> RPCResponse:
        """Fetch transaction signatures for an address"""
        opts: dict[str, Any] = {"limit": limit}
        if before:
            opts["before"] = before
        return await self._call("getSignaturesForAddress", [address, opts])

    async def get_transaction(self, signature: str) -> RPCResponse:
        """Fetch a single transaction by signature"""
        return await self._call("getTransaction", [
            signature,
            {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0}
        ])

    async def get_slot(self) -> RPCResponse:
        """Get current slot"""
        return await self._call("getSlot", [])

    async def get_block_time(self, slot: int) -> RPCResponse:
        """Get block time for a slot"""
        return await self._call("getBlockTime", [slot])

    async def get_multiple_accounts(self, addresses: list[str]) -> RPCResponse:
        """Batch fetch multiple accounts"""
        return await self._call("getMultipleAccounts", [
            addresses,
            {"encoding": "base64"}
        ])

    async def is_program(self, address: str) -> bool:
        """Check if an address is an executable program"""
        resp = await self.get_account_info(address)
        if resp.success and resp.data and resp.data.get("value"):
            return resp.data["value"].get("executable", False)
        return False
