from __future__ import annotations

import asyncio
import json
import signal
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib import error, request

from meridius.config import is_address, normalized_protocol_config
from meridius.scanner import BytecodeScanner
from meridius.trigger import trigger_defense


class ChainMismatchError(RuntimeError):
    pass


@dataclass(slots=True)
class ListenerConfig:
    rpc_url: str
    protocol_config: dict[str, Any]
    watch_addresses: set[str] = field(default_factory=set)
    max_scans_per_block: int = 10
    cooldown_seconds: int = 60
    defense_out: str = "defense.json"
    assessment_out: str | None = None
    alert_only_min_score: int = 80
    alert_only: bool = False
    rpc_retry_sleep_seconds: float = 2.0
    seen_cache_size: int = 10000

    def __post_init__(self) -> None:
        if self.max_scans_per_block < 1:
            raise ValueError("max_scans_per_block must be at least 1")
        if self.seen_cache_size < 1:
            raise ValueError("seen_cache_size must be at least 1")
        invalid = [address for address in self.watch_addresses if not is_address(address)]
        if invalid:
            raise ValueError(f"invalid watch address: {invalid[0]}")


class RateLimiter:
    """Small bucket that limits how many expensive scans Meridius runs."""

    def __init__(self, max_scans_per_block: int) -> None:
        self.max_scans_per_block = max_scans_per_block
        self.block_number: int | None = None
        self.count = 0

    def allow(self, block_number: int | None) -> bool:
        if block_number != self.block_number:
            self.block_number = block_number
            self.count = 0
        if self.count >= self.max_scans_per_block:
            return False
        self.count += 1
        return True


class JsonRpcClient:
    """Minimal JSON-RPC client for the slower HTTP polling fallback."""

    def __init__(self, rpc_url: str) -> None:
        self.rpc_url = rpc_url
        self.request_id = 0

    def call(self, method: str, params: list[Any] | None = None) -> Any:
        self.request_id += 1
        payload = json.dumps({"jsonrpc": "2.0", "id": self.request_id, "method": method, "params": params or []}).encode()
        req = request.Request(self.rpc_url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
        with request.urlopen(req, timeout=5) as resp:
            body = json.loads(resp.read())
        if "error" in body:
            raise RuntimeError(body["error"])
        return body.get("result")


class WebSocketRpcClient:
    """Minimal JSON-RPC client for the fast pending-transaction stream."""

    def __init__(self, rpc_url: str) -> None:
        self.rpc_url = rpc_url
        self.request_id = 0

    async def connect(self):
        try:
            import websockets
        except ImportError as exc:
            raise RuntimeError("websockets is required for WebSocket listening") from exc
        return await websockets.connect(self.rpc_url, ping_interval=20, ping_timeout=20)

    def next_payload(self, method: str, params: list[Any] | None = None) -> tuple[int, str]:
        self.request_id += 1
        return self.request_id, json.dumps({"jsonrpc": "2.0", "id": self.request_id, "method": method, "params": params or []})

    async def call(self, ws: Any, method: str, params: list[Any] | None = None) -> Any:
        request_id, payload = self.next_payload(method, params)
        await ws.send(payload)
        while True:
            body = json.loads(await ws.recv())
            if body.get("id") != request_id:
                continue
            if "error" in body:
                raise RuntimeError(body["error"])
            return body.get("result")

    async def subscribe_pending(self, ws: Any) -> str:
        subscription_id = await self.call(ws, "eth_subscribe", ["newPendingTransactions"])
        if not subscription_id:
            raise RuntimeError("eth_subscribe returned no subscription id")
        return subscription_id


class SeenCache:
    """Bounded memory of transaction hashes already handled."""

    def __init__(self, max_size: int) -> None:
        self.max_size = max_size
        self.items: set[str] = set()
        self.order: deque[str] = deque()

    def add(self, item: str) -> bool:
        if item in self.items:
            return False
        self.items.add(item)
        self.order.append(item)
        while len(self.order) > self.max_size:
            oldest = self.order.popleft()
            self.items.discard(oldest)
        return True


class MeridiusListener:
    """Thin listener: filter first, scan bounded candidates, then trigger."""

    def __init__(self, config: ListenerConfig, rpc: JsonRpcClient | None = None) -> None:
        self.config = config
        self.config.protocol_config = normalized_protocol_config(config.protocol_config)
        self.rpc = rpc or JsonRpcClient(config.rpc_url)
        self.scanner = BytecodeScanner()
        self.rate_limiter = RateLimiter(config.max_scans_per_block)
        self.last_trigger_by_match: dict[str, float] = {}
        self._chain_validated = False
        self._stop_requested = False

    def should_scan_transaction(self, tx: dict[str, Any]) -> bool:
        to_address = tx.get("to")
        input_data = tx.get("input") or tx.get("data") or "0x"
        watched_selectors = set(self.config.protocol_config.get("watched_selectors", []))

        # Contract creation input is init code. It is the only tx input we scan as bytecode.
        if to_address is None:
            return len(input_data) > 2

        # Regular calls must hit a watched function selector.
        if input_data[:10].lower() not in watched_selectors:
            return False

        # If addresses are configured, regular calls must also target one of them.
        if self.config.watch_addresses and to_address.lower() not in self.config.watch_addresses:
            return False

        return True

    def process_transaction(self, tx: dict[str, Any], block_number: int | None = None) -> dict[str, Any] | None:
        if not self.should_scan_transaction(tx):
            return None
        if not self.rate_limiter.allow(block_number):
            return {"status": "rate_limited"}

        to_address = tx.get("to")
        input_data = tx.get("input") or tx.get("data") or "0x"
        if to_address is not None:
            # Calldata is not bytecode. Try sender bytecode instead.
            return self.process_protocol_call(tx, block_number)

        assessment = self.scanner.scan(
            input_data,
            None,
            chain_id=int(self.config.protocol_config.get("chain_id", 1)),
            protocol_selectors=set(self.config.protocol_config.get("watched_selectors", [])),
        ).to_dict()
        self._write_assessment(assessment)
        defense = False if self.config.alert_only else self.maybe_trigger(assessment)
        if defense:
            return {"status": "defense_triggered", "assessment": assessment}
        if assessment["risk_score"] >= self.config.alert_only_min_score:
            return {"status": "alert_only", "assessment": assessment}
        return {"status": "scanned", "assessment": assessment}

    def process_protocol_call(self, tx: dict[str, Any], block_number: int | None = None) -> dict[str, Any]:
        """A watched protocol call: fetch sender code, then scan if code exists."""
        sender = (tx.get("from") or "").lower()
        selector = (tx.get("input") or tx.get("data") or "0x")[:10].lower()
        base = {"status": "selector_matched", "tx_from": sender or None, "tx_to": tx.get("to"), "selector": selector}

        if not is_address(sender):
            return {**base, "code_status": "missing_sender"}

        try:
            code = self.rpc.call("eth_getCode", [sender, "pending"])
        except (TimeoutError, OSError, RuntimeError, error.URLError, error.HTTPError) as exc:
            return {**base, "code_status": "fetch_failed", "error": str(exc)}

        return self.process_sender_code(sender, code, block_number, base)

    def process_sender_code(
        self,
        sender: str,
        code: str | bytes | None,
        block_number: int | None,
        base: dict[str, Any],
    ) -> dict[str, Any]:
        """Scan deployed sender code when the sender is a contract."""
        if not code or code in {"0x", "0X"}:
            return {**base, "code_status": "eoa_or_empty"}

        try:
            assessment = self.scanner.scan(
                code,
                sender,
                chain_id=int(self.config.protocol_config.get("chain_id", 1)),
                protocol_selectors=set(self.config.protocol_config.get("watched_selectors", [])),
            ).to_dict()
        except ValueError as exc:
            return {**base, "code_status": "scan_failed", "error": str(exc)}

        self._write_assessment(assessment)
        defense = False if self.config.alert_only else self.maybe_trigger(assessment)
        if defense:
            return {**base, "status": "defense_triggered", "code_status": "scanned", "assessment": assessment}
        if assessment["risk_score"] >= self.config.alert_only_min_score:
            return {**base, "status": "alert_only", "code_status": "scanned", "assessment": assessment}
        return {**base, "status": "sender_code_scanned", "code_status": "scanned", "assessment": assessment}

    def maybe_trigger(self, assessment: dict[str, Any]) -> bool:
        matched = sorted(assessment.get("matches", []))
        if not matched:
            return False
        key = ",".join(matched)
        now = time.time()
        if now - self.last_trigger_by_match.get(key, 0) < self.config.cooldown_seconds:
            return False
        defense = trigger_defense(assessment, self.config.protocol_config, self.config.defense_out)
        if defense is not None:
            self.last_trigger_by_match[key] = now
            return True
        return False

    def listen_polling(self, sleep_seconds: float = 0.2) -> None:
        """HTTP fallback. WebSocket/provider mempool streams are preferred for production."""
        self._install_signal_handlers()
        seen = SeenCache(self.config.seen_cache_size)
        while not self._stop_requested:
            try:
                if not self._chain_validated:
                    self.validate_chain_id()
                    self._chain_validated = True
                block_hex = self.rpc.call("eth_blockNumber")
                block_number = int(block_hex, 16) if block_hex else None
                pending = self.rpc.call("eth_getBlockByNumber", ["pending", True]) or {}
                for tx in pending.get("transactions", []):
                    tx_hash = tx.get("hash")
                    if tx_hash and not seen.add(tx_hash):
                        continue
                    self.process_transaction(tx, block_number)
            except (TimeoutError, OSError, RuntimeError, error.URLError, error.HTTPError) as exc:
                if isinstance(exc, ChainMismatchError):
                    raise
                print(f"Meridius listener RPC error: {exc}. Retrying in {self.config.rpc_retry_sleep_seconds}s...")
                time.sleep(self.config.rpc_retry_sleep_seconds)
                continue
            time.sleep(sleep_seconds)

    async def listen_websocket(self, ws_client: WebSocketRpcClient | None = None) -> None:
        """Fast path: WebSocket pending-tx stream plus bounded scanning."""
        self._install_signal_handlers()
        client = ws_client or WebSocketRpcClient(self.config.rpc_url)
        seen = SeenCache(self.config.seen_cache_size)
        while not self._stop_requested:
            try:
                async with await client.connect() as ws:
                    await self.validate_chain_id_async(client, ws)
                    await client.subscribe_pending(ws)
                    while not self._stop_requested:
                        body = json.loads(await ws.recv())
                        tx_hash = extract_pending_tx_hash(body)
                        if not tx_hash or not seen.add(tx_hash):
                            continue
                        result = await self.handle_pending_tx_hash(tx_hash, client, ws)
                        if result and result["status"] in {"defense_triggered", "alert_only", "rate_limited"}:
                            print(f"Meridius websocket: {result['status']} tx={tx_hash}")
            except (TimeoutError, OSError, RuntimeError, ConnectionError) as exc:
                if isinstance(exc, ChainMismatchError):
                    raise
                print(f"Meridius websocket error: {exc}. Reconnecting in {self.config.rpc_retry_sleep_seconds}s...")
                await asyncio.sleep(self.config.rpc_retry_sleep_seconds)

    async def handle_pending_tx_hash(self, tx_hash: str, client: WebSocketRpcClient, ws: Any) -> dict[str, Any] | None:
        tx = await client.call(ws, "eth_getTransactionByHash", [tx_hash])
        if not tx:
            return None
        block_number = None
        block_hex = tx.get("blockNumber")
        if block_hex:
            block_number = int(block_hex, 16)
        if tx.get("to") is None:
            return self.process_transaction(tx, block_number)
        if not self.should_scan_transaction(tx):
            return None
        if not self.rate_limiter.allow(block_number):
            return {"status": "rate_limited"}

        sender = (tx.get("from") or "").lower()
        selector = (tx.get("input") or tx.get("data") or "0x")[:10].lower()
        base = {"status": "selector_matched", "tx_from": sender or None, "tx_to": tx.get("to"), "selector": selector}
        if not is_address(sender):
            return {**base, "code_status": "missing_sender"}

        try:
            code = await client.call(ws, "eth_getCode", [sender, "pending"])
        except (TimeoutError, OSError, RuntimeError, ConnectionError) as exc:
            return {**base, "code_status": "fetch_failed", "error": str(exc)}
        return self.process_sender_code(sender, code, block_number, base)

    def scan_latest_block_creations(self) -> list[dict[str, Any]]:
        """Fail-safe mined-block sweep for missed public mempool events."""
        self.validate_chain_id()
        block = self.rpc.call("eth_getBlockByNumber", ["latest", True]) or {}
        results = []
        for tx in block.get("transactions", []):
            if tx.get("to") is None:
                result = self.process_transaction(tx, int(block.get("number", "0x0"), 16))
                if result:
                    results.append(result)
        return results

    def _write_assessment(self, assessment: dict[str, Any]) -> None:
        if self.config.assessment_out:
            out = Path(self.config.assessment_out)
            text = json.dumps(assessment, indent=2, sort_keys=True) + "\n"
            out.write_text(text)
            suffix = out.suffix or ".json"
            evidence_dir = out.with_name(f"{out.stem}_events")
            evidence_dir.mkdir(exist_ok=True)
            event_name = f"{int(time.time() * 1000)}_{safe_name(assessment.get('bytecode_hash', 'unknown'))}{suffix}"
            (evidence_dir / event_name).write_text(text)

    def _install_signal_handlers(self) -> None:
        def request_stop(*_: Any) -> None:
            self._stop_requested = True

        try:
            signal.signal(signal.SIGTERM, request_stop)
            signal.signal(signal.SIGINT, request_stop)
        except ValueError:
            # Signal handlers only work in the main thread.
            pass

    def validate_chain_id(self) -> None:
        expected = self.config.protocol_config.get("chain_id")
        if expected is None:
            return
        actual_hex = self.rpc.call("eth_chainId")
        actual = int(actual_hex, 16) if isinstance(actual_hex, str) else int(actual_hex)
        if actual != int(expected):
            raise ChainMismatchError(f"RPC chain_id mismatch: config={expected}, rpc={actual}")

    async def validate_chain_id_async(self, client: WebSocketRpcClient, ws: Any) -> None:
        expected = self.config.protocol_config.get("chain_id")
        if expected is None:
            return
        actual_hex = await client.call(ws, "eth_chainId")
        actual = int(actual_hex, 16) if isinstance(actual_hex, str) else int(actual_hex)
        if actual != int(expected):
            raise ChainMismatchError(f"RPC chain_id mismatch: config={expected}, rpc={actual}")


def extract_pending_tx_hash(message: dict[str, Any]) -> str | None:
    if message.get("method") != "eth_subscription":
        return None
    params = message.get("params") or {}
    result = params.get("result")
    if isinstance(result, str):
        return result
    if isinstance(result, dict):
        return result.get("hash")
    return None


def safe_name(value: str) -> str:
    """Make a short filename-safe fragment from a hash or label."""
    return "".join(ch for ch in value if ch.isalnum())[-24:] or "unknown"


def load_listener_config(
    config_path: str,
    rpc_url: str,
    watch_addresses: str | None,
    max_scans_per_block: int,
    defense_out: str,
    assessment_out: str | None = None,
    alert_only: bool = False,
) -> ListenerConfig:
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"protocol config not found: {config_path}")
    protocol_config = normalized_protocol_config(json.loads(path.read_text()))
    configured = protocol_config.get("watch_addresses", [])
    explicit = [item.strip() for item in (watch_addresses or "").split(",") if item.strip()]
    return ListenerConfig(
        rpc_url=rpc_url,
        protocol_config=protocol_config,
        watch_addresses={item.lower() for item in [*configured, *explicit]},
        max_scans_per_block=max_scans_per_block,
        defense_out=defense_out,
        assessment_out=assessment_out,
        alert_only=alert_only,
    )
