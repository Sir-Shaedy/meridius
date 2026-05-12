import json
import asyncio
from pathlib import Path

import pytest

from meridius.listener import (
    ChainMismatchError,
    ListenerConfig,
    MeridiusListener,
    SeenCache,
    extract_pending_tx_hash,
    load_listener_config,
)


def config(auto_confirm: bool = True):
    payload = json.loads(Path("config/protocol-config.ink-demo.json").read_text())
    if not auto_confirm:
        payload["defense"]["auto_confirm_patterns"] = []
    return payload


def ink_tx():
    return {
        "hash": "0x1",
        "to": None,
        "input": Path("examples/ink_runtime.hex").read_text().strip(),
    }


def test_listener_filters_unwatched_transaction(tmp_path):
    listener = MeridiusListener(
        ListenerConfig(
            rpc_url="http://unused",
            protocol_config=config(),
            watch_addresses={"0x0000000000000000000000000000000000000001"},
            defense_out=str(tmp_path / "defense.json"),
        )
    )
    assert listener.process_transaction({"to": "0x0000000000000000000000000000000000000002", "input": "0x12345678"}) is None


def test_listener_uses_function_signatures_as_selectors(tmp_path):
    listener = MeridiusListener(
        ListenerConfig(
            rpc_url="http://unused",
            protocol_config={
                "name": "Example",
                "chain_id": 137,
                "monitor": {
                    "addresses": [],
                    "functions": ["transfer(address,uint256)"],
                },
                "defense": {"auto_confirm_patterns": []},
            },
            defense_out=str(tmp_path / "defense.json"),
        )
    )
    assert listener.should_scan_transaction(
        {"to": "0x0000000000000000000000000000000000000002", "input": "0xa9059cbb" + "00" * 64}
    )


def test_watched_address_still_requires_watched_selector(tmp_path):
    listener = MeridiusListener(
        ListenerConfig(
            rpc_url="http://unused",
            protocol_config=config(),
            watch_addresses={"0x0000000000000000000000000000000000000001"},
            defense_out=str(tmp_path / "defense.json"),
        )
    )
    assert not listener.should_scan_transaction(
        {"to": "0x0000000000000000000000000000000000000001", "input": "0xdeadbeef"}
    )


def test_regular_calldata_is_not_scanned_as_bytecode(tmp_path):
    listener = MeridiusListener(
        ListenerConfig(
            rpc_url="http://unused",
            protocol_config={
                "name": "Example",
                "chain_id": 137,
                "monitor": {"addresses": [], "functions": ["transfer(address,uint256)"]},
            },
            defense_out=str(tmp_path / "defense.json"),
        )
    )
    result = listener.process_transaction(
        {"to": "0x0000000000000000000000000000000000000002", "input": "0xa9059cbb" + "00" * 64}
    )
    assert result == {
        "status": "selector_matched",
        "tx_from": None,
        "tx_to": "0x0000000000000000000000000000000000000002",
        "selector": "0xa9059cbb",
        "code_status": "missing_sender",
    }


class CodeRpc:
    def __init__(self, code="0x", fail=False):
        self.code = code
        self.fail = fail

    def call(self, method, params=None):
        if method == "eth_getCode":
            if self.fail:
                raise RuntimeError("rpc down")
            return self.code
        if method == "eth_chainId":
            return "0x89"
        return None


def test_protocol_call_fetches_sender_code_and_scores(tmp_path):
    defense = tmp_path / "defense.json"
    listener = MeridiusListener(
        ListenerConfig(rpc_url="http://unused", protocol_config=config(), defense_out=str(defense)),
        rpc=CodeRpc(Path("examples/ink_runtime.hex").read_text().strip()),
    )
    result = listener.process_transaction(
        {
            "from": "0x0000000000000000000000000000000000000abc",
            "to": "0x0000000000000000000000000000000000000002",
            "input": "0xcbdcb9ac",
        },
        block_number=1,
    )
    assert result["status"] == "defense_triggered"
    assert result["code_status"] == "scanned"
    assert result["assessment"]["matches"] == ["FLASHLOAN_EXPLOIT_CANDIDATE"]
    assert defense.exists()


def test_protocol_call_handles_eoa_sender(tmp_path):
    listener = MeridiusListener(
        ListenerConfig(rpc_url="http://unused", protocol_config=config(), defense_out=str(tmp_path / "defense.json")),
        rpc=CodeRpc("0x"),
    )
    result = listener.process_transaction(
        {
            "from": "0x0000000000000000000000000000000000000abc",
            "to": "0x0000000000000000000000000000000000000002",
            "input": "0xcbdcb9ac",
        }
    )
    assert result["status"] == "selector_matched"
    assert result["code_status"] == "eoa_or_empty"


def test_protocol_call_survives_code_fetch_failure(tmp_path):
    listener = MeridiusListener(
        ListenerConfig(rpc_url="http://unused", protocol_config=config(), defense_out=str(tmp_path / "defense.json")),
        rpc=CodeRpc(fail=True),
    )
    result = listener.process_transaction(
        {
            "from": "0x0000000000000000000000000000000000000abc",
            "to": "0x0000000000000000000000000000000000000002",
            "input": "0xcbdcb9ac",
        }
    )
    assert result["status"] == "selector_matched"
    assert result["code_status"] == "fetch_failed"


def test_listener_triggers_for_authorized_creation(tmp_path):
    defense = tmp_path / "defense.json"
    listener = MeridiusListener(
        ListenerConfig(rpc_url="http://unused", protocol_config=config(), defense_out=str(defense))
    )
    result = listener.process_transaction(ink_tx(), block_number=1)
    assert result["status"] == "defense_triggered"
    assert defense.exists()


def test_listener_does_not_trigger_without_auto_confirm(tmp_path):
    defense = tmp_path / "defense.json"
    listener = MeridiusListener(
        ListenerConfig(rpc_url="http://unused", protocol_config=config(auto_confirm=False), defense_out=str(defense))
    )
    result = listener.process_transaction(ink_tx(), block_number=1)
    assert result["status"] == "alert_only"
    assert not defense.exists()


def test_listener_rate_limits_per_block(tmp_path):
    listener = MeridiusListener(
        ListenerConfig(rpc_url="http://unused", protocol_config=config(), max_scans_per_block=1, defense_out=str(tmp_path / "defense.json"))
    )
    assert listener.process_transaction(ink_tx(), block_number=7)["status"] == "defense_triggered"
    second = ink_tx()
    second["hash"] = "0x2"
    assert listener.process_transaction(second, block_number=7)["status"] == "rate_limited"


def test_listener_cooldown_prevents_duplicate_defense(tmp_path):
    defense = tmp_path / "defense.json"
    listener = MeridiusListener(
        ListenerConfig(rpc_url="http://unused", protocol_config=config(), cooldown_seconds=999, defense_out=str(defense))
    )
    assert listener.process_transaction(ink_tx(), block_number=1)["status"] == "defense_triggered"
    second = ink_tx()
    second["hash"] = "0x2"
    assert listener.process_transaction(second, block_number=2)["status"] == "alert_only"


def test_listener_rejects_zero_scan_limit():
    with pytest.raises(ValueError, match="max_scans_per_block"):
        ListenerConfig(rpc_url="http://unused", protocol_config=config(), max_scans_per_block=0)


def test_listener_rejects_invalid_watch_address():
    with pytest.raises(ValueError, match="invalid watch address"):
        ListenerConfig(rpc_url="http://unused", protocol_config=config(), watch_addresses={"not-an-address"})


def test_seen_cache_evicts_old_hashes():
    seen = SeenCache(max_size=2)
    assert seen.add("0x1") is True
    assert seen.add("0x2") is True
    assert seen.add("0x1") is False
    assert seen.add("0x3") is True
    assert seen.add("0x1") is True


def test_load_listener_config_missing_path():
    with pytest.raises(FileNotFoundError, match="protocol config not found"):
        load_listener_config("missing.json", "http://unused", None, 10, "defense.json")


class FakeRpc:
    def __init__(self, chain_id: str):
        self.chain_id = chain_id

    def call(self, method, params=None):
        if method == "eth_chainId":
            return self.chain_id
        return None


def test_listener_validates_chain_id():
    listener = MeridiusListener(ListenerConfig(rpc_url="http://unused", protocol_config=config()), rpc=FakeRpc("0x89"))
    listener.validate_chain_id()


def test_listener_rejects_wrong_chain_id():
    listener = MeridiusListener(ListenerConfig(rpc_url="http://unused", protocol_config=config()), rpc=FakeRpc("0x1"))
    with pytest.raises(ChainMismatchError):
        listener.validate_chain_id()


def test_extract_pending_tx_hash_from_subscription():
    assert (
        extract_pending_tx_hash(
            {
                "method": "eth_subscription",
                "params": {"subscription": "0xsub", "result": "0xabc"},
            }
        )
        == "0xabc"
    )
    assert (
        extract_pending_tx_hash(
            {
                "method": "eth_subscription",
                "params": {"subscription": "0xsub", "result": {"hash": "0xdef"}},
            }
        )
        == "0xdef"
    )
    assert extract_pending_tx_hash({"method": "other"}) is None


class FakeWebSocketClient:
    def __init__(self, tx, code="0x"):
        self.tx = tx
        self.code = code

    async def call(self, ws, method, params=None):
        if method == "eth_getTransactionByHash":
            return self.tx
        if method == "eth_getCode":
            return self.code
        if method == "eth_chainId":
            return "0x89"
        return None


def test_websocket_pending_hash_fetches_and_processes_tx(tmp_path):
    defense = tmp_path / "defense.json"
    listener = MeridiusListener(
        ListenerConfig(rpc_url="ws://unused", protocol_config=config(), defense_out=str(defense))
    )
    result = asyncio.run(listener.handle_pending_tx_hash("0xabc", FakeWebSocketClient(ink_tx()), object()))
    assert result["status"] == "defense_triggered"
    assert defense.exists()


def test_websocket_protocol_call_fetches_sender_code(tmp_path):
    defense = tmp_path / "defense.json"
    tx = {
        "from": "0x0000000000000000000000000000000000000abc",
        "to": "0x0000000000000000000000000000000000000002",
        "input": "0xcbdcb9ac",
    }
    listener = MeridiusListener(
        ListenerConfig(rpc_url="ws://unused", protocol_config=config(), defense_out=str(defense))
    )
    result = asyncio.run(listener.handle_pending_tx_hash("0xabc", FakeWebSocketClient(tx, Path("examples/ink_runtime.hex").read_text().strip()), object()))
    assert result["status"] == "defense_triggered"
    assert result["code_status"] == "scanned"
