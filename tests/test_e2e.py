import asyncio
import json
from pathlib import Path

from meridius.listener import MeridiusListener, load_listener_config


class E2EWebSocketClient:
    """Fake provider: pending tx first, sender bytecode second."""

    def __init__(self, tx: dict, code: str) -> None:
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


def test_e2e_protocol_call_to_defense_json(tmp_path):
    """Full Meridius path: config -> mempool tx -> code scan -> defense file."""

    protocol_config = {
        "name": "E2E Protocol",
        "chain_id": 137,
        "monitor": {
            "addresses": ["0x0000000000000000000000000000000000000002"],
            "functions": ["transfer(address,uint256)"],
            "selectors": ["0xcbdcb9ac"],
        },
        "defense": {
            "auto_pause": True,
            "auto_sweep": True,
            "auto_confirm_patterns": ["FLASHLOAN_EXPLOIT_CANDIDATE"],
            "controller_address": "0x0000000000000000000000000000000000000001",
            "pause_selector": "0x8456cb59",
            "pause_gas_limit": 150000,
            "sweep_destination": "0x000000000000000000000000000000000000dEaD",
            "sweep_gas_limit": 80000,
            "sweep_token": "0xc2132d05d31c914a87c6611c10748aeb04b58e8f",
            "private_key_env": "VICTIM_PK",
            "outbid_multiplier": 1.5,
            "max_blocks": 3,
            "authorization": "test-authorization",
        },
    }
    config_path = tmp_path / "protocol.json"
    assessment_path = tmp_path / "assessment.json"
    defense_path = tmp_path / "defense.json"
    config_path.write_text(json.dumps(protocol_config), encoding="utf-8")

    listener_config = load_listener_config(
        str(config_path),
        "ws://unused",
        None,
        10,
        str(defense_path),
        str(assessment_path),
    )
    listener = MeridiusListener(listener_config)

    pending_tx = {
        "hash": "0xabc",
        "from": "0x0000000000000000000000000000000000000abc",
        "to": "0x0000000000000000000000000000000000000002",
        "input": "0xcbdcb9ac",
    }
    sender_code = Path("examples/ink_runtime.hex").read_text().strip()

    result = asyncio.run(
        listener.handle_pending_tx_hash(
            "0xabc",
            E2EWebSocketClient(pending_tx, sender_code),
            object(),
        )
    )

    assert result["status"] == "defense_triggered"
    assert result["code_status"] == "scanned"
    assert result["selector"] == "0xcbdcb9ac"

    assessment = json.loads(assessment_path.read_text())
    assert assessment["risk_score"] == 95
    assert assessment["recommended_action"] == "PAUSE_PROTOCOL"
    assert assessment["matches"] == ["FLASHLOAN_EXPLOIT_CANDIDATE"]
    assert "flashloan_providers" in assessment["iocs"]["categories"]
    assert "major_tokens" in assessment["iocs"]["categories"]
    assert assessment["proven_chain"]
    assert (tmp_path / "assessment_events").exists()

    defense = json.loads(defense_path.read_text())
    assert defense["authorization"] == "test-authorization"
    assert defense["max_blocks"] == 3
    assert defense["outbid_multiplier"] == 1.5
    assert defense["threat"]["matches"] == ["FLASHLOAN_EXPLOIT_CANDIDATE"]
    assert [tx["label"] for tx in defense["transactions"]] == ["pause_protocol", "sweep_token"]
    assert defense["transactions"][0]["to"] == "0x0000000000000000000000000000000000000001"
    assert defense["transactions"][0]["data"] == "0x8456cb59"
