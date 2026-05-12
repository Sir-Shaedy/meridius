import json
from pathlib import Path

import pytest

from meridius.scanner import BytecodeScanner
from meridius.trigger import encode_transfer, trigger_defense


def test_encode_transfer():
    calldata = encode_transfer("0x000000000000000000000000000000000000dEaD", 1)
    assert calldata.startswith("0xa9059cbb")
    assert len(calldata) == 2 + 8 + 64 + 64


def test_encode_transfer_rejects_negative_amount():
    with pytest.raises(ValueError, match="non-negative"):
        encode_transfer("0x000000000000000000000000000000000000dEaD", -1)


def test_trigger_writes_defense_json(tmp_path):
    assessment = BytecodeScanner().scan(Path("examples/ink_runtime.hex").read_text().strip(), chain_id=137, protocol_selectors={"0xcbdcb9ac"}).to_dict()
    config = json.loads(Path("config/protocol-config.ink-demo.json").read_text())
    out = tmp_path / "defense.json"
    defense = trigger_defense(assessment, config, out)
    assert defense is not None
    payload = json.loads(out.read_text())
    assert payload["threat"]["risk_score"] == 95
    assert payload["transactions"][0]["label"] == "pause_protocol"
    assert payload["transactions"][0]["data"] == "0x8456cb59"
    assert payload["transactions"][1]["label"] == "sweep_token"
    assert "Defensive pause" in payload["legal_note"]
    assert payload["authorization"] == "replace-with-protocol-multisig-signature"


def test_trigger_normalizes_empty_authorization_to_null(tmp_path):
    assessment = BytecodeScanner().scan(Path("examples/ink_runtime.hex").read_text().strip(), chain_id=137, protocol_selectors={"0xcbdcb9ac"}).to_dict()
    config = json.loads(Path("config/protocol-config.ink-demo.json").read_text())
    config["defense"]["authorization"] = ""
    out = tmp_path / "defense.json"
    trigger_defense(assessment, config, out)
    assert json.loads(out.read_text())["authorization"] is None


def test_trigger_uses_configurable_min_score(tmp_path):
    assessment = BytecodeScanner().scan("0x6000").to_dict()
    assessment["risk_score"] = 90
    assessment["matches"] = ["CUSTOM_PATTERN"]
    config = {
        "defense": {
            "min_risk_score": 90,
            "auto_confirm_patterns": ["CUSTOM_PATTERN"],
            "auto_pause": True,
            "controller_address": "0x0000000000000000000000000000000000000001",
            "pause_selector": "0x8456cb59",
        }
    }
    out = tmp_path / "defense.json"
    assert trigger_defense(assessment, config, out) is not None


def test_trigger_handles_null_defense_config(tmp_path):
    assessment = BytecodeScanner().scan(Path("examples/ink_runtime.hex").read_text().strip(), chain_id=137, protocol_selectors={"0xcbdcb9ac"}).to_dict()
    config = json.loads(Path("config/protocol-config.example.json").read_text())
    config["defense"] = None
    out = tmp_path / "defense.json"
    assert trigger_defense(assessment, config, out) is None
    assert not out.exists()


def test_trigger_requires_explicit_pattern_confirmation(tmp_path):
    assessment = BytecodeScanner().scan(Path("examples/ink_runtime.hex").read_text().strip(), chain_id=137, protocol_selectors={"0xcbdcb9ac"}).to_dict()
    config = json.loads(Path("config/protocol-config.example.json").read_text())
    config["defense"]["auto_confirm_patterns"] = []
    out = tmp_path / "defense.json"
    assert trigger_defense(assessment, config, out) is None
    assert not out.exists()


def test_trigger_honors_auto_pause_false(tmp_path):
    assessment = BytecodeScanner().scan(Path("examples/ink_runtime.hex").read_text().strip(), chain_id=137, protocol_selectors={"0xcbdcb9ac"}).to_dict()
    config = json.loads(Path("config/protocol-config.ink-demo.json").read_text())
    config["defense"]["auto_pause"] = False
    config["defense"]["auto_sweep"] = False
    out = tmp_path / "defense.json"
    assert trigger_defense(assessment, config, out) is None
    assert not out.exists()


def test_trigger_requires_sweep_destination_when_sweeping(tmp_path):
    assessment = BytecodeScanner().scan(Path("examples/ink_runtime.hex").read_text().strip(), chain_id=137, protocol_selectors={"0xcbdcb9ac"}).to_dict()
    config = json.loads(Path("config/protocol-config.ink-demo.json").read_text())
    config["defense"]["auto_pause"] = False
    config["defense"]["auto_sweep"] = True
    config["defense"]["sweep_destination"] = ""
    out = tmp_path / "defense.json"
    with pytest.raises(ValueError, match="sweep_destination"):
        trigger_defense(assessment, config, out)
    assert not out.exists()
