from pathlib import Path

from meridius.scanner import BytecodeScanner


def test_scanner_matches_ink_like_runtime():
    bytecode = Path("examples/ink_runtime.hex").read_text().strip()
    assessment = BytecodeScanner().scan(bytecode, chain_id=137, protocol_selectors={"0xcbdcb9ac"}).to_dict()
    assert assessment["risk_score"] == 95
    assert assessment["recommended_action"] == "PAUSE_PROTOCOL"
    assert "FLASHLOAN_EXPLOIT_CANDIDATE" in assessment["matches"]
    assert "0xba12222222228d8ba445958a75a0704d566bf2c8" in assessment["iocs"]["addresses"]
    assert "0xcbdcb9ac" in assessment["iocs"]["selectors"]
    assert "flashloan_providers" in assessment["iocs"]["categories"]
    assert assessment["proven_chain"]
    assert assessment["hypothesis"]


def test_scanner_does_not_trigger_on_transfer_only():
    assessment = BytecodeScanner().scan("0x7fa9059cbb00000000000000000000000000000000000000000000000000000000f1").to_dict()
    assert assessment["risk_score"] < 95
    assert assessment["recommended_action"] != "PAUSE_PROTOCOL"


def test_oracle_combo_scores_in_investigate_range():
    bytecode = (
        "0x73e592427a0aece92de3edee1f18e0157c05861564"
        "737d2768de32b0b80b7a3454c06bdac94a69ddc7a9"
        "73a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
    )
    assessment = BytecodeScanner().scan(bytecode, chain_id=1).to_dict()
    assert assessment["matches"] == ["ORACLE_MANIPULATION_CANDIDATE"]
    assert 70 <= assessment["risk_score"] <= 85


def test_mixer_combo_scores_high():
    bytecode = (
        "0x7312d66f87a04a9e2207c2854c9e4a9f8f9d4b1b6b"
        "73dac17f958d2ee523a2206206994597c13d831ec7"
        "63a9059cbb"
    )
    assessment = BytecodeScanner().scan(bytecode, chain_id=1).to_dict()
    assert assessment["matches"] == ["MIXER_LAUNDERING_CANDIDATE"]
    assert 80 <= assessment["risk_score"] <= 95


def test_selfdestruct_detected_outside_push_data():
    assessment = BytecodeScanner().scan("0xff").to_dict()
    assert assessment["matches"] == ["SELFDESTRUCT_DETECTED"]
    assert assessment["iocs"]["selfdestruct_pcs"] == ["0"]
    assert assessment["risk_score"] == 70


def test_create2_detected_outside_push_data():
    assessment = BytecodeScanner().scan("0xf5").to_dict()
    assert assessment["matches"] == ["CREATE2_DEPLOYMENT_CANDIDATE"]
    assert assessment["iocs"]["create2_pcs"] == ["0"]
    assert assessment["risk_score"] == 60


def test_opcode_detectors_ignore_push_data():
    assessment = BytecodeScanner().scan("0x60ff60f5").to_dict()
    assert "SELFDESTRUCT_DETECTED" not in assessment["matches"]
    assert "CREATE2_DEPLOYMENT_CANDIDATE" not in assessment["matches"]
    assert assessment["iocs"]["selfdestruct_pcs"] == []
    assert assessment["iocs"]["create2_pcs"] == []
