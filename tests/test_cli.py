import json
from pathlib import Path

from meridius.cli import main


def test_pipeline_writes_assessment_and_defense(tmp_path):
    assessment = tmp_path / "assessment.json"
    defense = tmp_path / "defense.json"
    assert main(
        [
            "pipeline",
            "--bytecode",
            "examples/ink_runtime.hex",
            "--config",
            "config/protocol-config.ink-demo.json",
            "--contract-address",
            "0x000000000000000000000000000000000000bEEF",
            "--assessment-out",
            str(assessment),
            "--defense-out",
            str(defense),
        ]
    ) == 0
    assessment_json = json.loads(assessment.read_text())
    assert assessment_json["risk_score"] == 95
    assert assessment_json["contract_address"] == "0x000000000000000000000000000000000000bEEF"
    assert json.loads(defense.read_text())["transactions"]


def test_scan_bytecode_prints_json(capsys):
    assert main(["scan-bytecode", "--file", "examples/ink_runtime.hex", "--pretty"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["matches"] == []


def test_selectors_command(capsys):
    assert main(["selectors", "claimID()", "withdraw(uint256)", "claim(address,uint256)", "--pretty"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["claimID()"].startswith("0x")
    assert len(payload["withdraw(uint256)"]) == 10


def test_init_protocol_writes_safe_default_config(tmp_path):
    out = tmp_path / "protocol.json"
    assert main(
        [
            "init-protocol",
            "--name",
            "Example Protocol",
            "--chain-id",
            "137",
            "--address",
            "0x0000000000000000000000000000000000000001",
            "--address",
            "0x0000000000000000000000000000000000000002",
            "--controller",
            "0x00000000000000000000000000000000000000c0",
            "--function",
            "claimID()",
            "--function",
            "withdraw(uint256)",
            "--function",
            "claim(address,uint256)",
            "--out",
            str(out),
        ]
    ) == 0
    payload = json.loads(out.read_text())
    assert payload["monitor"]["addresses"] == [
        "0x0000000000000000000000000000000000000001",
        "0x0000000000000000000000000000000000000002",
    ]
    assert payload["derived"]["selectors"]["claimID()"].startswith("0x")
    assert payload["defense"]["controller_address"] == "0x00000000000000000000000000000000000000c0"
    assert payload["defense"]["auto_confirm_patterns"] == []


def test_validate_config(capsys):
    assert main(["validate-config", "--config", "config/protocol-config.example.json", "--pretty"]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True


def test_pipeline_alert_only_does_not_write_defense(tmp_path):
    assessment = tmp_path / "assessment.json"
    defense = tmp_path / "defense.json"
    assert main(
        [
            "pipeline",
            "--bytecode",
            "examples/ink_runtime.hex",
            "--config",
            "config/protocol-config.ink-demo.json",
            "--assessment-out",
            str(assessment),
            "--defense-out",
            str(defense),
            "--alert-only",
        ]
    ) == 0
    assert assessment.exists()
    assert not defense.exists()
