from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

from meridius.crypto import function_selector
from meridius.models import DefenseConfig, DefenseTransaction

# ---------------------------------------------------------------------------
# Defense trigger — gating logic between threat detection and on-chain action
# ---------------------------------------------------------------------------
# The trigger receives a RiskAssessment dict (from the scanner) and a
# protocol config.  It enforces every guardrail before producing defense.json:
#
#   1. risk_score ≥ min_risk_score (default 95)
#   2. At least one matched pattern is on the allow-list (auto_confirm_patterns)
#   3. At least one action (auto_pause / auto_sweep) is enabled
#   4. Required fields (controller_address, pause_selector, sweep_destination)
#      are present for the enabled actions
#
# Only when all gates pass does the function atomically write defense.json.
# ---------------------------------------------------------------------------

logger = logging.getLogger("meridius.trigger")


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def trigger_defense(
    assessment: dict[str, Any],
    protocol_config: dict[str, Any],
    output_path: str | Path = "defense.json",
) -> DefenseConfig | None:
    """Evaluate assessment against protocol_config and optionally emit defense.json.

    Returns the DefenseConfig if defense was triggered; None otherwise.
    A None return does NOT indicate an error -- it means one of the safety
    gates intentionally blocked the action.
    """
    defense = protocol_config.get("defense") or {}

    # ---- Gate 1: risk score threshold ----
    min_score = int(defense.get("min_risk_score", protocol_config.get("min_risk_score", 95)))
    if assessment["risk_score"] < min_score:
        logger.info("Defense blocked: risk_score %s < %s", assessment["risk_score"], min_score)
        return None

    # ---- Gate 2: pattern allow-list ----
    allowed_patterns = set(defense.get("auto_confirm_patterns", []))
    matched_patterns = set(assessment.get("matches", []))
    if not allowed_patterns.intersection(matched_patterns):
        logger.info("Defense blocked: matched patterns are not auto-confirmed")
        return None

    # ---- Gate 3: at least one action enabled ----
    if not defense.get("auto_pause", False) and not defense.get("auto_sweep", False):
        logger.info("Defense blocked: auto_pause and auto_sweep are both false")
        return None

    # ---- Resolve defense parameters (config-level fallback) ----
    controller_address = defense.get("controller_address") or protocol_config.get("controller_address")
    pause_selector = defense.get("pause_selector") or protocol_config.get("pause_selector")
    transactions: list[dict[str, Any]] = []

    # ---- Build pause transaction ----
    if defense.get("auto_pause", False):
        if not controller_address or not pause_selector:
            raise ValueError("defense controller_address and pause_selector are required when auto_pause is true")
        transactions.append(
            DefenseTransaction(
                to=controller_address,
                data=pause_selector,
                value=0,
                gas_limit=int(defense.get("pause_gas_limit", protocol_config.get("pause_gas_limit", 150000))),
                private_key_env=defense.get("private_key_env", protocol_config.get("private_key_env", "VICTIM_PK")),
                label="pause_protocol",
            ).to_dict()
        )

    # ---- Build sweep transaction ----
    if defense.get("auto_sweep"):
        token = defense.get("sweep_token") or protocol_config.get("treasury_token")
        sweep_destination = defense.get("sweep_destination") or protocol_config.get("sweep_destination")
        if token:
            if not sweep_destination:
                raise ValueError("defense.sweep_destination is required when auto_sweep is true")
            transactions.append(
                DefenseTransaction(
                    to=token,
                    data=encode_transfer(sweep_destination, int(defense.get("sweep_amount", 2 ** 256 - 1))),
                    value=0,
                    gas_limit=int(defense.get("sweep_gas_limit", protocol_config.get("sweep_gas_limit", 80000))),
                    private_key_env=defense.get("private_key_env", protocol_config.get("private_key_env", "VICTIM_PK")),
                    label="sweep_token",
                ).to_dict()
            )

    # ---- Gate 4: at least one transaction built ----
    if not transactions:
        logger.info("Defense blocked: no defense transactions were built")
        return None

    # ---- Assemble and persist ----
    config = DefenseConfig(
        triggered_at=time.time(),
        threat=assessment,
        transactions=transactions,
        outbid_multiplier=float(defense.get("outbid_multiplier", protocol_config.get("outbid_multiplier", 1.5))),
        max_blocks=int(defense.get("max_blocks", protocol_config.get("max_blocks", 3))),
        legal_note="Defensive pause triggered by automated threat detection. Protocol owner authorized.",
        authorization=defense.get("authorization") or protocol_config.get("authorization") or None,
    )
    atomic_write_json(output_path, config.to_dict())
    return config


# ---------------------------------------------------------------------------
# Atomic file write (prevents partial reads by the bundler)
# ---------------------------------------------------------------------------


def atomic_write_json(output_path: str | Path, payload: dict[str, Any]) -> None:
    """Write *payload* to *output_path* atomically via temp-file + rename.

    The bundler watches for defense.json.  An atomic rename ensures it never
    reads a half-written file.
    """
    path = Path(output_path)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


# ---------------------------------------------------------------------------
# ABI encoding helpers
# ---------------------------------------------------------------------------


def encode_transfer(to_address: str, amount: int) -> str:
    """ABI-encode transfer(address,uint256) as a 0x-prefixed hex string.

    Uses max uint256 (2^256 - 1) as default amount for full-balance sweeps.
    """
    if amount < 0:
        raise ValueError("transfer amount must be non-negative")
    address = normalize_address(to_address)
    selector = function_selector("transfer(address,uint256)")
    encoded_address = address[2:].rjust(64, "0")
    encoded_amount = hex(amount)[2:].rjust(64, "0")
    return selector + encoded_address + encoded_amount


def normalize_address(address: str) -> str:
    """Normalize an EVM address to lowercase 0x-prefixed form.

    Raises ValueError if the input doesn't look like a 20-byte address.
    """
    if not address.startswith("0x"):
        raise ValueError("address must start with 0x")
    if len(address) != 42:
        raise ValueError("address must be 20 bytes")
    int(address[2:], 16)  # validates hex
    return address.lower()