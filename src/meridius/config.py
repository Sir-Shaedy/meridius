from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

from meridius.crypto import function_selector

# ---------------------------------------------------------------------------
# Protocol configuration — load, validate, normalize
# ---------------------------------------------------------------------------
# A protocol config defines *what* Meridius watches and *how* it defends.
# Files live in config/ (JSON), are validated on load, and then normalized
# so the rest of the codebase can rely on canonical key names.
# ---------------------------------------------------------------------------


def selectors_from_signatures(signatures: list[str]) -> dict[str, str]:
    """Turn Solidity function signatures into 4-byte selectors.

    Returns a dict mapping each original signature string to its hex selector.
    """
    return {signature: function_selector(signature) for signature in signatures}


# ---------------------------------------------------------------------------
# Config generation (meridius init-protocol)
# ---------------------------------------------------------------------------


def build_protocol_config(
    name: str,
    chain_id: int,
    addresses: list[str],
    pause_selector: str,
    function_signatures: list[str],
    out_path: str | Path,
    controller_address: str | None = None,
) -> dict[str, Any]:
    """Write a safe starter config JSON for one protocol.

    All defense actions default to OFF (auto_pause=False, auto_sweep=False).
    The caller must opt in after reviewing the generated file.

    Parameters
    ----------
    controller_address:
        Address that owns the pause mechanism.  Defaults to the first entry
        in *addresses* when not provided explicitly.
    """
    selectors = selectors_from_signatures(function_signatures)
    controller = controller_address or (addresses[0] if addresses else "")
    config = {
        "name": name,
        "chain_id": chain_id,
        "monitor": {
            "addresses": addresses,
            "functions": function_signatures,
        },
        "defense": {
            "auto_pause": False,
            "auto_sweep": False,
            "auto_confirm_patterns": [],
            "controller_address": controller,
            "pause_selector": pause_selector,
            "pause_gas_limit": 150000,
            "sweep_destination": "",
            "sweep_gas_limit": 80000,
            "sweep_token": "",
            "private_key_env": "VICTIM_PK",
            "outbid_multiplier": 1.5,
            "max_blocks": 3,
            "authorization": "",
        },
        "derived": {
            "selectors": selectors,
        },
    }
    Path(out_path).write_text(json.dumps(config, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return config


# ---------------------------------------------------------------------------
# Validation (meridius validate-config)
# ---------------------------------------------------------------------------


def validate_protocol_config(config: dict[str, Any]) -> list[str]:
    """Return a list of human-readable problems.  Empty → config is usable.

    Checks:
    - Required top-level keys exist (name, chain_id, monitor).
    - Every monitor address is a valid 0x-prefixed 20-byte hex string.
    - Every explicit selector is a valid 0x-prefixed 4-byte hex string.
    - defense.auto_confirm_patterns must be a list.
    - defense.pause_selector (if set) must be a valid selector.
    """
    errors: list[str] = []
    required = ["name", "chain_id", "monitor"]
    for key in required:
        if key not in config:
            errors.append(f"missing required field: {key}")
    monitor = config.get("monitor") or {}
    addresses = monitor.get("addresses", config.get("watch_addresses", []))
    functions = monitor.get("functions", config.get("watched_functions", []))
    manual_selectors = monitor.get("selectors", config.get("watched_selectors", []))
    if not isinstance(addresses, list):
        errors.append("monitor.addresses must be a list")
    else:
        for address in addresses:
            if not is_address(address):
                errors.append(f"invalid monitor address: {address}")
    if not isinstance(functions, list):
        errors.append("monitor.functions must be a list")
    if not isinstance(manual_selectors, list):
        errors.append("monitor.selectors must be a list")
    else:
        for selector in manual_selectors:
            if not is_selector(selector):
                errors.append(f"invalid monitor selector: {selector}")
    defense = config.get("defense") or {}
    if not isinstance(defense.get("auto_confirm_patterns", []), list):
        errors.append("defense.auto_confirm_patterns must be a list")
    pause_selector = defense.get("pause_selector", config.get("pause_selector"))
    if pause_selector and not is_selector(pause_selector):
        errors.append("defense.pause_selector must be a 4-byte selector like 0x8456cb59")
    return errors


# ---------------------------------------------------------------------------
# Normalization (run once after load)
# ---------------------------------------------------------------------------


def normalized_protocol_config(config: dict[str, Any]) -> dict[str, Any]:
    """Deep-copy config and add canonical top-level keys.

    The listener relies on these flat keys:
        watch_addresses   -> list of 0x-prefixed addresses
        watched_selectors -> sorted list of 0x-prefixed 4-byte selectors

    The original config object is never mutated (deepcopy used internally).
    """
    monitor = config.get("monitor") or {}
    functions = monitor.get("functions", config.get("watched_functions", []))
    addresses = monitor.get("addresses", config.get("watch_addresses", []))
    manual_selectors = monitor.get("selectors", config.get("watched_selectors", []))
    selectors = selectors_from_signatures(functions)
    out = deepcopy(config)
    out["watch_addresses"] = addresses
    out["watched_selectors"] = sorted(set(manual_selectors + list(selectors.values())))
    out["derived"] = {**config.get("derived", {}), "selectors": selectors}
    return out


# ---------------------------------------------------------------------------
# Primitive type guards
# ---------------------------------------------------------------------------


def is_address(value: str) -> bool:
    """Check whether value looks like a 0x-prefixed 20-byte EVM address."""
    if not isinstance(value, str) or not value.startswith("0x") or len(value) != 42:
        return False
    try:
        int(value[2:], 16)
    except ValueError:
        return False
    return True


def is_selector(value: str) -> bool:
    """Check whether value looks like a 0x-prefixed 4-byte selector."""
    if not isinstance(value, str) or not value.startswith("0x") or len(value) != 10:
        return False
    try:
        int(value[2:], 16)
    except ValueError:
        return False
    return True
