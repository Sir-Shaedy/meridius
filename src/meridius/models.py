from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# ---------------------------------------------------------------------------
# Domain models — the three data shapes that flow through Meridius
# ---------------------------------------------------------------------------
# 1. RiskAssessment  – what the bytecode scanner produces
# 2. DefenseTransaction – one on-chain action the bundler will submit
# 3. DefenseConfig   – the full defense.json payload handed to the bundler
#
# Every model uses `slots=True` so instances stay lean (no __dict__).
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class RiskAssessment:
    """Result of scanning a single blob of EVM bytecode."""

    contract_address: str | None
    bytecode_hash: str  # keccak256 of the runtime bytecode (stripped of metadata)
    risk_score: int  # 0-100; >= 95 triggers PAUSE_PROTOCOL recommendation
    matches: list[str]  # pattern IDs that fired 
    iocs: dict[str, list[str]]  # extracted addresses & selectors

    # ---- auto-defense hints (reserved; not yet wired in) ----
    recommended_action: str  # PAUSE_PROTOCOL | INVESTIGATE | NO_ACTION
    auto_defensible: bool = False
    auto_defense_reason: str | None = None

    # ---- audit trail ----
    proven_chain: list[dict[str, Any]] = field(default_factory=list)  # steps confirmed in bytecode
    hypothesis: list[dict[str, Any]] = field(default_factory=list)  # steps inferred (e.g. flash-loan)

    # ---- metadata ----
    legal_note: str = "Detection only. Defensive action requires protocol-owner authorization."
    schema_version: str = "1.0"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DefenseTransaction:
    """One raw transaction the bundler will sign & submit."""

    to: str  # target contract address
    data: str  # calldata (e.g. pause selector, ERC-20 transfer)
    value: int = 0  # native token amount in wei
    gas_limit: int = 150000
    private_key_env: str = "VICTIM_PK"  # env var holding the signer's private key
    label: str = "defense"  # human-readable tag (pause_protocol, sweep_token, …)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DefenseConfig:
    """The full defense.json artifact written to disk for the bundler."""

    triggered_at: float  # Unix timestamp of trigger
    threat: dict[str, Any]  # embedded RiskAssessment dict
    transactions: list[dict[str, Any]]  # list of DefenseTransaction dicts

    # ---- bundler parameters ----
    outbid_multiplier: float  # gas-price multiplier vs current base fee
    max_blocks: int  # how many future blocks the bundler should retry

    # ---- metadata ----
    legal_note: str
    authorization: str | None = None  # optional EIP-712 / multisig signature
    schema_version: str = "1.0"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
