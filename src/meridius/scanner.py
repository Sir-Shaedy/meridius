from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from meridius.crypto import keccak256_hex
from meridius.models import RiskAssessment
from meridius.registry import ProtocolRegistry


HEX_RE = re.compile(r"^[0-9a-fA-F]*$")
MAX_BYTECODE_SIZE = 4 * 1024 * 1024
CBOR_MARKERS = ("a2646970667358", "a265627a7a7231", "a165627a7a7230")

ERC20_TRANSFER_SELECTOR = "0xa9059cbb"
ERC20_TRANSFER_FROM_SELECTOR = "0x23b872dd"
ERC20_APPROVE_SELECTOR = "0x095ea7b3"
FLASH_LOAN_SELECTORS = {
    "0x6b07c94f",  # Aave flashLoan
    "0x42b0b77c",  # Aave flashLoanSimple
    "0x5f83457f",  # Balancer flashLoan
    "0xee8d927e",  # Uniswap V3 flash
}
CALL_OPCODES = {0xF1, 0xF2, 0xF4, 0xFA}
CREATE2_OPCODE = 0xF5
SELFDESTRUCT_OPCODE = 0xFF

# ---------------------------------------------------------------------------
# Scanner errors and bytecode cleanup
# ---------------------------------------------------------------------------


class BytecodeError(ValueError):
    """Raised when input is not valid EVM bytecode hex."""


def normalize_bytecode(bytecode: str | bytes) -> bytes:
    """Validate hex input and return bytes."""
    if isinstance(bytecode, bytes):
        if len(bytecode) > MAX_BYTECODE_SIZE:
            raise BytecodeError(f"bytecode too large ({len(bytecode)} bytes; max {MAX_BYTECODE_SIZE})")
        return bytecode
    text = bytecode.strip()
    if text.startswith("0x"):
        text = text[2:]
    if len(text) // 2 > MAX_BYTECODE_SIZE:
        raise BytecodeError(f"bytecode too large (~{len(text) // 2} bytes; max {MAX_BYTECODE_SIZE})")
    if len(text) % 2:
        raise BytecodeError("bytecode hex must have an even number of characters")
    if not HEX_RE.match(text):
        raise BytecodeError("bytecode contains non-hex characters")
    return bytes.fromhex(text)


def strip_metadata(bytecode: bytes) -> bytes:
    """Drop common Solidity metadata so metadata bytes do not look like IOCs."""
    text = bytecode.hex()
    positions = [text.find(marker) for marker in CBOR_MARKERS if text.find(marker) >= 0]
    if not positions:
        return bytecode
    end = min(positions)
    end -= end % 2
    return bytes.fromhex(text[:end])


class BytecodeScanner:
    """Heuristic scanner that scores combinations, not one hardcoded attack."""

    def __init__(self, registry: ProtocolRegistry | None = None) -> None:
        self.registry = registry or ProtocolRegistry()

    def scan(
        self,
        bytecode: str | bytes,
        contract_address: str | None = None,
        chain_id: int = 1,
        protocol_selectors: set[str] | None = None,
    ) -> RiskAssessment:
        """Scan bytecode for protocol-category combinations."""
        raw = normalize_bytecode(bytecode)
        runtime = strip_metadata(raw)

        # ---- raw evidence from bytecode ----
        constants = self.extract_constants(runtime)
        calls = self.extract_calls(runtime)
        create2_pcs = self.extract_opcode_pcs(runtime, CREATE2_OPCODE)
        selfdestruct_pcs = self.extract_opcode_pcs(runtime, SELFDESTRUCT_OPCODE)

        selectors = set(constants["selectors"])
        addresses = set(constants["addresses"])
        configured_selectors = {selector.lower() for selector in (protocol_selectors or set())}

        cats = self.registry.for_chain(chain_id)
        found = {category: addresses.intersection(values) for category, values in cats.items()}

        # ---- pattern matches ----
        matches: list[str] = []
        proven_chain: list[dict[str, Any]] = []
        hypothesis: list[dict[str, Any]] = []
        movement_selectors = {ERC20_TRANSFER_SELECTOR, ERC20_TRANSFER_FROM_SELECTOR, ERC20_APPROVE_SELECTOR} | configured_selectors

        # Flashloan provider + token + movement selector.
        if found["flashloan_providers"] and found["major_tokens"] and selectors.intersection(movement_selectors):
            matches.append("FLASHLOAN_EXPLOIT_CANDIDATE")
            proven_chain.extend([
                {
                    "step": 1,
                    "action": "flashloan_source",
                    "addresses": sorted(found["flashloan_providers"]),
                    "evidence": "flashloan provider address embedded in bytecode",
                },
                {
                    "step": 2,
                    "action": "token_target",
                    "addresses": sorted(found["major_tokens"]),
                    "evidence": "major token address embedded in bytecode",
                },
                {
                    "step": 3,
                    "action": "movement_selector",
                    "selectors": sorted(selectors.intersection(movement_selectors)),
                    "evidence": "ERC20 or protocol-watched selector embedded in bytecode",
                },
            ])
            hypothesis.append({
                "step": 0,
                "action": "flash_loan_sequence",
                "note": "Ordering is not proven by bytecode alone. Confirm with mempool transaction or trace.",
            })

        # Mixer + token + transfer selector.
        if found["mixers"] and found["major_tokens"] and selectors.intersection({ERC20_TRANSFER_SELECTOR, ERC20_TRANSFER_FROM_SELECTOR}):
            matches.append("MIXER_LAUNDERING_CANDIDATE")
            proven_chain.extend([
                {"step": 1, "action": "mixer_interaction", "addresses": sorted(found["mixers"]), "evidence": "mixer address embedded in bytecode"},
                {"step": 2, "action": "token_movement", "addresses": sorted(found["major_tokens"]), "evidence": "token address and transfer selector embedded in bytecode"},
            ])

        # DEX + lending + token in the same bytecode.
        if found["dex_routers"] and found["lending_protocols"] and found["major_tokens"]:
            matches.append("ORACLE_MANIPULATION_CANDIDATE")
            proven_chain.extend([
                {"step": 1, "action": "dex_interaction", "addresses": sorted(found["dex_routers"]), "evidence": "DEX router address embedded in bytecode"},
                {"step": 2, "action": "lending_interaction", "addresses": sorted(found["lending_protocols"]), "evidence": "lending protocol address embedded in bytecode"},
            ])

        # Many external calls around token addresses.
        if len(calls) >= 3 and found["major_tokens"]:
            matches.append("CALL_HEAVY_TOKEN_CONTRACT")
            proven_chain.append({
                "step": 1,
                "action": "multiple_external_calls",
                "call_count": len(calls),
                "evidence": f"{len(calls)} external calls in bytecode",
            })

        # Deterministic deployment capability.
        if create2_pcs:
            matches.append("CREATE2_DEPLOYMENT_CANDIDATE")
            proven_chain.append({
                "step": 1,
                "action": "create2_detected",
                "pcs": [str(pc) for pc in create2_pcs],
                "evidence": "CREATE2 opcode present outside PUSH data",
            })
            hypothesis.append({
                "step": 0,
                "action": "deterministic_deployment",
                "note": "CREATE2 proves deterministic deployment ability, not malicious use by itself.",
            })

        # Destructive opcode capability.
        if selfdestruct_pcs:
            matches.append("SELFDESTRUCT_DETECTED")
            proven_chain.append({
                "step": 1,
                "action": "selfdestruct_detected",
                "pcs": [str(pc) for pc in selfdestruct_pcs],
                "evidence": "SELFDESTRUCT opcode present outside PUSH data",
            })

        # ---- final assessment ----
        risk_score = self._score(found, selectors, calls, matches, configured_selectors)
        return RiskAssessment(
            contract_address=contract_address,
            bytecode_hash="keccak256:" + keccak256_hex(runtime)[2:],
            risk_score=risk_score,
            matches=matches,
            iocs={
                "addresses": sorted(addresses),
                "selectors": sorted(selectors),
                "call_pcs": [str(pc) for pc in calls],
                "create2_pcs": [str(pc) for pc in create2_pcs],
                "selfdestruct_pcs": [str(pc) for pc in selfdestruct_pcs],
                "categories": {key: sorted(value) for key, value in found.items() if value},
            },
            recommended_action="PAUSE_PROTOCOL" if risk_score >= 95 else "INVESTIGATE" if risk_score >= 80 else "NO_ACTION",
            auto_defensible=bool(matches),
            auto_defense_reason=", ".join(matches) if matches else None,
            proven_chain=proven_chain,
            hypothesis=hypothesis,
        )

    def extract_constants(self, bytecode: bytes) -> dict[str, list[str]]:
        """Walk PUSH data and extract selectors and likely addresses."""
        constants: dict[str, set[str]] = defaultdict(set)
        pc = 0
        while pc < len(bytecode):
            op = bytecode[pc]
            if op == 0x5F:
                pc += 1
                continue
            if 0x60 <= op <= 0x7F:
                size = op - 0x5F
                data = bytecode[pc + 1 : pc + 1 + size]
                if len(data) < size:
                    break
                if size == 4:
                    constants["selectors"].add("0x" + data.hex())
                elif size == 20:
                    address = "0x" + data.hex()
                    if self.is_probable_address(address):
                        constants["addresses"].add(address)
                elif size == 32:
                    word = data.hex()
                    if word[:8] != "00000000" and word[8:] == "0" * 56:
                        constants["selectors"].add("0x" + word[:8])
                    if word[:24] == "0" * 24:
                        address = "0x" + word[24:]
                        if self.is_probable_address(address):
                            constants["addresses"].add(address)
                pc += 1 + size
                continue
            pc += 1
        return {"addresses": sorted(constants["addresses"]), "selectors": sorted(constants["selectors"])}

    def extract_calls(self, bytecode: bytes) -> list[int]:
        """Return locations of CALL-like opcodes."""
        return [pc for pc, op in self.iter_code_ops(bytecode) if op in CALL_OPCODES]

    def extract_opcode_pcs(self, bytecode: bytes, opcode: int) -> list[int]:
        """Return opcode locations while ignoring bytes inside PUSH data."""
        return [pc for pc, op in self.iter_code_ops(bytecode) if op == opcode]

    def iter_code_ops(self, bytecode: bytes):
        """Yield real opcode bytes and skip PUSH immediates."""
        pc = 0
        while pc < len(bytecode):
            op = bytecode[pc]
            yield pc, op
            if 0x60 <= op <= 0x7F:
                pc += 1 + (op - 0x5F)
            else:
                pc += 1

    def is_probable_address(self, address: str) -> bool:
        """Filter zero, max, and precompile-like low addresses."""
        if address in {"0x" + "0" * 40, "0x" + "f" * 40}:
            return False
        return int(address, 16) > 1024

    def _score(
        self,
        found: dict[str, set[str]],
        selectors: set[str],
        calls: list[int],
        matches: list[str],
        configured_selectors: set[str],
    ) -> int:
        """Score by category combinations; one address alone is not enough."""
        if "MIXER_LAUNDERING_CANDIDATE" in matches:
            return 95 if "FLASHLOAN_EXPLOIT_CANDIDATE" in matches else 85
        if "FLASHLOAN_EXPLOIT_CANDIDATE" in matches:
            boost = 5 if selectors.intersection(FLASH_LOAN_SELECTORS | configured_selectors) else 0
            return min(95, 90 + boost)
        if "ORACLE_MANIPULATION_CANDIDATE" in matches:
            return 85 if len(calls) >= 2 else 75
        if "SELFDESTRUCT_DETECTED" in matches:
            return 80 if found["major_tokens"] or found["flashloan_providers"] else 70
        if "CREATE2_DEPLOYMENT_CANDIDATE" in matches:
            return 75 if found["major_tokens"] or found["flashloan_providers"] else 60
        if "CALL_HEAVY_TOKEN_CONTRACT" in matches:
            return 75 if len(calls) >= 5 else 65

        score = 0
        if found["flashloan_providers"]:
            score += 20
        if found["major_tokens"]:
            score += 10
        if found["dex_routers"]:
            score += 10
        if found["lending_protocols"]:
            score += 15
        if selectors.intersection({ERC20_TRANSFER_SELECTOR, ERC20_TRANSFER_FROM_SELECTOR, ERC20_APPROVE_SELECTOR}):
            score += 15
        if calls:
            score += 5
        return min(score, 59)
