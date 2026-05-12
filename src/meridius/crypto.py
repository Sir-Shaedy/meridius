from __future__ import annotations

from Crypto.Hash import keccak

# ---------------------------------------------------------------------------
# Hashing utilities
# ---------------------------------------------------------------------------
# Meridius uses keccak256 throughout: bytecode hashing for IOC fingerprints,
# function-selector derivation from Solidity signatures, and general integrity
# checks.  Everything flows through the two primitives below.
# ---------------------------------------------------------------------------


def keccak256(data: bytes) -> bytes:
    """Raw keccak256 digest of arbitrary bytes."""
    digest = keccak.new(digest_bits=256)
    digest.update(data)
    return digest.digest()


def keccak256_hex(data: bytes) -> str:
    """keccak256 digest returned as a 0x-prefixed hex string."""
    return "0x" + keccak256(data).hex()


# ---------------------------------------------------------------------------
# EVM ABI helpers
# ---------------------------------------------------------------------------


def function_selector(signature: str) -> str:
    """Return the 4-byte (8 hex char) Solidity function selector.

    Example:
        function_selector("transfer(address,uint256)")  -> "0xa9059cbb"
    """
    return "0x" + keccak256(signature.encode("ascii"))[:4].hex()
