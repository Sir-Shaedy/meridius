from __future__ import annotations

from typing import Any


# ---------------------------------------------------------------------------
# Chain-aware protocol registry
# ---------------------------------------------------------------------------
# These are default public addresses used for category matching.
# Protocol teams should verify addresses and can pass custom registry data.
# ---------------------------------------------------------------------------

# Verify addresses before production deployment. These are public defaults.
DEFAULT_REGISTRY: dict[int, dict[str, set[str]]] = {
    1: {
        "flashloan_providers": {
            "0x7d2768de32b0b80b7a3454c06bdac94a69ddc7a9",  # Aave V2
            "0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2",  # Aave V3
            "0xba12222222228d8ba445958a75a0704d566bf2c8",  # Balancer V2
            "0x1e0447b19bb6ecfdae1e4ae1694b0c3659614e4e",  # dYdX Solo
            "0x60744434d6339a6b27d73d9eda62b6f66a0a04fa",  # Maker DssFlash
            "0xbbbbbbbbbb9cc5e90e3b3af64bdaf62c37eeffcb",  # Morpho Blue
        },
        "major_tokens": {
            "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",  # USDC
            "0xdac17f958d2ee523a2206206994597c13d831ec7",  # USDT
            "0x6b175474e89094c44da98b954eedeac495271d0f",  # DAI
            "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",  # WETH
        },
        "dex_routers": {
            "0xe592427a0aece92de3edee1f18e0157c05861564",  # Uniswap V3
            "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45",  # Uniswap V3 Router2
            "0x7a250d5630b4cf539739df2c5dacb4c659f2488d",  # Uniswap V2
        },
        "mixers": {
            "0x12d66f87a04a9e2207c2854c9e4a9f8f9d4b1b6b",  # Tornado 0.1 ETH
            "0x47ce0c6ed5b0ce3d3a51fd1d7ea91f53c59d0e5a",  # Tornado 1 ETH
            "0x910cbd523d972eb0a6f4cae4618ad62622b39dbf",  # Tornado 10 ETH
            "0xa160cdab225685da1d56aa342ad8841c3b53f291",  # Tornado 100 ETH
        },
        "lending_protocols": {
            "0x7d2768de32b0b80b7a3454c06bdac94a69ddc7a9",  # Aave V2
            "0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2",  # Aave V3
            "0x3d9819210a31b4961b30ef54be2aed79b9c9cd3b",  # Compound
        },
    },
    137: {
        "flashloan_providers": {
            "0x794a61358d6845594f94dc1db02a252b5b4814ad",  # Aave V3
            "0xba12222222228d8ba445958a75a0704d566bf2c8",  # Balancer V2
        },
        "major_tokens": {
            "0x2791bca1f2de4661ed88a30c99a7a9449aa84174",  # USDC.e
            "0xc2132d05d31c914a87c6611c10748aeb04b58e8f",  # USDT
            "0x8f3cf7ad23cd3cadbd9735aff958023239c6a063",  # DAI
            "0x7ceb23fd6bc0add59e62ac25578270cff1b9f619",  # WETH
        },
        "dex_routers": {
            "0xe592427a0aece92de3edee1f18e0157c05861564",  # Uniswap V3
        },
        "mixers": set(),
        "lending_protocols": {
            "0x794a61358d6845594f94dc1db02a252b5b4814ad",  # Aave V3
        },
    },
}


class ProtocolRegistry:
    """Chain-aware address book for protocol categories."""

    def __init__(self, custom: dict[int, dict[str, Any]] | None = None) -> None:
        # Copy defaults so custom registries cannot mutate global data.
        self._data = {chain: {key: set(values) for key, values in cats.items()} for chain, cats in DEFAULT_REGISTRY.items()}
        if custom:
            for chain_id, categories in custom.items():
                chain = self._data.setdefault(chain_id, {})
                for category, values in categories.items():
                    # Lowercase all addresses once. Matching stays cheap.
                    chain[category] = {str(value).lower() for value in values}

    def for_chain(self, chain_id: int) -> dict[str, set[str]]:
        """Return all categories for one chain."""
        raw = self._data.get(chain_id, {})
        return {
            "flashloan_providers": set(raw.get("flashloan_providers", set())),
            "major_tokens": set(raw.get("major_tokens", set())),
            "dex_routers": set(raw.get("dex_routers", set())),
            "mixers": set(raw.get("mixers", set())),
            "lending_protocols": set(raw.get("lending_protocols", set())),
        }

    def all_known_addresses(self, chain_id: int) -> set[str]:
        """Return every registered address for one chain."""
        cats = self.for_chain(chain_id)
        return set().union(*cats.values()) if cats else set()
