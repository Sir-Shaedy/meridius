<p align="center">
  <img src="./protector.png" alt="Meridius protector" width="720">
</p>

# Meridius

[![License: MIT](https://img.shields.io/badge/License-MIT-blue)](./LICENSE)

Skills are what matters. Not cheap talk.

Meridius is a white-hat detection and defense trigger for protocols. It watches pending transactions, filters for protocol-specific selectors and addresses, fetches sender bytecode when useful, scores threat candidates, and writes `defense.json` only when the protocol has explicitly authorized that pattern.

Meridius does not hold private keys in the scanner. Detection and execution are split on purpose.

```text
pending transaction
  -> selector/address filter
  -> eth_getCode(tx.from) when sender may be a contract
  -> bytecode scanner
  -> risk assessment
  -> explicit authorization gate
  -> defense.json
  -> bundler / private relay
```

> [!WARNING]
> Meridius is not a magic autopilot. It does not prove exploitability. It produces evidence-backed threat candidates and keeps proven facts separate from hypotheses.

## What It Detects

Meridius uses a chain-aware protocol registry and combination scoring. One random address is not enough. Combinations matter.

Current pattern names:

```text
FLASHLOAN_EXPLOIT_CANDIDATE
MIXER_LAUNDERING_CANDIDATE
ORACLE_MANIPULATION_CANDIDATE
CALL_HEAVY_TOKEN_CONTRACT
CREATE2_DEPLOYMENT_CANDIDATE
SELFDESTRUCT_DETECTED
```

Examples:

```text
flashloan provider + major token + transfer/approve/config selector -> high risk
Tornado Cash + token + transfer -> high risk
DEX router + lending protocol + token -> investigate
3+ external calls + token address -> investigate
CREATE2 opcode -> deterministic deployment candidate
SELFDESTRUCT opcode -> destructive capability
```

> [!CAUTION]
> Registry defaults include Ethereum mainnet and Polygon. Verify addresses before production deployment. Protocol teams can extend or replace registry entries.

## Safe By Default

Fresh configs do not auto-defend.

`meridius init-protocol` creates:

```json
"auto_confirm_patterns": []
```

That means Meridius can alert, but it will not write a defense transaction until a protocol deliberately authorizes a pattern.

> [!IMPORTANT]
> Empty `auto_confirm_patterns` means no automated defense. This is intentional.

## Protocol Config

A protocol lists the addresses it protects and the functions it cares about. Meridius computes selectors.

```json
{
  "name": "Example Protocol",
  "chain_id": 137,
  "monitor": {
    "addresses": [
      "0x0000000000000000000000000000000000000001"
    ],
    "functions": [
      "claimID()",
      "withdraw(uint256)",
      "claim(address,uint256)"
    ]
  },
  "defense": {
    "auto_confirm_patterns": []
  }
}
```

If the signature is unknown but the selector is known, add `monitor.selectors`.

```json
"selectors": ["0xcbdcb9ac"]
```

## Create A Config

```console
PYTHONPATH=src python3 -m meridius.cli init-protocol \
  --name "Example Protocol" \
  --chain-id 137 \
  --address 0x0000000000000000000000000000000000000001 \
  --function 'claimID()' \
  --function 'withdraw(uint256)' \
  --function 'claim(address,uint256)' \
  --out config/protocol.local.json \
  --pretty
```

Validate it:

```console
PYTHONPATH=src python3 -m meridius.cli validate-config \
  --config config/protocol.local.json \
  --pretty
```

Compute selectors directly:

```console
PYTHONPATH=src python3 -m meridius.cli selectors \
  'claimID()' \
  'withdraw(uint256)' \
  'claim(address,uint256)' \
  --pretty
```

## Run The Listener

Use WebSocket mode in production.

```console
PYTHONPATH=src python3 -m meridius.cli listen \
  --config config/protocol.local.json \
  --rpc ws://YOUR_RPC_WS \
  --mode websocket \
  --max-scans-per-block 10 \
  --defense-out defense.json
```

> [!NOTE]
> For contract creation transactions, Meridius scans the deployment input as bytecode. For normal calls into your protocol, calldata is not treated as bytecode. Meridius checks the watched selector/address, then calls `eth_getCode(tx.from, "pending")`. If the sender is a contract, that bytecode is scanned.

Use alert-only mode first:

```console
PYTHONPATH=src python3 -m meridius.cli listen \
  --config config/protocol.local.json \
  --rpc ws://YOUR_RPC_WS \
  --mode websocket \
  --alert-only
```

HTTP polling exists as a fallback:

```console
PYTHONPATH=src python3 -m meridius.cli listen \
  --config config/protocol.local.json \
  --rpc https://YOUR_RPC_HTTP \
  --mode polling \
  --alert-only
```

> [!WARNING]
> HTTP polling needs a node/provider that supports `eth_getBlockByNumber("pending", true)`. Use WebSocket mode for production.

## Defense Execution

Meridius writes `defense.json`. The bundler reads it and submits private defense transactions.

Dry-run first:

```console
./scripts/meridius-bundler.sh --dry-run defense.json
```

Run live:

```console
./scripts/meridius-bundler.sh defense.json
```

The bundler expects Foundry `cast`, `curl`, `jq`, `python3`, `base64`, and a local `.env`.

> [!CAUTION]
> Never commit `.env`. Never paste real private keys into config files. The scanner does not need private keys. The bundler should run only on the protected execution host.

Example `.env` shape:

```text
PROVIDER_URL="https://rpc.flashbots.net"
RELAY_URL="https://relay.flashbots.net"
FLASHBOTS_SIGNATURE_PK="0x31337"
VICTIM_PK="0x1234567890"
GAS_PK="0x9876543210"
```

> [!TIP]
> `FLASHBOTS_SIGNATURE_PK` identifies the bundle sender to Flashbots-style relays. It does not need to be the wallet that holds protocol funds.

## pcaversaccio Compatibility

pcaversaccio's `white-hat-frontrunning` repository provides a proven Flashbots-style white-hat bundle flow. Meridius does not vendor that repository. Meridius ships a compatible wrapper that follows the same execution shape and reads `defense.json`.

Repo: https://github.com/pcaversaccio/white-hat-frontrunning

> [!WARNING]
> pcaversaccio's repository is AGPL-3.0. If you copy or modify that script directly, respect the AGPL-3.0 license terms for that code.

## Proven Versus Hypothesis

Meridius does not fake causal chains.

Bytecode evidence goes into `proven_chain`. Likely context goes into `hypothesis`.

Example: if bytecode contains Balancer Vault, USDT, and a watched claim selector, Meridius can prove those constants exist. It cannot prove execution order without a trace. That sequencing note belongs in `hypothesis`.

## Local Demo

The demo config explicitly authorizes `FLASHLOAN_EXPLOIT_CANDIDATE`.

```console
PYTHONPATH=src python3 -m meridius.cli pipeline \
  --bytecode examples/ink_runtime.hex \
  --config config/protocol-config.ink-demo.json \
  --assessment-out assessment.json \
  --defense-out defense.json \
  --pretty
```

The normal example config is safe by default and will not auto-trigger.

## Docker

Build:

```console
docker build -t meridius .
```

Run selector generation:

```console
docker run --rm meridius selectors 'claimID()' 'withdraw(uint256)'
```

## Tests

```console
python3 -m pytest -q
```

The suite includes an E2E test:

```text
protocol config
  -> fake WebSocket pending tx
  -> eth_getCode(tx.from)
  -> sender bytecode scan
  -> FLASHLOAN_EXPLOIT_CANDIDATE
  -> assessment file
  -> defense.json
```

Current local result: `44 passed`.

## Current Limits

Meridius is fast and modular, but not omniscient.

It cannot see private builder-only attacks that never touch the public/provider mempool. It cannot prove flash-loan causality without bytecode, mempool, transaction trace, or block evidence. It uses heuristic bytecode scanning, not a full symbolic simulator.

The scanner depends on `pycryptodome` for keccak256 hashing. WebSocket mode requires `websockets`. The bundler requires Foundry `cast`, `curl`, `jq`, `python3`, and `base64`.
