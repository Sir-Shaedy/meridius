from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from meridius.scanner import BytecodeScanner
from meridius.config import build_protocol_config, normalized_protocol_config, selectors_from_signatures, validate_protocol_config
from meridius.listener import MeridiusListener, load_listener_config
from meridius.trigger import trigger_defense


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="meridius")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan-bytecode")
    scan.add_argument("bytecode", nargs="?")
    scan.add_argument("--file", "-f")
    scan.add_argument("--contract-address")
    scan.add_argument("--out")
    scan.add_argument("--pretty", action="store_true")

    trigger = sub.add_parser("trigger")
    trigger.add_argument("--assessment", required=True)
    trigger.add_argument("--config", required=True)
    trigger.add_argument("--out", default="defense.json")
    trigger.add_argument("--pretty", action="store_true")
    trigger.add_argument("--alert-only", action="store_true")

    pipeline = sub.add_parser("pipeline")
    pipeline.add_argument("--bytecode", required=True)
    pipeline.add_argument("--config", required=True)
    pipeline.add_argument("--contract-address")
    pipeline.add_argument("--assessment-out", default="assessment.json")
    pipeline.add_argument("--defense-out", default="defense.json")
    pipeline.add_argument("--alert-only", action="store_true")
    pipeline.add_argument("--pretty", action="store_true")

    listen = sub.add_parser("listen")
    listen.add_argument("--config", required=True)
    listen.add_argument("--rpc", required=True)
    listen.add_argument("--mode", choices=["websocket", "polling"], default=None)
    listen.add_argument("--watch-addresses")
    listen.add_argument("--max-scans-per-block", type=int, default=10)
    listen.add_argument("--defense-out", default="defense.json")
    listen.add_argument("--assessment-out")
    listen.add_argument("--alert-only", action="store_true")
    listen.add_argument("--once", action="store_true", help="scan latest block creations once and exit")

    selectors = sub.add_parser("selectors")
    selectors.add_argument("functions", nargs="+")
    selectors.add_argument("--pretty", action="store_true")

    init = sub.add_parser("init-protocol")
    init.add_argument("--name", required=True)
    init.add_argument("--chain-id", required=True, type=int)
    init.add_argument("--address", action="append", dest="addresses")
    init.add_argument("--controller", help="pause/controller address; defaults to first --address")
    init.add_argument("--pause-selector", default="0x8456cb59")
    init.add_argument("--function", action="append", dest="functions", required=True)
    init.add_argument("--out", required=True)
    init.add_argument("--pretty", action="store_true")

    validate = sub.add_parser("validate-config")
    validate.add_argument("--config", required=True)
    validate.add_argument("--pretty", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan-bytecode":
            assessment = BytecodeScanner().scan(read_bytecode(args), args.contract_address).to_dict()
            write_or_print(assessment, args.out, args.pretty)
        elif args.command == "trigger":
            assessment = read_json(args.assessment)
            config = read_json(args.config)
            validate_or_raise(config)
            defense = None if args.alert_only else trigger_defense(assessment, config, args.out)
            write_or_print({"triggered": defense is not None, "output": args.out}, None, args.pretty)
        elif args.command == "pipeline":
            config = read_json(args.config)
            validate_or_raise(config)
            assessment = BytecodeScanner().scan(
                Path(args.bytecode).read_text().strip(),
                args.contract_address,
                chain_id=int(config.get("chain_id", 1)),
                protocol_selectors=set(config.get("watched_selectors", [])),
            ).to_dict()
            Path(args.assessment_out).write_text(json.dumps(assessment, indent=2, sort_keys=True) + "\n")
            defense = None if args.alert_only else trigger_defense(assessment, config, args.defense_out)
            write_or_print({"assessment": args.assessment_out, "defense": args.defense_out, "triggered": defense is not None}, None, args.pretty)
        elif args.command == "listen":
            validate_or_raise(read_json(args.config))
            config = load_listener_config(
                args.config,
                args.rpc,
                args.watch_addresses,
                args.max_scans_per_block,
                args.defense_out,
                args.assessment_out,
                alert_only=args.alert_only,
            )
            listener = MeridiusListener(config)
            if args.once:
                write_or_print({"results": listener.scan_latest_block_creations()}, None, True)
            elif (args.mode or infer_listener_mode(args.rpc)) == "websocket":
                asyncio.run(listener.listen_websocket())
            else:
                listener.listen_polling()
        elif args.command == "selectors":
            write_or_print(selectors_from_signatures(args.functions), None, args.pretty)
        elif args.command == "init-protocol":
            addresses = args.addresses or ([args.controller] if args.controller else [])
            if not addresses:
                raise ValueError("provide at least one --address")
            config = build_protocol_config(
                args.name,
                args.chain_id,
                addresses,
                args.pause_selector,
                args.functions,
                args.out,
                args.controller,
            )
            if args.pretty:
                write_or_print(config, None, True)
        elif args.command == "validate-config":
            errors = validate_protocol_config(read_json(args.config))
            write_or_print({"valid": not errors, "errors": errors}, None, args.pretty)
            if errors:
                return 1
    except Exception as exc:
        print(f"meridius: {exc}", file=sys.stderr)
        return 1
    return 0


def read_bytecode(args: argparse.Namespace) -> str:
    if args.file:
        return Path(args.file).read_text().strip()
    if args.bytecode == "-":
        return sys.stdin.read().strip()
    if args.bytecode:
        return args.bytecode.strip()
    raise ValueError("provide bytecode inline, with --file, or via stdin '-'")


def read_json(path: str) -> dict[str, Any]:
    return normalized_protocol_config(json.loads(Path(path).read_text()))


def validate_or_raise(config: dict[str, Any]) -> None:
    errors = validate_protocol_config(config)
    if errors:
        raise ValueError("; ".join(errors))


def write_or_print(payload: dict[str, Any], path: str | None, pretty: bool) -> None:
    text = json.dumps(payload, indent=2 if pretty else None, sort_keys=True)
    if path:
        Path(path).write_text(text + "\n")
    else:
        print(text)


def infer_listener_mode(rpc_url: str) -> str:
    return "websocket" if rpc_url.startswith(("ws://", "wss://")) else "polling"


if __name__ == "__main__":
    raise SystemExit(main())
