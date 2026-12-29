"""CLI.

Back-compatible: `python -m account_takeover_detector events.jsonl` (or
stdin) scores JSON-lines login events and exits 1 if anything blocks,
exactly as before. Subcommands add serve/demo/seed/evaluate/assess-file.
"""
from __future__ import annotations
import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from .api import serve_api
from .config import AppConfig
from .demo import run_demo
from .detector import LoginEvent, LoginRiskScorer
from .errors import AppError
from .service import TakeoverService

def parse_event(line: str) -> LoginEvent:
    data = json.loads(line)
    return LoginEvent(
        timestamp=datetime.fromisoformat(data["timestamp"]),
        account_id=data["account_id"], ip=data["ip"],
        network_id=data["network_id"], device_id=data["device_id"],
        latitude=float(data["latitude"]), longitude=float(data["longitude"]),
        success=bool(data["success"]),
        is_tor=bool(data.get("is_tor", False)),
        is_datacenter=bool(data.get("is_datacenter", False)))

def _score_jsonl(path: str | None) -> int:
    lines = (Path(path).read_text(encoding="utf-8").splitlines()
             if path else sys.stdin)
    scorer = LoginRiskScorer()
    blocked = 0
    for line in lines:
        if not line.strip():
            continue
        assessment = scorer.assess(parse_event(line))
        if assessment.decision != "allow":
            print(f"{assessment.event.timestamp.isoformat()} "
                  f"{assessment.event.account_id}: {assessment.explain()}")
        blocked += assessment.decision == "block"
    return 1 if blocked else 0

def build_parser():
    parser = argparse.ArgumentParser(prog="account-takeover-detector")
    parser.add_argument("--config"); parser.add_argument("--db")
    sub = parser.add_subparsers(dest="command")
    serve = sub.add_parser("serve"); serve.add_argument("--host"); serve.add_argument("--port", type=int)
    sub.add_parser("demo"); sub.add_parser("seed"); sub.add_parser("evaluate")
    score = sub.add_parser("score-file"); score.add_argument("path")
    return parser

def main(argv=None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    # Legacy form: a bare .jsonl path (or nothing, reading stdin in a pipe
    # is ambiguous with demo, so bare path only) keeps the old behaviour.
    if args_list and args_list[0].endswith(".jsonl"):
        return _score_jsonl(args_list[0])
    args = build_parser().parse_args(args_list)
    try:
        if args.command in (None, "demo"):
            run_demo(); return 0
        config = AppConfig.load(args.config, db_path=args.db)
        service = TakeoverService(config)
        if args.command == "serve":
            serve_api(service, args.host or config.host, args.port or config.port)
        elif args.command == "seed":
            print(json.dumps(service.seed(), indent=2))
        elif args.command == "evaluate":
            print(json.dumps(service.evaluate_synthetic(), indent=2))
        elif args.command == "score-file":
            return _score_jsonl(args.path)
        return 0
    except AppError as exc:
        print(f"error: {exc}", file=sys.stderr); return 2

if __name__ == "__main__":
    raise SystemExit(main())
