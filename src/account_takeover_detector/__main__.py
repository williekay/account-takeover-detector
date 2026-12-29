"""python -m account_takeover_detector [events.jsonl|demo|serve|seed|evaluate]"""
from .cli import main, parse_event

__all__ = ["main", "parse_event"]

if __name__ == "__main__":
    raise SystemExit(main())
