"""CLI: score JSON-lines login events.

    python -m account_takeover_detector events.jsonl   # stdin when omitted

Each line is a JSON object with timestamp (ISO 8601), account_id, ip,
network_id, device_id, latitude, longitude, success, and optionally
is_tor / is_datacenter. Events must be in chronological order; earlier
events build the account profiles later ones are scored against.
Exit code 1 if any login is blocked.
"""

import json
import sys
from datetime import datetime
from pathlib import Path

from .detector import LoginEvent, LoginRiskScorer


def parse_event(line: str) -> LoginEvent:
    data = json.loads(line)
    return LoginEvent(
        timestamp=datetime.fromisoformat(data["timestamp"]),
        account_id=data["account_id"],
        ip=data["ip"],
        network_id=data["network_id"],
        device_id=data["device_id"],
        latitude=float(data["latitude"]),
        longitude=float(data["longitude"]),
        success=bool(data["success"]),
        is_tor=bool(data.get("is_tor", False)),
        is_datacenter=bool(data.get("is_datacenter", False)),
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    lines = Path(args[0]).read_text(encoding="utf-8").splitlines() if args else sys.stdin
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


if __name__ == "__main__":
    raise SystemExit(main())
