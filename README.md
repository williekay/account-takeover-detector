# Account Takeover Detector

I wanted to understand what actually goes into the "was this really you?"
decision at login, so I built the smallest honest version: a streaming
risk scorer that weighs explainable signals against what it knows about
each account, and answers allow, step up to MFA, or block. Every decision
comes with the signals that produced it, because a bare score is useless to
whoever has to review a locked-out user. Assessments persist in SQLite as
the audit trail; operators get blocklists, trusted networks, device
revocation, and an MFA-confirmed learning hook.

Python 3.11+, standard library only.

## How it works

```mermaid
flowchart TD
    Client --> API[api.py /assess /assessments /confirm-mfa /blocklist]
    CLI[cli.py legacy JSONL + subcommands] --> Service
    API --> Service[service.py validation, persistence, operator controls]
    Service --> Scorer[detector.py LoginRiskScorer: profile + context signals]
    Service --> Repo[repository.py SQLite assessments, blocklist, trusted networks]
    Service --> Eval[synth.py labelled SYNTHETIC evaluation]
    Config[config.py env/JSON] --> Service
```

Signals and weights, tunable in `RiskConfig`. Allow <35, step_up 35-69,
block 70+.

| Signal | Points | Trigger |
|---|---|---|
| `blocklisted_ip` | 50 | Operator-blocklisted source IP |
| `impossible_travel` | 40 | Distance/elapsed > 900 km/h, 100+ km |
| `credential_stuffing` | 30 | IP tried 10+ accounts or 20+ failures in 60 min |
| `failed_burst` | 25 (10 smaller) | 5+ failures in 30 min (3-4 smaller) |
| `tor_exit` | 20 | Input flag: Tor exit |
| `device_velocity` | 20 | Device tried 5+ distinct accounts in 60 min |
| `new_device` | 15 | Device never seen |
| `new_network` | 15 | Network never seen (unless operator-trusted) |
| `datacenter_ip` | 15 | Input flag: datacenter/hosting |
| `odd_hour` | 10 | Never logged in within an hour of this time |
| `new_ip` | 5 | IP never seen (cheap, IPs rotate) |

- **Learning is gated**: only allowed logins teach automatically;
  challenged logins teach only via `confirm_mfa` after MFA passes, so an
  attacker cannot train the profile by succeeding once, and a legitimate
  traveller does get learned, deliberately.
- **Trust expires and revokes**: devices/networks carry last-seen times,
  `prune_stale` forgets old trust, `revoke_device` handles a lost phone.
- **Cold start is quiet**: under 3 known logins, profile signals stay
  silent; context signals (bursts, stuffing, device velocity, flags,
  blocklist) still apply.
- **No single weak signal challenges anyone**: new phone at home 15
  (allow), new phone on hotel network 35 (step up), impossible travel
  alone 40 (step up, geolocation lies), blocking takes a combination or
  a blocklist hit plus anything else.

## Quickstart

```bash
python scripts/demo.py                                # synthetic-data demo
PYTHONPATH=src python -m account_takeover_detector events.jsonl  # legacy CLI
PYTHONPATH=src python -m account_takeover_detector evaluate
PYTHONPATH=src python -m unittest discover -s tests -v   # 52 tests
PYTHONPATH=src python -m account_takeover_detector seed
PYTHONPATH=src python -m account_takeover_detector serve  # HTTP API :8083
make test && make demo
docker compose up --build
```

Docker build and run verified Dec 29, 2026: image `williekay/account-takeover-detector:local` built from this Dockerfile and the container health endpoint returned 200.

The JSON-lines CLI reads events (`timestamp`, `account_id`, `ip`,
`network_id`, `device_id`, `latitude`, `longitude`, `success`, optional
`is_tor`/`is_datacenter`) chronologically, prints stepped-up/blocked
logins with reasons, exits 1 if anything blocked.
Config: `ATO_HOST/PORT/DB_PATH/LOG_LEVEL` or JSON via `--config`.

## API example (real output)

```bash
$ PYTHONPATH=src python -m account_takeover_detector --db /tmp/ato.db seed
{"synthetic": true, "history_logins": 10,
 "attack_decision": "step_up", "attack_score": 50}
$ curl -s localhost:8083/accounts/synthetic-user-1/profile
{"account_id": "synthetic-user-1", "login_count": 10,
 "devices": ["synthetic-phone"], "networks": ["AS64500"], ...}
$ curl -s -X POST localhost:8083/blocklist \
    -d '{"ip": "203.0.113.99", "reason": "confirmed attacker"}'
{"blocked_ip": "203.0.113.99", "reason": "confirmed attacker"}
```

## Demo, measured

All demo data is synthetic and labelled: 60 invented users, RFC 5737
documentation IPs, 21 days of history, then normal logins (legitimate
travel, new phones, IP rotation, typo failures) plus 28 injected takeovers:
credential stuffing from a datacenter IP, impossible travel, failure burst
over Tor, and low-and-slow nearby-city logins at a normal hour, half via a
residential proxy on the victim's own ISP network. Seeded, re-run here:

```
Synthetic data (seeded): invented users, RFC 5737 documentation IPs,
injected takeover patterns with known ground-truth labels.
History: 2852 events over 21 days, 60 account profiles learned
Evaluation: 1482 events, 2026-01-26 to 2026-02-03 (1133 successful logins: 1105 normal, 28 labelled takeovers)

Decisions on successful logins (flagged = step_up or block):
  normal  : allow 1097, step_up 8, block 0
  takeover: allow 3, step_up 5, block 20
Confusion: TP 25, FP 8, TN 1097, FN 3
Precision 75.8%, recall 89.3%, false-positive rate 0.72%
```

Loud patterns are caught, mostly as blocks; device velocity now stacks on
credential stuffing (example blocked takeover scores 100, capped). Misses
are low-and-slow logins on the victim's own ISP network, which look like a
new phone and nothing else; I would rather show that gap than tune attacks
until the score looks perfect. All 8 false positives are step-ups, never
blocks, exactly the friction MFA exists to absorb.

## Tests

52 tests, all passing: haversine, each signal including device velocity
and blocklist, window expiry, cold start, thresholds, cap, learning rules
(allowed/MFA-confirmed teach; blocked/failed do not), revoke/prune/trust,
label never read by scorer, operator-list persistence, config, HTTP API
end to end, legacy JSONL CLI, synthetic evaluation.

## Design decisions and tradeoffs

- **Step-up is the pressure valve**: weights aim false positives at MFA,
  not lockout; blocks need combinations or an operator decision.
- **Learning gated, then explicit**: allowed teaches automatically,
  challenged teaches only through `confirm_mfa`.
- **Operator controls persist** (blocklist, trusted networks); profiles
  rebuild from allowed logins, matching how each state kind is owned.

## Limitations

- Synthetic metrics: real traffic has VPNs, shared NATs, corporate egress,
  adaptive attackers. 75.8% precision describes this dataset, not production.
- Tor/datacenter flags are inputs; no IP intelligence is maintained.
- Geolocation error is why impossible travel needs 100 km + 900 km/h and
  only steps up alone.
- Profiles are in-memory per process (assessments/operator lists persist).
  An allowed low-and-slow takeover can poison profile location; expiry and
  revoke mitigate, not eliminate.
- Weights hand-picked and defended, not learned.

## Roadmap

- Persist profiles with last-seen so restarts keep learned trust.
- Password-spray input signal (one password fingerprint across accounts).
- Calibrate weights against dispositioned assessments.

## License

MIT. See [LICENSE](LICENSE).
