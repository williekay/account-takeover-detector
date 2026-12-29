# Account Takeover Detector

I wanted to understand what actually goes into the "was this really you?"
decision at login, so I built the smallest honest version: a streaming
risk scorer that weighs explainable signals against what it knows about
each account, and answers allow, step up to MFA, or block. Every decision
comes with the list of signals that produced it, because a bare score is
useless to whoever has to review a locked-out user.

Python 3.11+, standard library only.

## How it works

```
  login events (chronological) --> per-account profile (devices, networks,
                                   IPs, hours, last location)
                               --> short-window context (failure bursts,
                                   one IP trying many accounts)
                               --> weighted signals --> score 0-100
                               --> allow (<35) / step_up (35-69) / block (70+)
```

Signals and weights, all tunable in `RiskConfig`:

| Signal | Points | Trigger |
|---|---|---|
| `impossible_travel` | 40 | Haversine distance from last login / elapsed time > 900 km/h, and at least 100 km |
| `credential_stuffing` | 30 | Source IP tried 10+ distinct accounts, or 20+ failures, in 60 minutes |
| `failed_burst` | 25 (10 if smaller) | 5+ failed attempts on the account in 30 minutes (3-4 for the smaller weight) |
| `tor_exit` | 20 | Input flag: source IP is a Tor exit |
| `new_device` | 15 | Device never seen for this account |
| `new_network` | 15 | ASN-like network never seen for this account |
| `datacenter_ip` | 15 | Input flag: source IP is a datacenter/hosting range |
| `odd_hour` | 10 | Account has never logged in within an hour of this time |
| `new_ip` | 5 | IP never seen for this account (cheap, IPs rotate) |

Details that matter:

- **The scorer only learns from logins it allowed.** A blocked or
  stepped-up success teaches the profile nothing, so an attacker cannot
  train it to trust their device by succeeding once. The flip side: a
  legitimate traveller who gets stepped up is not learned either, because
  this code never sees whether MFA passed. A real system would learn on
  MFA success; that hook is deliberately not faked here.
- **Cold start is quiet.** With fewer than 3 known logins, profile signals
  stay silent, so a new account is not flagged for being new. Context
  signals (bursts, stuffing, Tor/datacenter flags) still apply.
- **Weights are chosen so no single weak signal challenges anyone.** A new
  phone at home is 15 (allow). A new phone on a hotel network is 35
  (step up). Impossible travel alone is 40 (step up, not block), because
  IP geolocation lies sometimes. Blocking takes a combination.
- Failed attempts are context, not outcomes. Evaluation counts only
  successful logins, flagged at step-up or block.

## Quickstart

```bash
python scripts/demo.py                                # synthetic-data demo
PYTHONPATH=src python -m account_takeover_detector events.jsonl
PYTHONPATH=src python -m unittest discover -s tests -v
```

The CLI reads JSON-lines login events (`timestamp`, `account_id`, `ip`,
`network_id`, `device_id`, `latitude`, `longitude`, `success`, optional
`is_tor` / `is_datacenter`) in chronological order, prints every stepped-up
or blocked login with its reasons, and exits 1 if anything was blocked.

## Demo, measured

All demo data is synthetic and labelled as such: 60 invented users, RFC
5737 documentation IPs, 21 days of normal history to learn profiles from,
then an evaluation period of normal logins (including legitimate travel,
new phones, ISP IP rotation, and typo failures) plus 28 injected
takeovers across four patterns: credential stuffing from a datacenter IP,
impossible travel, a failure burst over Tor, and low-and-slow logins from
a nearby city at a normal hour, half of them through a residential proxy
on the victim's own ISP network. Seeded, so it reproduces exactly. Real
output:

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

Example blocked takeover, user-017 from 203.0.113.20:
  score 90 -> block: new_device +15 (device dev-attacker never seen for this account); new_network +15 (network AS9009 never seen for this account); new_ip +5 (IP 203.0.113.20 never seen for this account); odd_hour +10 (login at 10:00 UTC, account has never logged in near this hour); credential_stuffing +30 (source IP tried 25 distinct accounts (25 failures) in the previous 60 minutes); datacenter_ip +15 (source IP flagged as datacenter/hosting range)
Example missed takeover, user-034 from 198.51.103.32 (low-and-slow pattern):
  score 20 -> allow: new_device +15 (device dev-attacker never seen for this account); new_ip +5 (IP 198.51.103.32 never seen for this account)
Example flagged normal login, user-045 from 198.51.102.167 (false positive):
  score 45 -> step_up: new_device +15 (device dev-user-045-newphone never seen for this account); new_network +15 (network AS3010 never seen for this account); new_ip +5 (IP 198.51.102.167 never seen for this account); odd_hour +10 (login at 08:00 UTC, account has never logged in near this hour)

Throughput: 4334 events scored in 42 ms (103,589 events/sec)
```

Reading the numbers honestly: the loud patterns (stuffing, Tor burst,
impossible travel) are all caught, mostly as blocks. The misses are the
low-and-slow logins on the victim's own ISP network, which look like a new
phone and nothing else, and I would rather show that gap than tune the
synthetic attacks until the score looks perfect. The 8 false positives are
all step-ups, never blocks: mostly legitimate travel combined with a new
phone or an odd hour, which is exactly the friction MFA exists to absorb.
Throughput is from my machine and will vary.

22 tests cover the haversine math, each signal in isolation, window
expiry, cold start, threshold boundaries, the score cap, profile learning
rules (allowed logins teach, blocked and failed ones do not), that the
ground-truth label is never read by the scorer, and the synthetic
evaluation end to end.

## Limitations

- Synthetic data, synthetic metrics. Real login traffic has VPNs, shared
  NATs, corporate egress, and attackers who adapt; none of that is in the
  generator, so 75.8% precision says something about this dataset, not
  about production.
- Tor and datacenter flags are inputs. This project does not maintain IP
  intelligence; without an upstream lookup those two signals never fire.
- Location comes from the event as given. IP geolocation error is why
  impossible travel needs 100 km and 900 km/h before it counts, and why it
  steps up instead of blocking on its own.
- Profiles never forget. A device trusted once is trusted forever, and an
  allowed low-and-slow takeover poisons the profile location, which can
  flag the real user's next login as impossible travel. Expiry and
  MFA-confirmed learning are the obvious next steps.
- Weights are hand-picked and defended above, not learned. With real
  labelled data I would fit them; without it, explainable guesses beat a
  model trained on my own synthetic assumptions.
- In-memory state only. Restarting the scorer forgets every profile, and
  there is no persistence or multi-instance sharing.
