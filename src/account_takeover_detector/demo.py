"""Offline demo on seeded synthetic data. Prints measured metrics."""

from __future__ import annotations

import time
from collections import Counter

from .detector import LoginRiskScorer, evaluate
from .synth import generate


def run_demo() -> None:
    dataset = generate()
    scorer = LoginRiskScorer()

    started = time.perf_counter()
    scorer.assess_all(dataset.history)  # warm-up: builds account profiles
    assessments = scorer.assess_all(dataset.evaluation)
    elapsed = time.perf_counter() - started

    successes = [a for a in assessments if a.event.success]
    attacks = [a for a in successes if a.event.label_attack]
    normal = [a for a in successes if not a.event.label_attack]
    metrics = evaluate(assessments)

    print("Synthetic data (seeded): invented users, RFC 5737 documentation IPs,")
    print("injected takeover patterns with known ground-truth labels.")
    print(f"History: {len(dataset.history)} events over 21 days, "
          f"{len(scorer.profiles)} account profiles learned")
    first = dataset.evaluation[0].timestamp.date()
    last = dataset.evaluation[-1].timestamp.date()
    print(f"Evaluation: {len(dataset.evaluation)} events, {first} to {last} "
          f"({len(successes)} successful logins: {len(normal)} normal, "
          f"{len(attacks)} labelled takeovers)")
    print()
    print("Decisions on successful logins (flagged = step_up or block):")
    for label, group in (("normal  ", normal), ("takeover", attacks)):
        counts = Counter(a.decision for a in group)
        print(f"  {label}: allow {counts['allow']}, step_up {counts['step_up']}, "
              f"block {counts['block']}")
    print(f"Confusion: TP {metrics.true_positives}, FP {metrics.false_positives}, "
          f"TN {metrics.true_negatives}, FN {metrics.false_negatives}")
    print(f"Precision {metrics.precision:.1%}, recall {metrics.recall:.1%}, "
          f"false-positive rate {metrics.false_positive_rate:.2%}")
    print()

    blocked = next(a for a in attacks if a.decision == "block")
    print(f"Example blocked takeover, {blocked.event.account_id} "
          f"from {blocked.event.ip}:")
    print(f"  {blocked.explain()}")
    missed = [a for a in attacks if a.decision == "allow"]
    if missed:
        example = missed[0]
        print(f"Example missed takeover, {example.event.account_id} "
              f"from {example.event.ip} (low-and-slow pattern):")
        print(f"  {example.explain()}")
    flagged_normal = [a for a in normal if a.decision != "allow"]
    if flagged_normal:
        example = flagged_normal[0]
        print(f"Example flagged normal login, {example.event.account_id} "
              f"from {example.event.ip} (false positive):")
        print(f"  {example.explain()}")
    print()
    total = len(dataset.history) + len(dataset.evaluation)
    print(f"Throughput: {total} events scored in {elapsed * 1000:.0f} ms "
          f"({total / elapsed:,.0f} events/sec)")
