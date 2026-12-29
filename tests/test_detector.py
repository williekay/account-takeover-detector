import unittest
from datetime import datetime, timedelta, timezone

from account_takeover_detector import (
    LoginEvent, LoginRiskScorer, RiskConfig, evaluate, generate, haversine_km,
)

TORONTO = (43.6532, -79.3832)
WINDSOR = (42.3149, -83.0364)
FRANKFURT = (50.1109, 8.6821)
BASE = datetime(2026, 2, 2, 15, 0, tzinfo=timezone.utc)  # a Monday afternoon UTC


def event(**overrides) -> LoginEvent:
    fields = dict(
        timestamp=BASE, account_id="user-1", ip="198.51.100.10",
        network_id="AS1000", device_id="dev-phone",
        latitude=TORONTO[0], longitude=TORONTO[1], success=True,
    )
    fields.update(overrides)
    return LoginEvent(**fields)


def scorer_with_history(days: int = 14) -> LoginRiskScorer:
    """Scorer whose user-1 profile knows Toronto, dev-phone, AS1000,
    the home IP, and afternoon hours."""
    scorer = LoginRiskScorer()
    for day in range(days):
        scorer.assess(event(timestamp=BASE - timedelta(days=days - 1 - day)))
    return scorer


def signal_names(assessment) -> set[str]:
    return {s.name for s in assessment.signals}


class TestHaversine(unittest.TestCase):
    def test_known_distance(self):
        # Toronto to Windsor is roughly 320 km.
        self.assertAlmostEqual(haversine_km(*TORONTO, *WINDSOR), 320, delta=25)

    def test_same_point_is_zero(self):
        self.assertEqual(haversine_km(*TORONTO, *TORONTO), 0.0)


class TestProfileSignals(unittest.TestCase):
    def test_familiar_login_allowed_with_no_signals(self):
        assessment = scorer_with_history().assess(event())
        self.assertEqual(assessment.decision, "allow")
        self.assertEqual(assessment.score, 0)
        self.assertEqual(assessment.signals, ())

    def test_impossible_travel_fires(self):
        scorer = scorer_with_history()
        assessment = scorer.assess(event(
            timestamp=BASE + timedelta(minutes=50),
            latitude=FRANKFURT[0], longitude=FRANKFURT[1],
        ))
        self.assertIn("impossible_travel", signal_names(assessment))

    def test_plausible_travel_does_not_fire(self):
        scorer = scorer_with_history()
        assessment = scorer.assess(event(
            timestamp=BASE + timedelta(hours=20),  # a flight fits in 20 h
            latitude=FRANKFURT[0], longitude=FRANKFURT[1],
        ))
        self.assertNotIn("impossible_travel", signal_names(assessment))

    def test_nearby_jitter_does_not_fire(self):
        scorer = scorer_with_history()
        assessment = scorer.assess(event(
            timestamp=BASE + timedelta(minutes=5),
            latitude=TORONTO[0] + 0.3, longitude=TORONTO[1] + 0.3,  # ~45 km
        ))
        self.assertNotIn("impossible_travel", signal_names(assessment))

    def test_new_device_network_and_ip(self):
        assessment = scorer_with_history().assess(event(
            timestamp=BASE + timedelta(days=1), device_id="dev-other",
            network_id="AS9999", ip="198.51.100.99",
        ))
        self.assertEqual(signal_names(assessment),
                         {"new_device", "new_network", "new_ip"})
        self.assertEqual(assessment.score, 35)
        self.assertEqual(assessment.decision, "step_up")

    def test_odd_hour(self):
        assessment = scorer_with_history().assess(
            event(timestamp=BASE.replace(hour=5) + timedelta(days=1)))
        self.assertIn("odd_hour", signal_names(assessment))

    def test_cold_start_profile_signals_stay_silent(self):
        # No history: a brand-new account is not "all new device/network".
        assessment = LoginRiskScorer().assess(event())
        self.assertEqual(assessment.decision, "allow")
        self.assertEqual(assessment.signals, ())


class TestContextSignals(unittest.TestCase):
    def test_failed_burst_before_success(self):
        scorer = scorer_with_history()
        for k in range(6):
            scorer.assess(event(timestamp=BASE + timedelta(minutes=k),
                                success=False))
        assessment = scorer.assess(event(timestamp=BASE + timedelta(minutes=10)))
        self.assertIn("failed_burst", signal_names(assessment))
        burst = next(s for s in assessment.signals if s.name == "failed_burst")
        self.assertEqual(burst.points, RiskConfig().failed_burst_points)

    def test_old_failures_expire_from_burst_window(self):
        scorer = scorer_with_history()
        for k in range(6):
            scorer.assess(event(timestamp=BASE + timedelta(minutes=k),
                                success=False))
        assessment = scorer.assess(event(timestamp=BASE + timedelta(hours=2)))
        self.assertNotIn("failed_burst", signal_names(assessment))

    def test_credential_stuffing_many_accounts_one_ip(self):
        scorer = scorer_with_history()
        for k in range(12):
            scorer.assess(event(
                timestamp=BASE + timedelta(minutes=k), account_id=f"victim-{k}",
                ip="203.0.113.50", network_id="AS9009", device_id="dev-attacker",
                success=False,
            ))
        assessment = scorer.assess(event(
            timestamp=BASE + timedelta(minutes=20), ip="203.0.113.50",
            network_id="AS9009", device_id="dev-attacker",
        ))
        self.assertIn("credential_stuffing", signal_names(assessment))

    def test_tor_and_datacenter_flags(self):
        scorer = scorer_with_history()
        assessment = scorer.assess(event(
            timestamp=BASE + timedelta(days=1), is_tor=True, is_datacenter=True))
        self.assertEqual(signal_names(assessment), {"tor_exit", "datacenter_ip"})
        self.assertEqual(assessment.decision, "step_up")  # 20 + 15 = 35


class TestDecisionsAndLearning(unittest.TestCase):
    def test_block_threshold_and_score_cap(self):
        scorer = scorer_with_history()
        for k in range(8):
            scorer.assess(event(timestamp=BASE + timedelta(minutes=k),
                                success=False))
        assessment = scorer.assess(event(
            timestamp=BASE + timedelta(minutes=30),
            latitude=FRANKFURT[0], longitude=FRANKFURT[1],
            device_id="dev-attacker", network_id="AS9009", ip="203.0.113.9",
            is_tor=True, is_datacenter=True,
        ))
        self.assertEqual(assessment.decision, "block")
        self.assertLessEqual(assessment.score, 100)
        self.assertGreater(sum(s.points for s in assessment.signals), 100)

    def test_blocked_login_does_not_teach_profile(self):
        scorer = scorer_with_history()
        attack = dict(device_id="dev-attacker", network_id="AS9009",
                      ip="203.0.113.9", latitude=FRANKFURT[0],
                      longitude=FRANKFURT[1], is_tor=True)
        first = scorer.assess(event(timestamp=BASE + timedelta(minutes=30), **attack))
        self.assertEqual(first.decision, "block")
        # Same attacker again a day later: still new device/network/IP,
        # because the blocked success was never learned.
        second = scorer.assess(event(timestamp=BASE + timedelta(days=1), **attack))
        self.assertTrue({"new_device", "new_network", "new_ip"}
                        <= signal_names(second))

    def test_allowed_login_teaches_profile(self):
        scorer = scorer_with_history()
        scorer.assess(event(timestamp=BASE + timedelta(days=1),
                            device_id="dev-newphone"))  # +15, allowed
        assessment = scorer.assess(event(timestamp=BASE + timedelta(days=2),
                                         device_id="dev-newphone"))
        self.assertNotIn("new_device", signal_names(assessment))

    def test_failed_login_does_not_teach_profile(self):
        scorer = scorer_with_history()
        scorer.assess(event(timestamp=BASE + timedelta(days=1),
                            device_id="dev-other", success=False))
        assessment = scorer.assess(event(timestamp=BASE + timedelta(days=2),
                                         device_id="dev-other"))
        self.assertIn("new_device", signal_names(assessment))

    def test_label_is_never_read_by_scorer(self):
        plain = scorer_with_history().assess(
            event(timestamp=BASE + timedelta(days=1), device_id="dev-x"))
        labelled = scorer_with_history().assess(
            event(timestamp=BASE + timedelta(days=1), device_id="dev-x",
                  label_attack=True))
        self.assertEqual(plain.score, labelled.score)
        self.assertEqual(plain.decision, labelled.decision)

    def test_explanation_names_every_signal(self):
        assessment = scorer_with_history().assess(event(
            timestamp=BASE + timedelta(days=1), device_id="dev-x", is_tor=True))
        text = assessment.explain()
        for signal in assessment.signals:
            self.assertIn(signal.name, text)


class TestSyntheticEvaluation(unittest.TestCase):
    def test_generate_is_deterministic(self):
        first, second = generate(), generate()
        self.assertEqual(first.history, second.history)
        self.assertEqual(first.evaluation, second.evaluation)

    def test_dataset_has_labelled_takeovers_and_normal_logins(self):
        dataset = generate()
        attacks = [e for e in dataset.evaluation if e.label_attack and e.success]
        normal = [e for e in dataset.evaluation if not e.label_attack and e.success]
        self.assertEqual(len(attacks), 28)
        self.assertGreater(len(normal), 500)
        self.assertFalse(any(e.label_attack for e in dataset.history))

    def test_measured_metrics_on_synthetic_data(self):
        dataset = generate()
        scorer = LoginRiskScorer()
        scorer.assess_all(dataset.history)
        metrics = evaluate(scorer.assess_all(dataset.evaluation))
        self.assertGreater(metrics.recall, 0.8)
        self.assertGreater(metrics.precision, 0.6)
        self.assertLess(metrics.false_positive_rate, 0.02)
        # The low-and-slow pattern is partly missed by design; a perfect
        # score here would mean the synthetic attacks are too easy.
        self.assertGreater(metrics.false_negatives, 0)


if __name__ == "__main__":
    unittest.main()
