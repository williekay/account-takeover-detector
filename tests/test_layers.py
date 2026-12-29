"""Layered tests: device velocity, blocklist/allowlist, MFA learning,
revoke/prune, repository/service, HTTP API, config, CLI back-compat."""
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from account_takeover_detector import LoginEvent, LoginRiskScorer, TakeoverService
from account_takeover_detector.api import create_server
from account_takeover_detector.cli import main as cli_main
from account_takeover_detector.config import AppConfig
from account_takeover_detector.detector import RiskConfig
from account_takeover_detector.errors import ConfigError, NotFoundError
from account_takeover_detector.repository import TakeoverRepository

START = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)


def event(account="user-1", when=START, ip="192.0.2.10", network="AS64500",
          device="phone-1", lat=43.65, lon=-79.38, success=True, **kwargs):
    return LoginEvent(timestamp=when, account_id=account, ip=ip,
                      network_id=network, device_id=device, latitude=lat,
                      longitude=lon, success=success, **kwargs)


def warmed_scorer():
    scorer = LoginRiskScorer()
    for i in range(10):
        scorer.assess(event(when=START + timedelta(days=i)))
    return scorer


def signal_names(assessment):
    return {s.name for s in assessment.signals}


class TestNewSignals(unittest.TestCase):
    def test_device_velocity_fires_across_accounts(self):
        scorer = LoginRiskScorer()
        for i in range(5):
            scorer.assess(event(account=f"victim-{i}", device="attacker-device",
                                ip=f"203.0.113.{i}", success=False,
                                when=START + timedelta(minutes=i)))
        assessment = scorer.assess(event(
            account="victim-9", device="attacker-device", ip="203.0.113.99",
            success=True, when=START + timedelta(minutes=10)))
        self.assertIn("device_velocity", signal_names(assessment))

    def test_device_velocity_window_expires(self):
        scorer = LoginRiskScorer()
        for i in range(5):
            scorer.assess(event(account=f"victim-{i}", device="attacker-device",
                                ip=f"203.0.113.{i}", success=False,
                                when=START + timedelta(minutes=i)))
        assessment = scorer.assess(event(
            account="victim-9", device="attacker-device", ip="203.0.113.99",
            success=True, when=START + timedelta(hours=3)))
        self.assertNotIn("device_velocity", signal_names(assessment))

    def test_blocklisted_ip_scores_heavily(self):
        scorer = warmed_scorer()
        scorer.block_ip("203.0.113.66")
        assessment = scorer.assess(event(
            when=START + timedelta(days=11), ip="203.0.113.66"))
        self.assertIn("blocklisted_ip", signal_names(assessment))
        self.assertGreaterEqual(assessment.score, 50)

    def test_unblock_ip(self):
        scorer = LoginRiskScorer()
        scorer.block_ip("203.0.113.66")
        self.assertTrue(scorer.unblock_ip("203.0.113.66"))
        self.assertFalse(scorer.unblock_ip("203.0.113.66"))

    def test_trusted_network_suppresses_new_network(self):
        scorer = warmed_scorer()
        scorer.trust_network("user-1", "AS9999")
        assessment = scorer.assess(event(
            when=START + timedelta(days=11), network="AS9999", ip="198.51.100.5"))
        self.assertNotIn("new_network", signal_names(assessment))


class TestProfileManagement(unittest.TestCase):
    def test_confirm_mfa_teaches_profile(self):
        scorer = warmed_scorer()
        travelled = event(when=START + timedelta(days=11), device="new-phone",
                          network="AS7777", ip="198.51.100.9")
        first = scorer.assess(travelled)
        self.assertIn("new_device", signal_names(first))
        scorer.confirm_mfa(travelled)
        second = scorer.assess(event(
            when=START + timedelta(days=12), device="new-phone",
            network="AS7777", ip="198.51.100.9"))
        self.assertNotIn("new_device", signal_names(second))

    def test_confirm_mfa_requires_success(self):
        scorer = warmed_scorer()
        with self.assertRaises(ValueError):
            scorer.confirm_mfa(event(success=False))

    def test_revoke_device(self):
        scorer = warmed_scorer()
        self.assertTrue(scorer.revoke_device("user-1", "phone-1"))
        self.assertFalse(scorer.revoke_device("user-1", "phone-1"))
        assessment = scorer.assess(event(when=START + timedelta(days=11)))
        self.assertIn("new_device", signal_names(assessment))

    def test_prune_stale_trust(self):
        scorer = warmed_scorer()
        removed = scorer.prune_stale(START + timedelta(days=400), max_age_days=180)
        self.assertGreaterEqual(removed, 2)
        summary = scorer.profile_summary("user-1")
        self.assertEqual(summary["devices"], [])

    def test_profile_summary(self):
        scorer = warmed_scorer()
        summary = scorer.profile_summary("user-1")
        self.assertEqual(summary["login_count"], 10)
        self.assertIn("phone-1", summary["devices"])
        self.assertIsNone(scorer.profile_summary("ghost"))

    def test_event_validation(self):
        with self.assertRaises(ValueError):
            event(account="")
        with self.assertRaises(ValueError):
            event(lat=100.0)

    def test_config_validation(self):
        with self.assertRaises(ValueError):
            RiskConfig(step_up_threshold=80, block_threshold=70)


def make_service():
    return TakeoverService(repository=TakeoverRepository(":memory:"))


EVENT = {"timestamp": "2026-01-05T09:00:00+00:00", "account_id": "user-1",
         "ip": "192.0.2.10", "network_id": "AS64500", "device_id": "phone-1",
         "latitude": 43.65, "longitude": -79.38, "success": True}


class TestService(unittest.TestCase):
    def setUp(self):
        self.service = make_service()

    def test_assess_and_profile(self):
        for i in range(5):
            result = self.service.assess(
                {**EVENT, "timestamp": f"2026-01-0{5 + i}T09:00:00+00:00"})
        self.assertEqual(result["decision"], "allow")
        self.assertEqual(self.service.profile("user-1")["login_count"], 5)

    def test_profile_unknown(self):
        with self.assertRaises(NotFoundError):
            self.service.profile("ghost")

    def test_batch_counts(self):
        result = self.service.assess_batch([EVENT, {**EVENT, "account_id": "user-2"}])
        self.assertEqual(result["assessed"], 2)
        self.assertEqual(result["blocked"], 0)

    def test_blocklist_persists_across_instances(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "ato.db")
            first = TakeoverService(repository=TakeoverRepository(db))
            first.block_ip("203.0.113.66", "known attacker")
            reopened = TakeoverService(repository=TakeoverRepository(db))
            result = reopened.assess({**EVENT, "ip": "203.0.113.66"})
            self.assertIn("blocklisted_ip",
                          {s["name"] for s in result["signals"]})
            self.assertEqual(reopened.unblock_ip("203.0.113.66")["unblocked_ip"],
                             "203.0.113.66")

    def test_trust_network_and_revoke(self):
        self.service.seed()
        trusted = self.service.trust_network("synthetic-user-1", "AS7777")
        self.assertEqual(trusted["trusted_network"], "AS7777")
        revoked = self.service.revoke_device("synthetic-user-1", "synthetic-phone")
        self.assertEqual(revoked["revoked_device"], "synthetic-phone")
        with self.assertRaises(NotFoundError):
            self.service.revoke_device("synthetic-user-1", "synthetic-phone")

    def test_confirm_mfa_via_service(self):
        self.service.seed()
        result = self.service.confirm_mfa(
            {**EVENT, "account_id": "synthetic-user-1", "device_id": "new-phone"})
        self.assertTrue(result["learned"])
        self.assertIn("new-phone", result["profile"]["devices"])

    def test_seed_attack_flagged(self):
        result = self.service.seed()
        self.assertTrue(result["synthetic"])
        self.assertIn(result["attack_decision"], ("step_up", "block"))

    def test_evaluate_synthetic_measured(self):
        result = self.service.evaluate_synthetic()
        self.assertTrue(result["synthetic"])
        self.assertGreater(result["recall"], 0.8)
        self.assertLess(result["false_positive_rate"], 0.02)

    def test_list_assessments_filters(self):
        self.service.seed()
        flagged = self.service.list_assessments(decision="block")
        self.assertTrue(all(a["decision"] == "block" for a in flagged["items"]))
        by_account = self.service.list_assessments(account_id="synthetic-user-1")
        self.assertGreaterEqual(by_account["total"], 11)

    def test_health_and_metrics(self):
        self.service.seed()
        self.assertEqual(self.service.health()["status"], "ok")
        self.assertGreater(self.service.metrics_snapshot()["profiles"], 0)


class TestConfig(unittest.TestCase):
    def test_env_override(self):
        os.environ["ATO_PORT"] = "9995"
        try:
            self.assertEqual(AppConfig.load().port, 9995)
        finally:
            del os.environ["ATO_PORT"]

    def test_invalid(self):
        with self.assertRaises(ConfigError):
            AppConfig(log_level="VERBOSE")


class TestApiIntegration(unittest.TestCase):
    def setUp(self):
        self.service = make_service()
        self.server = create_server(self.service, "127.0.0.1", 0)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown(); self.server.server_close()

    def call(self, method, path, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data, method=method,
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_full_flow(self):
        self.assertEqual(self.call("GET", "/health")[1]["status"], "ok")
        self.assertEqual(self.call("POST", "/seed", {})[0], 201)
        _, profile = self.call("GET", "/accounts/synthetic-user-1/profile")
        self.assertGreaterEqual(profile["login_count"], 10)
        _, assessments = self.call("GET", "/assessments?decision=block")
        self.assertTrue(all(a["decision"] == "block"
                            for a in assessments["items"]))
        _, result = self.call("POST", "/assess", EVENT)
        self.assertIn("explanation", result)

    def test_blocklist_endpoints(self):
        self.assertEqual(self.call("POST", "/blocklist",
                                   {"ip": "203.0.113.1", "reason": "test"})[0], 201)
        self.assertEqual(self.call("POST", "/blocklist/remove",
                                   {"ip": "203.0.113.1"})[0], 200)
        self.assertEqual(self.call("POST", "/blocklist/remove",
                                   {"ip": "203.0.113.1"})[0], 404)

    def test_evaluate_endpoint(self):
        _, result = self.call("POST", "/evaluate", {})
        self.assertTrue(result["synthetic"])

    def test_errors(self):
        self.assertEqual(self.call("GET", "/accounts/ghost/profile")[0], 404)
        self.assertEqual(self.call("POST", "/assess", {"x": 1})[0], 400)
        self.assertEqual(self.call("GET", "/nope")[0], 404)


class TestCli(unittest.TestCase):
    def test_seed_and_evaluate(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "ato.db")
            self.assertEqual(cli_main(["--db", db, "seed"]), 0)
            self.assertEqual(cli_main(["--db", db, "evaluate"]), 0)

    def test_legacy_jsonl_still_works(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_text(json.dumps(EVENT) + "\n")
            self.assertEqual(cli_main([str(path)]), 0)


if __name__ == "__main__":
    unittest.main()
