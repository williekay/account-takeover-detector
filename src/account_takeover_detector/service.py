"""Service layer: validation, persisted assessments, operator controls
(blocklist, trusted networks, device revoke, MFA-confirmed learning),
synthetic seed and measured evaluation."""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
from .config import AppConfig
from .detector import LoginEvent, LoginRiskScorer, RiskConfig, evaluate
from .errors import NotFoundError, ValidationError
from .observability import Metrics, get_logger, log_event
from .repository import TakeoverRepository
from .synth import generate

class TakeoverService:
    def __init__(self, config: AppConfig | None = None,
                 repository: TakeoverRepository | None = None,
                 risk_config: RiskConfig | None = None) -> None:
        self.config = config or AppConfig()
        self.repo = repository or TakeoverRepository(self.config.db_path)
        self.scorer = LoginRiskScorer(risk_config)
        for ip in self.repo.blocklisted_ips():
            self.scorer.block_ip(ip)
        for account, networks in self.repo.trusted_networks().items():
            for network in networks:
                self.scorer.trust_network(account, network)
        self.metrics = Metrics()
        self.log = get_logger("account_takeover_detector", self.config.log_level)

    @staticmethod
    def _event_from(data: dict) -> LoginEvent:
        try:
            timestamp = data.get("timestamp")
            return LoginEvent(
                timestamp=(datetime.fromisoformat(timestamp) if timestamp
                           else datetime.now(timezone.utc)),
                account_id=str(data["account_id"]), ip=str(data["ip"]),
                network_id=str(data["network_id"]), device_id=str(data["device_id"]),
                latitude=float(data["latitude"]), longitude=float(data["longitude"]),
                success=bool(data["success"]),
                is_tor=bool(data.get("is_tor", False)),
                is_datacenter=bool(data.get("is_datacenter", False)))
        except (KeyError, TypeError, ValueError) as exc:
            raise ValidationError(f"invalid login event: {exc}") from exc

    @staticmethod
    def _event_dict(event: LoginEvent) -> dict:
        return {"timestamp": event.timestamp.isoformat(),
                "account_id": event.account_id, "ip": event.ip,
                "network_id": event.network_id, "device_id": event.device_id,
                "latitude": event.latitude, "longitude": event.longitude,
                "success": event.success, "is_tor": event.is_tor,
                "is_datacenter": event.is_datacenter}

    def assess(self, data: dict) -> dict:
        event = self._event_from(data)
        assessment = self.scorer.assess(event)
        result = {"account_id": event.account_id, "score": assessment.score,
                  "decision": assessment.decision,
                  "signals": [{"name": s.name, "points": s.points,
                               "detail": s.detail} for s in assessment.signals],
                  "explanation": assessment.explain()}
        result["id"] = self.repo.save_assessment(result, self._event_dict(event))
        self.metrics.inc(f"decisions_{assessment.decision}")
        log_event(self.log, "assessed", account_id=event.account_id,
                  score=assessment.score, decision=assessment.decision)
        return result

    def assess_batch(self, items: list[dict]) -> dict:
        if not isinstance(items, list) or not items:
            raise ValidationError("batch needs a non-empty list")
        results, errors = [], []
        for item in items:
            try:
                results.append(self.assess(item))
            except Exception as exc:
                errors.append({"account_id": item.get("account_id"), "error": str(exc)})
        return {"assessed": len(results),
                "blocked": sum(r["decision"] == "block" for r in results),
                "stepped_up": sum(r["decision"] == "step_up" for r in results),
                "errors": errors, "results": results}

    def confirm_mfa(self, data: dict) -> dict:
        event = self._event_from(data)
        try:
            self.scorer.confirm_mfa(event)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc
        self.metrics.inc("mfa_confirmed")
        return {"account_id": event.account_id, "learned": True,
                "profile": self.scorer.profile_summary(event.account_id)}

    def profile(self, account_id: str) -> dict:
        summary = self.scorer.profile_summary(account_id)
        if summary is None:
            raise NotFoundError(f"no profile for account {account_id!r}")
        return summary

    def revoke_device(self, account_id: str, device_id: str) -> dict:
        if not self.scorer.revoke_device(account_id, device_id):
            raise NotFoundError(
                f"device {device_id!r} not trusted for {account_id!r}")
        return {"account_id": account_id, "revoked_device": device_id}

    def block_ip(self, ip: str, reason: str = "") -> dict:
        self.scorer.block_ip(ip)
        self.repo.block_ip(ip, reason)
        return {"blocked_ip": ip, "reason": reason}

    def unblock_ip(self, ip: str) -> dict:
        removed = self.repo.unblock_ip(ip)
        self.scorer.unblock_ip(ip)
        if not removed:
            raise NotFoundError(f"ip {ip!r} is not blocklisted")
        return {"unblocked_ip": ip}

    def trust_network(self, account_id: str, network_id: str) -> dict:
        self.scorer.trust_network(account_id, network_id)
        self.repo.trust_network(account_id, network_id)
        return {"account_id": account_id, "trusted_network": network_id}

    def list_assessments(self, **kwargs):
        return self.repo.list_assessments(**kwargs)

    def seed(self) -> dict:
        """Synthetic history for one invented user + one loud attack,
        using RFC 5737 documentation IPs. Labelled synthetic."""
        start = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)
        base = {"account_id": "synthetic-user-1", "ip": "192.0.2.10",
                "network_id": "AS64500", "device_id": "synthetic-phone",
                "latitude": 43.65, "longitude": -79.38, "success": True}
        for i in range(10):
            self.assess({**base,
                         "timestamp": (start + timedelta(days=i)).isoformat()})
        attack = self.assess({
            "account_id": "synthetic-user-1", "ip": "203.0.113.99",
            "network_id": "AS9009", "device_id": "synthetic-attacker-device",
            "latitude": 1.35, "longitude": 103.82, "success": True,
            "is_datacenter": True,
            "timestamp": (start + timedelta(days=10, hours=1)).isoformat()})
        return {"synthetic": True, "history_logins": 10,
                "attack_decision": attack["decision"],
                "attack_score": attack["score"]}

    def evaluate_synthetic(self, seed: int | None = None) -> dict:
        dataset = generate() if seed is None else generate(seed=seed)
        scorer = LoginRiskScorer()
        scorer.assess_all(dataset.history)
        assessments = scorer.assess_all(dataset.evaluation)
        metrics = evaluate(assessments)
        return {"synthetic": True, "history_events": len(dataset.history),
                "evaluation_events": len(dataset.evaluation),
                "precision": round(metrics.precision, 4),
                "recall": round(metrics.recall, 4),
                "false_positive_rate": round(metrics.false_positive_rate, 4),
                "true_positives": metrics.true_positives,
                "false_positives": metrics.false_positives,
                "true_negatives": metrics.true_negatives,
                "false_negatives": metrics.false_negatives}

    def health(self):
        return {"status": "ok", "profiles": len(self.scorer.profiles),
                **self.repo.stats()}

    def metrics_snapshot(self):
        return {**self.metrics.snapshot(), "profiles": len(self.scorer.profiles),
                **self.repo.stats()}
