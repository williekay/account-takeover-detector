"""Explainable login risk scoring for account-takeover detection.

Every login attempt is scored against what is known about the account
(devices, networks, hours, last location) plus short-window context that
no single account can see on its own (failure bursts, one IP trying many
accounts). Each triggered signal contributes named points, so a decision
can always be explained as a list of reasons, never just a number.

Decisions: ``allow``, ``step_up`` (challenge with MFA), ``block``.

The scorer is stateful and streaming: feed events in chronological order.
It only learns a device/network/location into an account profile from a
successful login it allowed. A blocked or stepped-up success teaches it
nothing, so an attacker cannot train the profile to trust them.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

EARTH_RADIUS_KM = 6371.0088


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance between two coordinates, in kilometres."""
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)
    a = math.sin(d_phi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(math.sqrt(a))


@dataclass(frozen=True)
class LoginEvent:
    """One login attempt.

    ``network_id`` is an ASN-like identifier for the source network, and
    ``is_tor`` / ``is_datacenter`` are flags an upstream IP-intelligence
    lookup would supply; this project treats them as inputs, it does not
    compute them. ``label_attack`` is synthetic ground truth used only for
    evaluation; the scorer never reads it.
    """

    timestamp: datetime
    account_id: str
    ip: str
    network_id: str
    device_id: str
    latitude: float
    longitude: float
    success: bool
    is_tor: bool = False
    is_datacenter: bool = False
    label_attack: bool = False

    def __post_init__(self) -> None:
        if not self.account_id or not self.ip or not self.device_id:
            raise ValueError("account_id, ip and device_id are required")
        if not -90 <= self.latitude <= 90 or not -180 <= self.longitude <= 180:
            raise ValueError("latitude/longitude out of range")


@dataclass(frozen=True)
class Signal:
    name: str
    points: int
    detail: str


@dataclass(frozen=True)
class Assessment:
    event: LoginEvent
    score: int
    decision: str  # "allow" | "step_up" | "block"
    signals: tuple[Signal, ...]

    def explain(self) -> str:
        if not self.signals:
            return f"score {self.score} -> {self.decision} (no signals)"
        reasons = "; ".join(f"{s.name} +{s.points} ({s.detail})" for s in self.signals)
        return f"score {self.score} -> {self.decision}: {reasons}"


@dataclass(frozen=True)
class RiskConfig:
    step_up_threshold: int = 35
    block_threshold: int = 70
    # Signal weights.
    impossible_travel_points: int = 40
    credential_stuffing_points: int = 30
    failed_burst_points: int = 25
    small_burst_points: int = 10
    tor_points: int = 20
    new_device_points: int = 15
    new_network_points: int = 15
    datacenter_points: int = 15
    odd_hour_points: int = 10
    new_ip_points: int = 5
    # Signal thresholds.
    max_plausible_speed_kmh: float = 900.0  # faster than a commercial flight
    min_travel_distance_km: float = 100.0  # ignore GPS/IP-geolocation jitter
    burst_window: timedelta = timedelta(minutes=30)
    burst_failures: int = 5
    small_burst_failures: int = 3
    stuffing_window: timedelta = timedelta(minutes=60)
    stuffing_distinct_accounts: int = 10
    stuffing_failures: int = 20
    min_history_logins: int = 3  # below this, profile signals stay silent
    min_history_for_hours: int = 10
    device_velocity_points: int = 20
    device_velocity_accounts: int = 5
    device_velocity_window: timedelta = timedelta(hours=1)
    blocklisted_ip_points: int = 50

    def __post_init__(self) -> None:
        if not 0 <= self.step_up_threshold < self.block_threshold <= 100:
            raise ValueError("need 0 <= step_up < block <= 100")


@dataclass
class AccountProfile:
    devices: set[str] = field(default_factory=set)
    networks: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)
    hours: Counter = field(default_factory=Counter)
    login_count: int = 0
    last_login_at: datetime | None = None
    last_latitude: float | None = None
    last_longitude: float | None = None
    device_last_seen: dict = field(default_factory=dict)
    network_last_seen: dict = field(default_factory=dict)

    def learn(self, event: LoginEvent) -> None:
        self.devices.add(event.device_id)
        self.networks.add(event.network_id)
        self.ips.add(event.ip)
        self.hours[event.timestamp.hour] += 1
        self.login_count += 1
        self.last_login_at = event.timestamp
        self.last_latitude = event.latitude
        self.last_longitude = event.longitude
        self.device_last_seen[event.device_id] = event.timestamp
        self.network_last_seen[event.network_id] = event.timestamp

    def prune_stale(self, now: datetime, max_age_days: float = 180) -> int:
        """Forget devices/networks not seen within max_age_days, so trust
        expires instead of lasting forever. Returns entries removed."""
        cutoff = now - timedelta(days=max_age_days)
        removed = 0
        for seen, known in ((self.device_last_seen, self.devices),
                            (self.network_last_seen, self.networks)):
            stale = [k for k, ts in seen.items() if ts < cutoff]
            for key in stale:
                seen.pop(key, None)
                known.discard(key)
                removed += 1
        return removed


class LoginRiskScorer:
    """Streaming scorer. Feed events in chronological order."""

    def __init__(self, config: RiskConfig | None = None) -> None:
        self.config = config or RiskConfig()
        self.profiles: dict[str, AccountProfile] = {}
        self._failures_by_account: dict[str, deque[datetime]] = defaultdict(deque)
        # ip -> deque of (timestamp, account_id, success)
        self._attempts_by_ip: dict[str, deque[tuple[datetime, str, bool]]] = defaultdict(deque)
        self._attempts_by_device: dict[str, deque[tuple[datetime, str]]] = defaultdict(deque)
        self.blocklisted_ips: set[str] = set()
        self.allowlisted_networks: dict[str, set[str]] = defaultdict(set)

    def assess(self, event: LoginEvent) -> Assessment:
        cfg = self.config
        signals: list[Signal] = []
        profile = self.profiles.get(event.account_id)
        has_history = profile is not None and profile.login_count >= cfg.min_history_logins

        if has_history:
            signals.extend(self._profile_signals(event, profile))
        signals.extend(self._context_signals(event))
        if event.is_tor:
            signals.append(Signal("tor_exit", cfg.tor_points, "source IP flagged as Tor exit"))
        if event.ip in self.blocklisted_ips:
            signals.append(Signal("blocklisted_ip", cfg.blocklisted_ip_points,
                                  "source IP is on the operator blocklist"))
        if event.network_id in self.allowlisted_networks.get(event.account_id, set()):
            signals = [s for s in signals if s.name != "new_network"]
        if event.is_datacenter:
            signals.append(Signal(
                "datacenter_ip", cfg.datacenter_points,
                "source IP flagged as datacenter/hosting range",
            ))

        score = min(100, sum(s.points for s in signals))
        if score >= cfg.block_threshold:
            decision = "block"
        elif score >= cfg.step_up_threshold:
            decision = "step_up"
        else:
            decision = "allow"
        assessment = Assessment(event=event, score=score, decision=decision,
                                signals=tuple(signals))

        self._record(event)
        if event.success and decision == "allow":
            self.profiles.setdefault(event.account_id, AccountProfile()).learn(event)
        return assessment

    def assess_all(self, events: list[LoginEvent]) -> list[Assessment]:
        return [self.assess(event) for event in events]

    def confirm_mfa(self, event: LoginEvent) -> None:
        """Learn from a login whose MFA challenge passed. This is the hook
        the original design deliberately left out: a stepped-up traveller
        who proves themselves should teach the profile, an attacker who
        cannot pass MFA never does."""
        if not event.success:
            raise ValueError("MFA confirmation needs a successful login")
        self.profiles.setdefault(event.account_id, AccountProfile()).learn(event)

    def revoke_device(self, account_id: str, device_id: str) -> bool:
        profile = self.profiles.get(account_id)
        if profile is None or device_id not in profile.devices:
            return False
        profile.devices.discard(device_id)
        profile.device_last_seen.pop(device_id, None)
        return True

    def trust_network(self, account_id: str, network_id: str) -> None:
        """Operator allowlist: this network stops counting as new."""
        self.allowlisted_networks[account_id].add(network_id)

    def block_ip(self, ip: str) -> None:
        self.blocklisted_ips.add(ip)

    def unblock_ip(self, ip: str) -> bool:
        before = len(self.blocklisted_ips)
        self.blocklisted_ips.discard(ip)
        return len(self.blocklisted_ips) < before

    def prune_stale(self, now: datetime, max_age_days: float = 180) -> int:
        return sum(p.prune_stale(now, max_age_days) for p in self.profiles.values())

    def profile_summary(self, account_id: str) -> dict | None:
        profile = self.profiles.get(account_id)
        if profile is None:
            return None
        return {"account_id": account_id, "login_count": profile.login_count,
                "devices": sorted(profile.devices),
                "networks": sorted(profile.networks),
                "ips": sorted(profile.ips),
                "active_hours": sorted(profile.hours),
                "last_login_at": (profile.last_login_at.isoformat()
                                  if profile.last_login_at else None)}

    # -- signals ---------------------------------------------------------

    def _profile_signals(self, event: LoginEvent, profile: AccountProfile) -> list[Signal]:
        cfg = self.config
        signals: list[Signal] = []

        if profile.last_login_at is not None:
            distance = haversine_km(profile.last_latitude, profile.last_longitude,
                                    event.latitude, event.longitude)
            hours = (event.timestamp - profile.last_login_at).total_seconds() / 3600
            if distance >= cfg.min_travel_distance_km:
                speed = distance / hours if hours > 0 else float("inf")
                if speed > cfg.max_plausible_speed_kmh:
                    signals.append(Signal(
                        "impossible_travel", cfg.impossible_travel_points,
                        f"{distance:,.0f} km in {max(hours, 0):.1f} h "
                        f"({speed:,.0f} km/h) since last login",
                    ))

        if event.device_id not in profile.devices:
            signals.append(Signal("new_device", cfg.new_device_points,
                                  f"device {event.device_id} never seen for this account"))
        if event.network_id not in profile.networks:
            signals.append(Signal("new_network", cfg.new_network_points,
                                  f"network {event.network_id} never seen for this account"))
        if event.ip not in profile.ips:
            signals.append(Signal("new_ip", cfg.new_ip_points,
                                  f"IP {event.ip} never seen for this account"))

        if profile.login_count >= cfg.min_history_for_hours:
            hour = event.timestamp.hour
            nearby = sum(profile.hours[(hour + delta) % 24] for delta in (-1, 0, 1))
            if nearby == 0:
                signals.append(Signal(
                    "odd_hour", cfg.odd_hour_points,
                    f"login at {hour:02d}:00 UTC, account has never logged in near this hour",
                ))
        return signals

    def _context_signals(self, event: LoginEvent) -> list[Signal]:
        cfg = self.config
        signals: list[Signal] = []

        failures = self._failures_by_account[event.account_id]
        self._prune(failures, event.timestamp - cfg.burst_window)
        if len(failures) >= cfg.burst_failures:
            signals.append(Signal(
                "failed_burst", cfg.failed_burst_points,
                f"{len(failures)} failed attempts on this account in the "
                f"previous {cfg.burst_window.seconds // 60} minutes",
            ))
        elif len(failures) >= cfg.small_burst_failures:
            signals.append(Signal(
                "failed_burst", cfg.small_burst_points,
                f"{len(failures)} failed attempts on this account in the "
                f"previous {cfg.burst_window.seconds // 60} minutes",
            ))

        attempts = self._attempts_by_ip[event.ip]
        cutoff = event.timestamp - cfg.stuffing_window
        while attempts and attempts[0][0] < cutoff:
            attempts.popleft()
        distinct_accounts = {account for _, account, _ in attempts}
        ip_failures = sum(1 for _, _, success in attempts if not success)
        if (len(distinct_accounts) >= cfg.stuffing_distinct_accounts
                or ip_failures >= cfg.stuffing_failures):
            signals.append(Signal(
                "credential_stuffing", cfg.credential_stuffing_points,
                f"source IP tried {len(distinct_accounts)} distinct accounts "
                f"({ip_failures} failures) in the previous "
                f"{cfg.stuffing_window.seconds // 60} minutes",
            ))
        device_attempts = self._attempts_by_device[event.device_id]
        device_cutoff = event.timestamp - cfg.device_velocity_window
        while device_attempts and device_attempts[0][0] < device_cutoff:
            device_attempts.popleft()
        device_accounts = {account for _, account in device_attempts}
        if len(device_accounts) >= cfg.device_velocity_accounts:
            signals.append(Signal(
                "device_velocity", cfg.device_velocity_points,
                f"device tried {len(device_accounts)} distinct accounts in "
                f"the previous {cfg.device_velocity_window.seconds // 60} minutes"))
        return signals

    # -- bookkeeping -----------------------------------------------------

    @staticmethod
    def _prune(timestamps: deque[datetime], cutoff: datetime) -> None:
        while timestamps and timestamps[0] < cutoff:
            timestamps.popleft()

    def _record(self, event: LoginEvent) -> None:
        self._attempts_by_ip[event.ip].append(
            (event.timestamp, event.account_id, event.success))
        self._attempts_by_device[event.device_id].append(
            (event.timestamp, event.account_id))
        if not event.success:
            self._failures_by_account[event.account_id].append(event.timestamp)


@dataclass(frozen=True)
class Metrics:
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.true_positives + self.false_negatives
        return self.true_positives / denom if denom else 0.0

    @property
    def false_positive_rate(self) -> float:
        denom = self.false_positives + self.true_negatives
        return self.false_positives / denom if denom else 0.0


def evaluate(assessments: list[Assessment]) -> Metrics:
    """Confusion matrix over successful logins, flagged = step_up or block.

    Failed attempts are context, not outcomes: nobody takes over an
    account with a login that failed, so only successes are scored here.
    """
    tp = fp = tn = fn = 0
    for assessment in assessments:
        if not assessment.event.success:
            continue
        flagged = assessment.decision != "allow"
        if assessment.event.label_attack and flagged:
            tp += 1
        elif assessment.event.label_attack:
            fn += 1
        elif flagged:
            fp += 1
        else:
            tn += 1
    return Metrics(tp, fp, tn, fn)
