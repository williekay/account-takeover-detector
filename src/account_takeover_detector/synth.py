"""Seeded synthetic login events with labelled account-takeover patterns.

Everything here is synthetic: invented users, documentation-range IPs
(198.51.100.0/24 and 203.0.113.0/24, RFC 5737), and attack patterns I
injected on purpose so ground truth is known. A history period of normal
logins builds each account profile; the evaluation period mixes normal
logins (including legitimate travel, new phones, and typo failures) with
four takeover patterns:

1. Credential stuffing: one datacenter IP fails against many accounts,
   then succeeds on a victim from another continent.
2. Impossible travel: a success an hour after the victim's own login,
   from a city no flight could reach in time.
3. Failure burst over Tor: repeated failures on one account, then a
   success from a Tor exit at an odd hour.
4. Low-and-slow: a residential-proxy style login from a nearby city at a
   normal hour, sometimes even on the victim's own ISP network. This is
   the pattern I expect the scorer to partly miss, and it does.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .detector import LoginEvent

# name -> (latitude, longitude)
CITIES = {
    "Windsor": (42.3149, -83.0364),
    "Toronto": (43.6532, -79.3832),
    "Montreal": (45.5017, -73.5673),
    "Calgary": (51.0447, -114.0719),
    "Vancouver": (49.2827, -123.1207),
    "New York": (40.7128, -74.0060),
    "Frankfurt": (50.1109, 8.6821),
    "Lagos": (6.5244, 3.3792),
    "Singapore": (1.3521, 103.8198),
    "Sydney": (-33.8688, 151.2093),
    "Sao Paulo": (-23.5505, -46.6333),
}
HOME_CITIES = ["Windsor", "Toronto", "Montreal", "Calgary", "Vancouver"]
FAR_CITIES = ["Frankfurt", "Lagos", "Singapore", "Sydney", "Sao Paulo"]
NEARBY = {"Windsor": "Toronto", "Toronto": "Montreal", "Montreal": "Toronto",
          "Calgary": "Vancouver", "Vancouver": "Calgary"}

START = datetime(2026, 1, 5, tzinfo=timezone.utc)  # a Monday


@dataclass
class SyntheticUser:
    account_id: str
    home_city: str
    devices: list[str]
    networks: list[str]
    home_ip: str
    work_ip: str
    active_start_hour: int  # UTC hour the user's day roughly begins


@dataclass(frozen=True)
class SyntheticDataset:
    history: list[LoginEvent]
    evaluation: list[LoginEvent]


def _users(rng: random.Random, count: int) -> list[SyntheticUser]:
    users = []
    for i in range(count):
        users.append(SyntheticUser(
            account_id=f"user-{i:03d}",
            home_city=HOME_CITIES[i % len(HOME_CITIES)],
            devices=[f"dev-{i:03d}-phone", f"dev-{i:03d}-laptop"],
            networks=[f"AS{1000 + i % 7}", f"AS{2000 + i % 5}"],
            home_ip=f"198.51.100.{10 + i}",
            work_ip=f"198.51.101.{10 + i}",
            active_start_hour=rng.randint(11, 15),
        ))
    return users


@dataclass
class _DayContext:
    """Where the user is today. All of a day's logins share it, so a
    legitimate trip does not teleport the user home the same evening."""
    city: str
    network: str
    ip: str
    device: str | None = None  # set when the whole day is on a new phone
    odd_hours: bool = False


def _day_context(rng: random.Random, user: SyntheticUser, *, varied: bool) -> _DayContext:
    ctx = _DayContext(city=user.home_city, network=user.networks[0], ip=user.home_ip)
    if not varied:
        return ctx
    roll = rng.random()
    if roll < 0.03:  # legitimate trip: hotel network in another city, all day
        ctx.city = rng.choice([c for c in HOME_CITIES + ["New York"] if c != user.home_city])
        ctx.network = f"AS{3000 + rng.randint(0, 40)}"
        ctx.ip = f"198.51.102.{rng.randint(2, 250)}"
        if rng.random() < 0.25:  # ...with a brand-new phone, keeping odd hours
            ctx.device = f"dev-{user.account_id}-newphone"
            ctx.odd_hours = True
    elif roll < 0.05:  # new phone at home
        ctx.device = f"dev-{user.account_id}-newphone"
    return ctx


def _normal_login(rng: random.Random, user: SyntheticUser, day: datetime,
                  ctx: _DayContext, *, varied: bool) -> list[LoginEvent]:
    """One normal successful login, sometimes preceded by typo failures."""
    if ctx.odd_hours or (varied and rng.random() < 0.02):  # up unusually late
        hour = (user.active_start_hour - 4) % 24
    else:
        hour = (user.active_start_hour + rng.randint(0, 13)) % 24
    when = day + timedelta(hours=hour, minutes=rng.randint(0, 59))
    device = ctx.device or rng.choice(user.devices)
    network, ip = ctx.network, ctx.ip
    if ctx.city == user.home_city and rng.random() < 0.25:
        network, ip = user.networks[1], user.work_ip  # known from history
    elif varied and ctx.city == user.home_city and rng.random() < 0.10:
        ip = f"198.51.100.{rng.randint(150, 250)}"  # ISP rotated the home IP

    lat, lon = CITIES[ctx.city]
    events: list[LoginEvent] = []
    typo_roll = rng.random()
    typos = rng.randint(3, 4) if typo_roll < 0.01 else rng.randint(1, 2) if typo_roll < 0.09 else 0
    for k in range(typos):
        events.append(LoginEvent(
            timestamp=when - timedelta(minutes=typos - k), account_id=user.account_id,
            ip=ip, network_id=network, device_id=device, latitude=lat, longitude=lon,
            success=False,
        ))
    events.append(LoginEvent(
        timestamp=when, account_id=user.account_id, ip=ip, network_id=network,
        device_id=device, latitude=lat, longitude=lon, success=True,
    ))
    return events


def _attack_events(rng: random.Random, users: list[SyntheticUser],
                   eval_start: datetime) -> list[LoginEvent]:
    events: list[LoginEvent] = []
    victims = rng.sample(users, 28)
    cursor = eval_start + timedelta(hours=6)

    def advance(hours: float) -> datetime:
        nonlocal cursor
        cursor += timedelta(hours=hours)
        return cursor

    # 1. Credential stuffing campaigns: 6, each failing against 25 accounts
    #    from one datacenter IP before succeeding on the victim.
    for campaign in range(6):
        victim = victims[campaign]
        ip = f"203.0.113.{20 + campaign}"
        city = FAR_CITIES[campaign % len(FAR_CITIES)]
        lat, lon = CITIES[city]
        start = advance(rng.uniform(3, 5))
        targets = rng.sample([u for u in users if u is not victim], 25)
        for k, target in enumerate(targets):
            events.append(LoginEvent(
                timestamp=start + timedelta(seconds=40 * k), account_id=target.account_id,
                ip=ip, network_id="AS9009", device_id="dev-attacker",
                latitude=lat, longitude=lon, success=False,
                is_datacenter=True, label_attack=True,
            ))
        events.append(LoginEvent(
            timestamp=start + timedelta(minutes=22), account_id=victim.account_id,
            ip=ip, network_id="AS9009", device_id="dev-attacker",
            latitude=lat, longitude=lon, success=True,
            is_datacenter=True, label_attack=True,
        ))

    cursor = eval_start + timedelta(hours=30)
    # 2. Impossible travel: victim logs in at home, attacker succeeds from
    #    another continent 50 minutes later.
    for k in range(8):
        victim = victims[6 + k]
        when = advance(rng.uniform(2, 4))
        home_lat, home_lon = CITIES[victim.home_city]
        events.append(LoginEvent(
            timestamp=when, account_id=victim.account_id, ip=victim.home_ip,
            network_id=victim.networks[0], device_id=victim.devices[0],
            latitude=home_lat, longitude=home_lon, success=True,
        ))
        city = FAR_CITIES[(k + 2) % len(FAR_CITIES)]
        lat, lon = CITIES[city]
        events.append(LoginEvent(
            timestamp=when + timedelta(minutes=50), account_id=victim.account_id,
            ip=f"203.0.113.{80 + k}", network_id=f"AS{7000 + k}",
            device_id="dev-attacker", latitude=lat, longitude=lon,
            success=True, label_attack=True,
        ))

    cursor = eval_start + timedelta(hours=12)
    # 3. Failure burst over Tor at an odd hour.
    for k in range(6):
        victim = victims[14 + k]
        day = advance(rng.uniform(1, 3)).replace(hour=0, minute=0)
        when = day + timedelta(hours=(victim.active_start_hour - 4) % 24,
                               minutes=rng.randint(0, 30))
        if when < cursor:
            when += timedelta(days=1)
        cursor = when
        lat, lon = CITIES[FAR_CITIES[(k + 1) % len(FAR_CITIES)]]
        ip = f"203.0.113.{120 + k}"
        for j in range(8):
            events.append(LoginEvent(
                timestamp=when - timedelta(minutes=10 - j), account_id=victim.account_id,
                ip=ip, network_id="AS9009", device_id="dev-attacker",
                latitude=lat, longitude=lon, success=False,
                is_tor=True, label_attack=True,
            ))
        events.append(LoginEvent(
            timestamp=when, account_id=victim.account_id, ip=ip, network_id="AS9009",
            device_id="dev-attacker", latitude=lat, longitude=lon,
            success=True, is_tor=True, label_attack=True,
        ))

    cursor = eval_start + timedelta(hours=24)
    # 4. Low-and-slow: nearby city, normal hour, no failures first. Half
    #    come through a residential proxy on the victim's own ISP network.
    for k in range(8):
        victim = victims[20 + k]
        day = advance(rng.uniform(1, 3)).replace(hour=0, minute=0)
        when = day + timedelta(hours=(victim.active_start_hour + 3) % 24,
                               minutes=rng.randint(0, 59))
        if when < cursor:
            when += timedelta(days=1)
        cursor = when
        lat, lon = CITIES[NEARBY[victim.home_city]]
        network = victim.networks[0] if k % 2 == 0 else f"AS{8000 + k}"
        events.append(LoginEvent(
            timestamp=when, account_id=victim.account_id,
            ip=f"198.51.103.{30 + k}", network_id=network,
            device_id="dev-attacker", latitude=lat, longitude=lon,
            success=True, label_attack=True,
        ))
    return events


def generate(seed: int = 20260105, user_count: int = 60,
             history_days: int = 21, eval_days: int = 9) -> SyntheticDataset:
    """Deterministic synthetic dataset: history to learn from, then a
    labelled evaluation period of normal logins plus injected takeovers."""
    rng = random.Random(seed)
    users = _users(rng, user_count)

    history: list[LoginEvent] = []
    for day_offset in range(history_days):
        day = START + timedelta(days=day_offset)
        for user in users:
            ctx = _day_context(rng, user, varied=False)
            for _ in range(rng.randint(1, 3)):
                history.extend(_normal_login(rng, user, day, ctx, varied=False))

    eval_start = START + timedelta(days=history_days)
    evaluation: list[LoginEvent] = []
    for day_offset in range(eval_days):
        day = eval_start + timedelta(days=day_offset)
        for user in users:
            ctx = _day_context(rng, user, varied=True)
            for _ in range(rng.randint(1, 3)):
                evaluation.extend(_normal_login(rng, user, day, ctx, varied=True))
    evaluation.extend(_attack_events(rng, users, eval_start))

    history.sort(key=lambda e: e.timestamp)
    evaluation.sort(key=lambda e: e.timestamp)
    return SyntheticDataset(history=history, evaluation=evaluation)
