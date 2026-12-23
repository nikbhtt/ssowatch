"""Detections. Every threshold lives in Config so it can be tuned per tenant."""
from __future__ import annotations

import ipaddress
import math
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import timedelta

from .events import FAILURE, MFA_DENY, MFA_OK, MFA_TIMEOUT, SUCCESS, Event

LEGACY_CLIENTS = {"imap", "pop", "pop3", "smtp", "activesync", "exchange activesync",
                  "authenticated smtp", "other clients", "mapi", "ews"}


@dataclass
class Config:
    max_kmh: float = 900.0            # faster than a commercial flight
    min_travel_km: float = 500.0      # ignore short hops (mobile networks, geo-IP error)
    trusted_cidrs: list[str] = field(default_factory=list)  # VPN / office egress
    mfa_burst: int = 5
    mfa_window_min: int = 10
    mfa_accept_after_min: int = 30
    spray_users: int = 10
    spray_window_min: int = 30
    spray_max_per_user: int = 3
    brute_failures: int = 10
    brute_window_min: int = 15
    admin_roles: tuple[str, ...] = ("admin", "super_admin", "global administrator", "org_admin")
    admin_users: tuple[str, ...] = ()
    baseline_days: int = 7
    session_reuse_window_min: int = 120


@dataclass
class Alert:
    rule: str
    severity: str
    user: str
    ts: str
    title: str
    evidence: str

    def to_dict(self) -> dict:
        return asdict(self)


def haversine_km(a, b) -> float:
    lat1, lon1, lat2, lon2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371.0 * math.asin(math.sqrt(h))


def _trusted(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


def _where(e: Event) -> str:
    return f"{e.city or '?'}, {e.country or '?'} ({e.ip})"


def impossible_travel(events, cfg: Config):
    nets = [ipaddress.ip_network(c, strict=False) for c in cfg.trusted_cidrs]
    last: dict[str, Event] = {}
    flagged: dict[str, tuple[Event, Event]] = {}  # user -> (origin, suspicious destination)
    for e in events:
        if e.outcome != SUCCESS or e.lat is None or e.lon is None or _trusted(e.ip, nets):
            continue
        prev = last.get(e.user)
        last[e.user] = e
        if not prev:
            continue
        km = haversine_km((prev.lat, prev.lon), (e.lat, e.lon))
        hours = max((e.ts - prev.ts).total_seconds() / 3600, 1 / 60)
        if e.user in flagged:
            origin, dest = flagged.pop(e.user)
            # the jump back to where the user was before is the same incident, not a new one
            if prev is dest and haversine_km((origin.lat, origin.lon), (e.lat, e.lon)) < cfg.min_travel_km:
                continue
        if km >= cfg.min_travel_km and km / hours > cfg.max_kmh:
            flagged[e.user] = (prev, e)
            yield Alert("SSO01", "high", e.user, e.ts.isoformat(), "Impossible travel",
                        f"{_where(prev)} at {prev.ts:%H:%M} then {_where(e)} at {e.ts:%H:%M}: "
                        f"{km:,.0f} km in {hours * 60:.0f} min ({km / hours:,.0f} km/h)")


def mfa_fatigue(events, cfg: Config):
    by_user = defaultdict(list)
    for e in events:
        if e.outcome in (MFA_DENY, MFA_TIMEOUT, MFA_OK):
            by_user[e.user].append(e)
    win = timedelta(minutes=cfg.mfa_window_min)
    for user, evs in by_user.items():
        i = 0
        while i < len(evs):
            burst = [x for x in evs[i:] if x.outcome != MFA_OK and x.ts - evs[i].ts <= win]
            if evs[i].outcome != MFA_OK and len(burst) >= cfg.mfa_burst:
                end = burst[-1].ts
                accepted = next((x for x in evs if x.outcome == MFA_OK and
                                 end <= x.ts <= end + timedelta(minutes=cfg.mfa_accept_after_min)), None)
                sev, title = ("critical", "MFA fatigue followed by an approved push") if accepted else \
                             ("high", "MFA push bombing")
                ev = f"{len(burst)} denied/timed-out pushes in {(end - evs[i].ts).seconds // 60} min"
                if accepted:
                    ev += f", then approved at {accepted.ts:%H:%M} from {_where(accepted)}"
                yield Alert("SSO02", sev, user, evs[i].ts.isoformat(), title, ev)
                skip_to = end
                while i < len(evs) and evs[i].ts <= skip_to:
                    i += 1
                continue
            i += 1


def password_spray(events, cfg: Config):
    by_ip = defaultdict(list)
    for e in events:
        if e.outcome == FAILURE and e.ip:
            by_ip[e.ip].append(e)
    win = timedelta(minutes=cfg.spray_window_min)
    for ip, evs in by_ip.items():
        i = 0
        while i < len(evs):
            window = [x for x in evs[i:] if x.ts - evs[i].ts <= win]
            per_user = defaultdict(int)
            for x in window:
                per_user[x.user] += 1
            if len(per_user) >= cfg.spray_users and max(per_user.values()) <= cfg.spray_max_per_user:
                hit = sorted({x.user for x in events if x.ip == ip and x.outcome == SUCCESS
                              and evs[i].ts <= x.ts <= window[-1].ts + win})
                sev = "critical" if hit else "high"
                ev = f"{len(window)} failures against {len(per_user)} accounts from {ip} in {cfg.spray_window_min} min"
                if hit:
                    ev += f"; successful sign-in for {', '.join(hit)}"
                yield Alert("SSO03", sev, ", ".join(hit) or "*", evs[i].ts.isoformat(), "Password spray", ev)
                end = window[-1].ts
                while i < len(evs) and evs[i].ts <= end:
                    i += 1
                continue
            i += 1


def brute_force(events, cfg: Config):
    by_user = defaultdict(list)
    for e in events:
        if e.outcome in (FAILURE, SUCCESS):
            by_user[e.user].append(e)
    win = timedelta(minutes=cfg.brute_window_min)
    for user, evs in by_user.items():
        fails = [e for e in evs if e.outcome == FAILURE]
        i = 0
        while i < len(fails):
            window = [x for x in fails[i:] if x.ts - fails[i].ts <= win]
            if len(window) >= cfg.brute_failures:
                end = window[-1].ts
                ok = next((x for x in evs if x.outcome == SUCCESS and end <= x.ts <= end + win), None)
                ips = sorted({x.ip for x in window})
                ev = f"{len(window)} failed sign-ins in {cfg.brute_window_min} min from {', '.join(ips[:3])}"
                if ok:
                    ev += f"; then success from {_where(ok)}"
                yield Alert("SSO04", "high" if ok else "medium", user, fails[i].ts.isoformat(),
                            "Brute force" + (" followed by success" if ok else ""), ev)
                while i < len(fails) and fails[i].ts <= end:
                    i += 1
                continue
            i += 1


def new_device_admin(events, cfg: Config):
    if not events:
        return
    cutoff = events[0].ts + timedelta(days=cfg.baseline_days)
    seen = defaultdict(set)
    admin_roles = {r.lower() for r in cfg.admin_roles}
    admins = {u.lower() for u in cfg.admin_users}
    for e in events:
        if e.outcome != SUCCESS or not e.device:
            continue
        is_admin = e.user in admins or bool({r.lower() for r in e.roles} & admin_roles)
        if e.ts >= cutoff and is_admin and e.device not in seen[e.user]:
            yield Alert("SSO05", "high", e.user, e.ts.isoformat(), "Admin sign-in from a new device",
                        f"device {e.device} not seen in the {cfg.baseline_days}-day baseline; {_where(e)}")
        seen[e.user].add(e.device)


def session_reuse(events, cfg: Config):
    first: dict[str, Event] = {}
    flagged = set()
    for e in events:
        if not e.session or e.outcome not in (SUCCESS, MFA_OK):
            continue
        f = first.setdefault(e.session, e)
        if f is e or e.session in flagged:
            continue
        moved = (f.asn and e.asn and f.asn != e.asn) or (f.country and e.country and f.country != e.country)
        if e.ip != f.ip and moved and e.ts - f.ts <= timedelta(minutes=cfg.session_reuse_window_min):
            flagged.add(e.session)
            yield Alert("SSO06", "critical", e.user, e.ts.isoformat(), "Session token reused from another network",
                        f"session {e.session[:12]}… started at {_where(f)} (AS{f.asn or '?'}), "
                        f"reused at {_where(e)} (AS{e.asn or '?'}) {int((e.ts - f.ts).total_seconds() // 60)} min later")


def legacy_auth(events, cfg: Config):
    seen = set()
    for e in events:
        if e.outcome == SUCCESS and e.client.lower() in LEGACY_CLIENTS and (e.user, e.client) not in seen:
            seen.add((e.user, e.client))
            yield Alert("SSO07", "medium", e.user, e.ts.isoformat(), "Legacy authentication succeeded",
                        f"{e.client} sign-in from {_where(e)}: legacy protocols bypass MFA")


DETECTORS = [impossible_travel, mfa_fatigue, password_spray, brute_force, new_device_admin,
             session_reuse, legacy_auth]


def run(events: list[Event], cfg: Config | None = None) -> list[Alert]:
    cfg = cfg or Config()
    events = sorted(events, key=lambda e: e.ts)
    alerts = [a for d in DETECTORS for a in d(events, cfg)]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(alerts, key=lambda a: (order[a.severity], a.ts))
