"""Normalised sign-in events and loaders for Okta-style JSON and Entra-style CSV exports."""
from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

# outcome values after normalisation
SUCCESS, FAILURE = "success", "failure"
MFA_DENY, MFA_TIMEOUT, MFA_OK = "mfa_deny", "mfa_timeout", "mfa_ok"


@dataclass(frozen=True)
class Event:
    ts: datetime
    user: str
    outcome: str
    ip: str = ""
    country: str = ""
    city: str = ""
    lat: float | None = None
    lon: float | None = None
    asn: str = ""
    device: str = ""
    session: str = ""
    client: str = ""  # e.g. browser, imap, pop3, smtp, activesync
    roles: tuple[str, ...] = ()


class LoadError(ValueError):
    pass


def parse_ts(v: str) -> datetime:
    try:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError as e:
        raise LoadError(f"bad timestamp {v!r}") from e
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _f(v):
    try:
        return float(v) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None


# --- Okta System Log style --------------------------------------------------
_OKTA_OUTCOME = {
    ("user.session.start", "SUCCESS"): SUCCESS,
    ("user.session.start", "FAILURE"): FAILURE,
    ("user.authentication.auth_via_mfa", "SUCCESS"): MFA_OK,
    ("user.authentication.auth_via_mfa", "FAILURE"): MFA_DENY,
    ("system.push.send_factor_verify_push", "FAILURE"): MFA_TIMEOUT,
    ("user.mfa.okta_verify.deny_push", "FAILURE"): MFA_DENY,
    ("user.mfa.okta_verify.deny_push", "SUCCESS"): MFA_DENY,
}


def from_okta(rec: dict) -> Event | None:
    key = (rec.get("eventType"), (rec.get("outcome") or {}).get("result"))
    outcome = _OKTA_OUTCOME.get(key)
    if outcome is None:
        return None
    client = rec.get("client") or {}
    geo = (client.get("geographicalContext") or {})
    point = geo.get("geolocation") or {}
    actor = rec.get("actor") or {}
    ctx = rec.get("authenticationContext") or {}
    dbg = ((rec.get("debugContext") or {}).get("debugData") or {})
    return Event(
        ts=parse_ts(rec["published"]),
        user=(actor.get("alternateId") or actor.get("id") or "").lower(),
        outcome=outcome,
        ip=client.get("ipAddress") or "",
        country=geo.get("country") or "",
        city=geo.get("city") or "",
        lat=_f(point.get("lat")), lon=_f(point.get("lon")),
        asn=str((rec.get("securityContext") or {}).get("asNumber") or ""),
        device=client.get("id") or dbg.get("deviceFingerprint") or "",
        session=ctx.get("externalSessionId") or "",
        client=(client.get("userAgent") or {}).get("browser", "") or ctx.get("authenticationProvider", ""),
        roles=tuple(dbg.get("roles", "").split(",")) if dbg.get("roles") else (),
    )


# --- generic / Entra-style CSV ---------------------------------------------
_CSV_OUTCOME = {"success": SUCCESS, "0": SUCCESS, "failure": FAILURE, "fail": FAILURE,
                "mfa_deny": MFA_DENY, "mfa_denied": MFA_DENY, "mfa_timeout": MFA_TIMEOUT,
                "mfa_ok": MFA_OK, "mfa_success": MFA_OK}
_CSV_COLS = {
    "ts": ["ts", "timestamp", "date (utc)", "createddatetime", "time"],
    "user": ["user", "userprincipalname", "username", "user principal name"],
    "outcome": ["outcome", "status", "result"],
    "ip": ["ip", "ipaddress", "ip address"],
    "country": ["country", "location country"],
    "city": ["city", "location city"],
    "lat": ["lat", "latitude"], "lon": ["lon", "longitude"],
    "asn": ["asn", "autonomous system number"],
    "device": ["device", "deviceid", "device id"],
    "session": ["session", "sessionid", "session id", "correlation id"],
    "client": ["client", "clientapp", "client app"],
    "roles": ["roles"],
}


def _col(row: dict, field: str):
    for name in _CSV_COLS[field]:
        for k, v in row.items():
            if k and k.strip().lower() == name:
                return v
    return None


def from_csv_row(row: dict) -> Event:
    raw = (_col(row, "outcome") or "").strip().lower()
    if raw not in _CSV_OUTCOME:
        # Entra exports an error code: anything but 0 is a failed sign-in
        outcome = FAILURE if raw.isdigit() else None
        if outcome is None:
            raise LoadError(f"unknown outcome {raw!r}")
    else:
        outcome = _CSV_OUTCOME[raw]
    ts, user = _col(row, "ts"), _col(row, "user")
    if not ts or not user:
        raise LoadError("row needs a timestamp and a user")
    roles = _col(row, "roles") or ""
    return Event(parse_ts(ts), user.strip().lower(), outcome, _col(row, "ip") or "",
                 _col(row, "country") or "", _col(row, "city") or "",
                 _f(_col(row, "lat")), _f(_col(row, "lon")), _col(row, "asn") or "",
                 _col(row, "device") or "", _col(row, "session") or "",
                 (_col(row, "client") or "").lower(),
                 tuple(r.strip() for r in roles.replace(";", ",").split(",") if r.strip()))


def load(path: str | Path) -> list[Event]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    events: list[Event] = []
    if p.suffix.lower() == ".csv":
        for n, row in enumerate(csv.DictReader(text.splitlines()), start=2):
            try:
                events.append(from_csv_row(row))
            except LoadError as e:
                raise LoadError(f"{p}:{n}: {e}") from None
    else:
        records = json.loads(text) if text.lstrip().startswith("[") else \
            [json.loads(ln) for ln in text.splitlines() if ln.strip()]
        for r in records:
            ev = from_okta(r)
            if ev:
                events.append(ev)
    return sorted(events, key=lambda e: (e.ts, e.user))
