"""Deterministic synthetic sign-in log with labelled attack scenarios.

All IP addresses come from the documentation ranges (RFC 5737), all users are made up.
"""
from __future__ import annotations

import csv
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

CITIES = {
    "Bengaluru": ("IN", 12.97, 77.59), "Mumbai": ("IN", 19.08, 72.88), "Delhi": ("IN", 28.61, 77.21),
    "Singapore": ("SG", 1.35, 103.82), "Frankfurt": ("DE", 50.11, 8.68), "Lagos": ("NG", 6.52, 3.38),
    "Amsterdam": ("NL", 52.37, 4.90),
}
START = datetime(2026, 12, 1, tzinfo=timezone.utc)
COLS = ["ts", "user", "outcome", "ip", "country", "city", "lat", "lon", "asn", "device", "session", "client", "roles"]


def _row(ts, user, outcome, city, ip, asn="24560", device="", session="", client="browser", roles=""):
    c, lat, lon = CITIES[city]
    return {"ts": ts.isoformat(), "user": user, "outcome": outcome, "ip": ip, "country": c, "city": city,
            "lat": lat, "lon": lon, "asn": asn, "device": device, "session": session, "client": client,
            "roles": roles}


def generate(seed: int = 7, users: int = 40, days: int = 14):
    rng = random.Random(seed)
    rows, labels = [], []
    names = [f"user{n:02d}@acme.example" for n in range(users)]
    names += ["priya@acme.example", "arjun@acme.example", "neha@acme.example", "rohan@acme.example",
              "it.admin@acme.example", "kavya@acme.example", "finance.bot@acme.example", "meera@acme.example"]
    home = {u: rng.choice(["Bengaluru", "Mumbai", "Delhi"]) for u in names}
    home["meera@acme.example"] = "Mumbai"
    sid = 0
    for day in range(days):
        for u in names:
            if u == "meera@acme.example" and day >= 8:
                continue  # travelling (see the flight below)
            for hour in (4, 9):  # 09:30 and 14:30 IST
                ts = START + timedelta(days=day, hours=hour, minutes=rng.randrange(0, 50))
                if rng.random() < 0.05:  # an honest typo or two
                    for k in range(rng.randint(1, 2)):
                        rows.append(_row(ts - timedelta(minutes=2 - k), u, "failure", home[u], f"203.0.113.{10 + names.index(u)}"))
                sid += 1
                roles = "admin" if u == "it.admin@acme.example" else ""
                rows.append(_row(ts, u, "success", home[u], f"203.0.113.{10 + names.index(u)}",
                                 device=f"dev-{u.split('@')[0]}", session=f"s{sid:06d}", roles=roles))
                if rng.random() < 0.5:
                    rows.append(_row(ts + timedelta(seconds=20), u, "mfa_ok", home[u], f"203.0.113.{10 + names.index(u)}",
                                     session=f"s{sid:06d}"))
    d8 = START + timedelta(days=8)
    # benign: a real flight Mumbai -> Singapore, 6 h apart (~650 km/h)
    rows.append(_row(d8 + timedelta(hours=1), "meera@acme.example", "success", "Mumbai", "203.0.113.200", device="dev-meera"))
    rows.append(_row(d8 + timedelta(hours=7), "meera@acme.example", "success", "Singapore", "192.0.2.200", asn="7473", device="dev-meera"))
    rows.append(_row(d8 + timedelta(days=1, hours=3), "meera@acme.example", "success", "Singapore", "192.0.2.200", asn="7473", device="dev-meera"))
    # benign: corporate VPN egress in Frankfurt (trusted CIDR)
    rows.append(_row(d8 + timedelta(hours=2), "user05@acme.example", "success", "Frankfurt", "198.51.100.20", asn="3320", device="dev-user05"))

    # A1 impossible travel
    t = d8 + timedelta(days=1, hours=5)
    rows.append(_row(t, "priya@acme.example", "success", "Bengaluru", "203.0.113.150", device="dev-priya"))
    rows.append(_row(t + timedelta(minutes=40), "priya@acme.example", "success", "Lagos", "192.0.2.41", asn="37148", device="dev-x1"))
    labels.append(("SSO01", "priya@acme.example"))
    # A2 MFA fatigue then approve
    t = d8 + timedelta(days=2, hours=16)
    for k in range(7):
        rows.append(_row(t + timedelta(minutes=k), "arjun@acme.example", "mfa_deny" if k % 2 else "mfa_timeout", "Amsterdam", "192.0.2.77", asn="9009"))
    rows.append(_row(t + timedelta(minutes=9), "arjun@acme.example", "mfa_ok", "Amsterdam", "192.0.2.77", asn="9009"))
    labels.append(("SSO02", "arjun@acme.example"))
    # A3 password spray from one IP, one hit
    t = d8 + timedelta(days=3, hours=20)
    for k, u in enumerate(names[:15] + ["neha@acme.example"]):
        rows.append(_row(t + timedelta(minutes=k), u, "failure", "Amsterdam", "192.0.2.99", asn="9009"))
    rows.append(_row(t + timedelta(minutes=17), "neha@acme.example", "success", "Amsterdam", "192.0.2.99", asn="9009", device="dev-x2"))
    labels.append(("SSO03", "neha@acme.example"))
    # A4 brute force then success
    t = d8 + timedelta(days=4, hours=21)
    for k in range(12):
        rows.append(_row(t + timedelta(seconds=40 * k), "rohan@acme.example", "failure", "Lagos", "192.0.2.13", asn="37148"))
    rows.append(_row(t + timedelta(minutes=9), "rohan@acme.example", "success", "Lagos", "192.0.2.13", asn="37148", device="dev-x3"))
    labels.append(("SSO04", "rohan@acme.example"))
    # A5 admin from a new device
    rows.append(_row(d8 + timedelta(days=2, hours=3), "it.admin@acme.example", "success", "Mumbai", "203.0.113.160",
                     device="dev-unknown-9f", roles="admin"))
    labels.append(("SSO05", "it.admin@acme.example"))
    # A6 session token replayed from another network
    t = d8 + timedelta(days=1, hours=6)
    rows.append(_row(t, "kavya@acme.example", "success", "Delhi", "203.0.113.170", device="dev-kavya", session="sess-kv-7731"))
    rows.append(_row(t + timedelta(minutes=20), "kavya@acme.example", "success", "Amsterdam", "192.0.2.55", asn="9009", session="sess-kv-7731"))
    labels.append(("SSO06", "kavya@acme.example"))
    # A7 legacy protocol
    rows.append(_row(d8 + timedelta(hours=11), "finance.bot@acme.example", "success", home["finance.bot@acme.example"],
                     "203.0.113.180", client="imap"))
    labels.append(("SSO07", "finance.bot@acme.example"))
    rows.sort(key=lambda r: r["ts"])
    return rows, labels


def write_csv(path: str | Path, rows) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=COLS)
        w.writeheader()
        w.writerows(rows)
