import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ssowatch.cli import main
from ssowatch.detect import Config, haversine_km, run
from ssowatch.events import Event, LoadError, from_csv_row, load
from ssowatch.synth import generate, write_csv

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
BLR, LOS, AMS = (12.97, 77.59), (6.52, 3.38), (52.37, 4.90)


def ev(minutes, user="a@x", outcome="success", loc=BLR, ip="203.0.113.1", **kw):
    return Event(T0 + timedelta(minutes=minutes), user, outcome, ip, kw.pop("country", "IN"), "", loc[0], loc[1], **kw)


def rules(alerts):
    return [(a.rule, a.severity) for a in alerts]


@pytest.fixture(scope="module")
def synth(tmp_path_factory):
    rows, labels = generate()
    p = tmp_path_factory.mktemp("d") / "signins.csv"
    write_csv(p, rows)
    return p, labels


def test_haversine():
    assert 7900 < haversine_km(BLR, LOS) < 8300
    assert haversine_km(BLR, BLR) == 0


def test_impossible_travel_vs_real_flight_and_vpn():
    fast = [ev(0), ev(40, loc=LOS, ip="192.0.2.4")]
    assert rules(run(fast)) == [("SSO01", "high")]
    flight = [ev(0), ev(13 * 60, loc=LOS, ip="192.0.2.4")]  # 8,000 km in 13 h
    assert run(flight) == []
    vpn = [ev(0), ev(30, loc=AMS, ip="198.51.100.7")]
    assert run(vpn, Config(trusted_cidrs=["198.51.100.0/24"])) == []
    round_trip = [ev(0), ev(40, loc=LOS, ip="192.0.2.4"), ev(80)]
    assert rules(run(round_trip)) == [("SSO01", "high")]  # return leg is the same incident


def test_mfa_fatigue_with_and_without_approval():
    pushes = [ev(k, outcome="mfa_deny") for k in range(6)]
    assert rules(run(pushes)) == [("SSO02", "high")]
    assert rules(run(pushes + [ev(12, outcome="mfa_ok")])) == [("SSO02", "critical")]
    assert run([ev(k * 30, outcome="mfa_deny") for k in range(6)]) == []  # spread out: no burst


def test_password_spray_and_hit():
    spray = [ev(k, user=f"u{k}@x", outcome="failure", ip="192.0.2.9") for k in range(12)]
    assert rules(run(spray)) == [("SSO03", "high")]
    hit = run(spray + [ev(14, user="u3@x", ip="192.0.2.9")])
    assert rules(hit) == [("SSO03", "critical")] and hit[0].user == "u3@x"
    # many tries per user from one IP is not a spray
    noisy = [ev(k, user=f"u{k % 3}@x", outcome="failure", ip="192.0.2.9") for k in range(30)]
    assert all(a.rule != "SSO03" for a in run(noisy))


def test_brute_force_thresholds():
    fails = [ev(k, outcome="failure", ip="192.0.2.5") for k in range(10)]
    assert rules(run(fails)) == [("SSO04", "medium")]
    assert rules(run(fails + [ev(11, ip="192.0.2.5")])) == [("SSO04", "high")]
    assert run(fails[:3]) == []  # a few typos


def test_new_device_admin_after_baseline_only():
    base = [ev(d * 1440, device="laptop-1", roles=("admin",)) for d in range(8)]
    assert run(base) == []
    assert rules(run(base + [ev(9 * 1440, device="new-phone", roles=("admin",))])) == [("SSO05", "high")]
    early = [ev(0, device="laptop-1", roles=("admin",)), ev(60, device="tablet", roles=("admin",))]
    assert run(early) == []  # still learning the baseline
    named = base[:-1] + [ev(9 * 1440, user="a@x", device="new")]
    assert rules(run(named, Config(admin_users=("a@x",)))) == [("SSO05", "high")]


def test_session_reuse_needs_network_change():
    same = [ev(0, session="s1", asn="1"), ev(10, ip="203.0.113.2", session="s1", asn="1")]
    assert run(same) == []  # DHCP change inside the same network
    moved = [ev(0, session="s1", asn="1"), ev(10, loc=BLR, ip="192.0.2.8", session="s1", asn="9009")]
    assert rules(run(moved)) == [("SSO06", "critical")]


def test_legacy_auth_once_per_user_protocol():
    alerts = run([ev(0, client="imap"), ev(5, client="imap"), ev(9, client="browser")])
    assert rules(alerts) == [("SSO07", "medium")]


def test_loaders_okta_and_csv(tmp_path):
    okta = [{"published": "2026-12-01T09:00:00.000Z", "eventType": "user.session.start",
             "outcome": {"result": "SUCCESS"}, "actor": {"alternateId": "A@X.example"},
             "client": {"ipAddress": "203.0.113.1", "id": "dev1",
                        "geographicalContext": {"country": "India", "city": "Pune",
                                                "geolocation": {"lat": 18.5, "lon": 73.8}}},
             "authenticationContext": {"externalSessionId": "idx1"}},
            {"published": "2026-12-01T09:01:00Z", "eventType": "user.account.update_profile",
             "outcome": {"result": "SUCCESS"}, "actor": {"alternateId": "a@x.example"}}]
    p = tmp_path / "okta.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in okta))
    evs = load(p)
    assert len(evs) == 1 and evs[0].user == "a@x.example" and evs[0].session == "idx1"
    e = from_csv_row({"Date (UTC)": "2026-12-01T09:00:00Z", "User principal name": "B@x",
                      "Status": "50126", "IP address": "192.0.2.1"})
    assert e.outcome == "failure" and e.user == "b@x"
    with pytest.raises(LoadError):
        from_csv_row({"ts": "2026-12-01T09:00:00Z", "user": "b", "outcome": "maybe"})


def test_synthetic_scenarios_all_found_without_false_positives(synth):
    path, labels = synth
    alerts = run(load(path), Config(trusted_cidrs=["198.51.100.0/24"]))
    found = {(a.rule, a.user) for a in alerts}
    for rule, user in labels:
        assert (rule, user) in found or any(r == rule and user in u for r, u in found), (rule, user)
    victims = {u for _, u in labels} | {"neha@acme.example", "rohan@acme.example"}
    assert all(a.user in victims for a in alerts)  # meera's real flight and the VPN user stay quiet


def test_cli(synth, tmp_path):
    path, _ = synth
    out = tmp_path / "a.json"
    assert main([str(path), "--trusted-cidr", "198.51.100.0/24", "--json", str(out)]) == 1
    assert {a["rule"] for a in json.loads(out.read_text())} == {f"SSO0{i}" for i in range(1, 8)}
    assert main([str(path), "--fail-on", "none", "--md", str(tmp_path / "r.md")]) == 0
    bad = tmp_path / "bad.csv"
    bad.write_text("ts,user,outcome\n2026-12-01T00:00:00Z,a,perhaps\n")
    assert main([str(bad)]) == 2
