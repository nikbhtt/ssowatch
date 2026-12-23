"""ssowatch: detect account-takeover patterns in IdP sign-in exports."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

from .detect import Config, run
from .events import LoadError, load

SEV = ["low", "medium", "high", "critical"]


def to_markdown(alerts, n_events: int) -> str:
    c = Counter(a.severity for a in alerts)
    lines = ["# ssowatch report", "", f"{n_events} sign-in events, {len(alerts)} alerts: " +
             (", ".join(f"{s} {c[s]}" for s in reversed(SEV) if c[s]) or "none"), ""]
    if alerts:
        lines += ["| Rule | Severity | Time (UTC) | User | Alert | Evidence |", "|---|---|---|---|---|---|"]
        for a in alerts:
            lines.append(f"| {a.rule} | {a.severity} | {a.ts[:16].replace('T', ' ')} | {a.user} | {a.title} | {a.evidence} |")
        lines += ["", "## First steps", "",
                  "- **Critical / high:** revoke the user's sessions and refresh tokens, reset the password, "
                  "re-register MFA, and review what the session accessed.",
                  "- **SSO03 spray:** block the source IP, and check every account that succeeded from it.",
                  "- **SSO07 legacy auth:** disable basic authentication for the protocol or the account."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ssowatch", description=__doc__)
    ap.add_argument("logs", nargs="+", help="Okta System Log JSON/JSONL or sign-in CSV exports")
    ap.add_argument("--trusted-cidr", action="append", default=[], help="VPN or office egress range")
    ap.add_argument("--admin-user", action="append", default=[])
    ap.add_argument("--max-kmh", type=float, default=900.0)
    ap.add_argument("--baseline-days", type=int, default=7)
    ap.add_argument("--md")
    ap.add_argument("--json")
    ap.add_argument("--fail-on", choices=SEV + ["none"], default="high")
    a = ap.parse_args(argv)
    try:
        events = [e for p in a.logs for e in load(p)]
    except (LoadError, OSError, ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    cfg = Config(max_kmh=a.max_kmh, trusted_cidrs=a.trusted_cidr, admin_users=tuple(a.admin_user),
                 baseline_days=a.baseline_days)
    alerts = run(events, cfg)
    md = to_markdown(alerts, len(events))
    if a.md:
        open(a.md, "w", encoding="utf-8").write(md)
    if a.json:
        open(a.json, "w", encoding="utf-8").write(json.dumps([x.to_dict() for x in alerts], indent=2) + "\n")
    if not a.md and not a.json:
        print(md)
    if a.fail_on == "none":
        return 0
    return 1 if any(SEV.index(x.severity) >= SEV.index(a.fail_on) for x in alerts) else 0


if __name__ == "__main__":
    raise SystemExit(main())
