# ssowatch

[![CI](https://github.com/nikbhtt/ssowatch/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/ssowatch/actions/workflows/ci.yml)

**Find account takeover in your identity provider's sign-in logs.** ssowatch reads Okta System Log exports (JSON or JSONL) or sign-in CSV exports, such as Entra ID's. It flags the patterns that come before most SSO compromises, and each alert explains itself.

| Rule | Severity | Detects |
|---|---|---|
| SSO01 | high | **Impossible travel.** Two successful sign-ins further apart than a plane could fly (default 900 km/h, at least 500 km). Trusted VPN or office ranges (`--trusted-cidr`) are skipped, and the return leg of the same trip isn't reported twice. |
| SSO02 | high / **critical** | **MFA fatigue.** 5 or more denied or timed-out pushes within 10 minutes. Critical if a push is approved in the next 30 minutes. |
| SSO03 | high / **critical** | **Password spray.** One IP fails against 10 or more accounts within 30 minutes, with 3 or fewer tries per account. Critical if any account then signs in successfully from that IP. |
| SSO04 | medium / high | **Brute force.** 10 or more failures for one user within 15 minutes. High if a success follows. |
| SSO05 | high | **An admin signs in from a new device** after the baseline period (default 7 days). Admins are recognised by role or by `--admin-user`. |
| SSO06 | **critical** | **Session token reuse.** The same session id is used from a different network (ASN or country) within 2 hours. This is the sign of a stolen cookie or an adversary-in-the-middle phishing kit. |
| SSO07 | medium | **Legacy authentication succeeded** (IMAP, POP, SMTP, ActiveSync). These protocols bypass MFA. |

Every threshold is in `ssowatch.detect.Config`.

## Use

```bash
pip install -e .
ssowatch okta_syslog.jsonl entra_signins.csv --trusted-cidr 198.51.100.0/24 \
    --admin-user breakglass@corp.example --md report.md --json alerts.json
```

The exit code is `1` when an alert reaches `--fail-on` (default `high`), so you can schedule it and page on failure. Exit code `2` means an input can't be read.

### Input formats

- **Okta System Log** (`/api/v1/logs` output, JSON array or JSONL). It uses:
  - `user.session.start` for passwords;
  - `user.authentication.auth_via_mfa` and the Okta Verify push deny/timeout events for MFA;
  - client IP, geolocation, ASN, device id and `externalSessionId`.
- **CSV.** Column names are matched case-insensitively, including the Entra export names: `Date (UTC)`, `User principal name`, `Status`, `IP address`, `Latitude`, `Longitude`, `Device ID`, `Session ID`, `Client app`. A numeric status that isn't 0 counts as a failure. A generic layout also works: `ts,user,outcome,ip,country,city,lat,lon,asn,device,session,client,roles`.

## Example

`python examples/make_examples.py` writes 14 days of **synthetic** sign-ins for 48 users (all IPs are from the documentation ranges). Seven attacks are injected, along with two benign traps:
- a real Mumbai to Singapore flight;
- a user on the corporate VPN in Frankfurt.

[examples/report.md](examples/report.md) shows the result:
- all seven attacks are found;
- the flight and the VPN user stay quiet;
- the two accounts compromised by the spray and the brute force are also flagged for impossible travel. That's the attacker's sign-in abroad followed by the real user's sign-in at home a few hours later.

## Limits

- Geo-IP is approximate. Mobile carriers and cloud egress can place users far from home, which is why travel under 500 km is ignored. List your VPN and proxy ranges with `--trusted-cidr`.
- Rules work on what the export contains. If your IdP doesn't log device ids or session ids, SSO05 and SSO06 stay silent.
- This is detection and triage support, not a replacement for your IdP's own risk engine or a SIEM.

## Tests

```bash
pip install -e ".[dev]" && pytest -q
```

The tests cover:
- each rule's positive and negative cases: a real flight, the VPN, round trips, spread-out pushes, typos, DHCP changes and the baseline period;
- the Okta and CSV loaders;
- the full synthetic scenario, with no false positives;
- the CLI exit codes.

MIT licensed.
