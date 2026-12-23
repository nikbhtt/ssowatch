# ssowatch report

2196 sign-in events, 10 alerts: critical 3, high 6, medium 1

| Rule | Severity | Time (UTC) | User | Alert | Evidence |
|---|---|---|---|---|---|
| SSO06 | critical | 2026-12-10 06:20 | kavya@acme.example | Session token reused from another network | session sess-kv-7731… started at Delhi, IN (203.0.113.170) (AS24560), reused at Amsterdam, NL (192.0.2.55) (AS9009) 20 min later |
| SSO02 | critical | 2026-12-11 16:00 | arjun@acme.example | MFA fatigue followed by an approved push | 7 denied/timed-out pushes in 6 min, then approved at 16:09 from Amsterdam, NL (192.0.2.77) |
| SSO03 | critical | 2026-12-12 20:00 | neha@acme.example | Password spray | 16 failures against 16 accounts from 192.0.2.99 in 30 min; successful sign-in for neha@acme.example |
| SSO01 | high | 2026-12-10 05:40 | priya@acme.example | Impossible travel | Bengaluru, IN (203.0.113.150) at 05:00 then Lagos, NG (192.0.2.41) at 05:40: 8,140 km in 40 min (12,210 km/h) |
| SSO01 | high | 2026-12-10 06:20 | kavya@acme.example | Impossible travel | Delhi, IN (203.0.113.170) at 06:00 then Amsterdam, NL (192.0.2.55) at 06:20: 6,357 km in 20 min (19,072 km/h) |
| SSO05 | high | 2026-12-11 03:00 | it.admin@acme.example | Admin sign-in from a new device | device dev-unknown-9f not seen in the 7-day baseline; Mumbai, IN (203.0.113.160) |
| SSO01 | high | 2026-12-13 04:07 | neha@acme.example | Impossible travel | Amsterdam, NL (192.0.2.99) at 20:17 then Bengaluru, IN (203.0.113.52) at 04:07: 7,697 km in 470 min (983 km/h) |
| SSO04 | high | 2026-12-13 21:00 | rohan@acme.example | Brute force followed by success | 12 failed sign-ins in 15 min from 192.0.2.13; then success from Lagos, NG (192.0.2.13) |
| SSO01 | high | 2026-12-14 04:38 | rohan@acme.example | Impossible travel | Lagos, NG (192.0.2.13) at 21:09 then Delhi, IN (203.0.113.53) at 04:38: 8,085 km in 449 min (1,080 km/h) |
| SSO07 | medium | 2026-12-09 11:00 | finance.bot@acme.example | Legacy authentication succeeded | imap sign-in from Delhi, IN (203.0.113.180): legacy protocols bypass MFA |

## First steps

- **Critical / high:** revoke the user's sessions and refresh tokens, reset the password, re-register MFA, and review what the session accessed.
- **SSO03 spray:** block the source IP, and check every account that succeeded from it.
- **SSO07 legacy auth:** disable basic authentication for the protocol or the account.
