# Changelog

## 0.2.0 — live Overview charts

- Added a live WireGuard traffic chart with separate upload (gray) and download (blue) lines, current rates, a rolling peak, sent/received totals and averages for the selected window.
- Added 2, 5 and 10 minute history choices; traffic and socket counters sample once per second while Overview is visible.
- Added live open-socket, TCP and UDP counts with a history chart.
- Kept the authenticated update notice and one-click update flow. Existing installations can check for this release from the panel.
- No production server addresses, keys, customer records or bot/database integration are included.

## 0.1.0 — initial prepared release

- Sanaei-style fresh Ubuntu installer for a dedicated WireGuard service and management panel.
- Public IPv4 detection, HTTPS login by IP, unique admin credential generation, quotas, expiry, QR/config delivery, and disabled/unlimited states.
- Authenticated panel update notice and click-to-update flow with a private pre-update backup.
- No production server addresses, keys, customer records, or bot/database integration.
