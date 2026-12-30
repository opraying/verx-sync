# Changelog

## v0.2.0

- Added `sync.sqlite` persistence on built-in `bsqlite` with 12 normalized tables.
- Added `sync.http_api.SyncRelayApp` on built-in `http.App`, registering routes `200..205`.
- Added Ed25519 `sync.issuer.verify_signed_cloud_grant` verification for cloud entitlements.
- Added strict 2-seat enforcement, atomic `SeatRegistry.swap_seat` swaps, and exact matching of `seat_epoch`.
- Added sender anti-spoofing: relay middleware rejects mismatched senders with `GatewayError.SenderMismatch`, and HTTP push returns `403 sender_mismatch`.
