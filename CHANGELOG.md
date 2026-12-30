# Changelog

## Unreleased

- Added monotonic issued_at anti-replay for cloud grants: SeatRegistry.last_grant_issued_at (persisted with an idempotent ALTER TABLE sync_registries ADD COLUMN last_grant_issued_at migration) and SeatRegistry.reconcile_cloud_grant_checked; POST /sync/v1/entitlement/reconcile rejects older grants with 409 stale_grant_replay without changing seats.
- Added app-scoped seat registries via seat_registry_key(app_id, account_id): the first app registering an account keeps the legacy bare account_id key, additional apps sharing the same account email are stored under "app_id:account_id"; GET /sync/v1/seats resolves the registry by the lease workspace first.
- Recorded the owning app_id per registry (new app_id / owner_account_id columns, idempotent migration).

## v0.2.0

- Added `sync.sqlite` persistence on built-in `bsqlite` with 12 normalized tables.
- Added `sync.http_api.SyncRelayApp` on built-in `http.App`, registering routes `200..205`.
- Added Ed25519 `sync.issuer.verify_signed_cloud_grant` verification for cloud entitlements.
- Added strict 2-seat enforcement, atomic `SeatRegistry.swap_seat` swaps, and exact matching of `seat_epoch`.
- Added sender anti-spoofing: relay middleware rejects mismatched senders with `GatewayError.SenderMismatch`, and HTTP push returns `403 sender_mismatch`.
