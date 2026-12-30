# `verx-sync` Host Integration Guide

This guide documents the wiring points between the pure Blood `verx-sync` engine (Blood `0.0.25`) and a host application / server framework organized around `caps/`, `hosts/`, `data/`, `ui/`, and `server/`.

All core packages (`sync.state`, `sync.core`, `sync.entitle`, `sync.policy`, `sync.issuer`, `sync.gateway`, `sync.projection`, `sync.ui`, `sync.transport`) remain **`caps: []`** with zero FFI and zero reverse dependencies on host UI DSLs or database drivers.

---

## 1. Host Transport: `sync.transport.Link` ← `caps/lasting` (`Sockets`) & `QuicBquic`

`sync.vault.sync_vaults_over_link` depends only on `pub shareable service sync.transport.Link` (`dial`, `accept`, `send`, `recv`, `peer_key`, `close`). End-to-end encryption (ChaCha20-Poly1305 AEAD over binary `"VXVB"` / `"FIBW"` frames) stays inside the pure core; host TLS protects the wire only and never sees plaintext.

| Platform | `sync.transport.Link` Layer | Target | Notes |
| --- | --- | --- | --- |
| Unit tests / CI | `sync.transport.Link.Memory` | `.Direct` / `.Relay` / `.WebSocket` | Deterministic in-process (`caps: []`) |
| Desktop (macOS / Linux) | `sync.transport.bquic.QuicBquic` | `.Direct(addr)` | Real QUIC v1 + OpenSSL TLS 1.3 RFC 7250 Ed25519 UDP |
| Desktop / Server WS | `sync.transport.ws.WsLink` | `.WebSocket("ws://...")` | Self-contained RFC 6455 over `std.sys.Net` (behind nginx/Caddy TLS) |
| Apple / Android / Web | Thin `hosts/*` layer wrapping `caps/lasting.Sockets` | `.WebSocket("wss://...")` | 1-to-1 mapping: `Sockets.open` → `dial`, `Sockets.send_binary` → `send`, `Sockets.recv` → `recv` |

```blood
// Example Apple / Android host adapter over a host caps/lasting.Sockets service:
pub layer LastingWsLink(local_pk: str): sync.transport.Link needs { caps.lasting.Sockets } {
    fn dial(target: sync.transport.Target) -> sync.transport.ConnId fails { sync.transport.TransportError } {
        // Call caps.lasting.Sockets.open(url) and map SocketId -> ConnId
        ...
    }
    fn send(conn: sync.transport.ConnId, payload: Vec<u8>) fails { sync.transport.TransportError } {
        // Forward opaque encrypted VXVB/FIBW binary frame via Sockets.send_binary
        ...
    }
    ...
}
```

---

## 2. Device Identity & Anti-Rollback Clock: `sync.entitle` ← `caps/safe`

Store the device's private identity key and `sync.entitle.ClockGuard`'s `last_seen_ms` in the host secure storage (`caps/safe.Safe`) with **`Rule { when, moves: false }`** so neither migrates in encrypted device backups:

1. **Device key storage**:
   - Default (`DeviceKeyAlg.Ed25519`): store 32-byte Ed25519 seed in `Safe.put("verx.device.seed", seed, Rule { when: .AfterFirstUnlock, moves: false })`.
   - Hardware Secure Enclave upgrade path (`DeviceKeyAlg.P256`): `sync.entitle.Lease` already carries `device_key_alg`, so iOS/macOS hosts can bind non-exportable P-256 Secure Enclave keys without changing wire formats.
2. **Lock-screen handling**:
   - When `Safe.get` returns `NotNow` (device locked before first unlock), **do not treat it as signed-out or revoked** — defer sync until unlock.
3. **Offline clock rollback protection**:
   - Persist `ClockGuard.last_seen_ms` into `Safe` (`moves: false`) after each successful `sync.entitle.verify_lease`. If the system clock jumps backwards beyond `max_backward_skew_ms`, `verify_lease` fails with `EntitleError.ClockRollback`.

---

## 3. Native SQLite Projection: `sync.projection` ← `data/database` & `data/database_sqlite`

No ORM or schema codegen is needed. `sync.projection` emits plain SQL DDL for 4 minimal tables (`records`, `record_tags`, `records_fts`, `sync_meta`) and parameterized DML statements (`insert ... on conflict do update` / `delete`) directly from `StateDoc.index.drain_deltas()`.

1. On database open, execute `sync.projection.ddl_statements()` via your SQLite driver (`data/database_sqlite`).
2. After every local mutation or remote `apply_remote_ops` / `apply_bundle`:
   - Drain `let deltas = doc.index.drain_deltas()`.
   - Implement `sync.projection.SqlSink` over your `data/database` transaction runner, executing `sync.projection.apply_deltas_to_sink(doc_id, deltas, doc.sv)` inside a single SQLite transaction.
   - Notify `data/database` `Changes` for the affected tables so existing `database.Live` views automatically re-query.

---

## 4. Zero-Closure Elm UI Binding: `sync.ui` ← `ui/core`

For Elm-style Blood UIs (`Component.view(m, mut u) -> Option<Msg>`, `Component.wants`, zero closures, zero signals):

- **SQL-backed lists & detail views**: read directly from SQLite via `data/database` `Live` (step 3 above) — almost zero extra code.
- **High-frequency in-memory views** (rich text editor, drag-and-drop `MovableList` / `MovableTree`, live `EphemeralStore` cursors):
  1. Register view bindings on `sync.ui.LiveAdapter` (`live.register("editor", ["richtext"], true)`, `live.register("todos", ["todo:", "list:", "tree:"], false)`).
  2. In `update(mut m, msg)`, after local edits, remote sync merges, or `EphemeralStore.merge`, call `let batch = m.live.drain_doc(mut doc, presence_changed)`.
  3. In `Component.wants(m)`, key background/projection jobs by `m.live.waits_key("editor")` (returns `"verx.live:editor:r<N>"`, mirroring `database.Live.waits()`). Views whose prefixes did not change keep the exact same `waits_key` and are never re-projected.

---

## 5. Commercial 2-Seat Licensing & Blind Relay: `sync.issuer` + `sync.gateway` + `sync.relay` ← `server/*`

When integrating with a Blood server stack providing `server/sessions`, `server/sign_in`, and JWS verification (`jose`):

1. **Unified Entitlement Issuance (`sync.issuer.EntitlementIssuer`)**:
   - **Email subscription**: authenticate via `server/sign_in` (6-digit email code + rate limit) → `server/sessions.come_in` → `EntitlementIssuer.issue_for_email_session(...)`.
   - **License code redemption**: `EntitlementIssuer.redeem_license_code(...)`.
   - **Apple iOS IAP (StoreKit 2)**: verify the StoreKit 2 JWS signature (ES256/RS256), extract `(account_id, product_id, original_transaction_id)`, and pass into `EntitlementIssuer.issue_for_storekit2(...)`.
   - All three channels emit the exact same Ed25519-signed `sync.entitle.Lease` bound to `device_pubkey` and `seat_epoch`.
2. **2-Seat Hard Boundary & Swap Flow**:
   - A 3rd device hits `IssueError.SeatLimit { max_seats: 2, active_seats }`; the app displays `active_seats` (device name + last active timestamp) and offers "Remove old device" (`swap_device_seat`, enforcing 30-day swap quota + 24h cooldown, incrementing `seat_epoch`, and rotating the workspace key via `sync.vault.rotate_workspace_key`) or "Upgrade seats".
3. **Edge Middleware & Blind Relay (`sync.gateway.RelayAuthMiddleware` + `sync.relay`)**:
   - Run `sync.relay` behind nginx/Caddy TLS termination.
   - Every WebSocket `Push` / `Pull` passes through `RelayAuthMiddleware` (`sync.gateway.come_in`), verifying Ed25519 `Lease` signature, expiry, `seat_epoch == registry.seat_epoch`, non-revocation, active seat membership, and a matching push sender (`GatewayError.SenderMismatch` otherwise) before touching opaque encrypted `RelayEnvelope`s.
   - Local UX uses `sync.policy.SyncPolicy` (offline grace: 7-day silent refresh + 30-day read-write grace; after expiry, paid cloud/relay locks while **local data remains permanently readable and exportable**).
