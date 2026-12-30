# verx-sync

Local-first E2EE CRDT sync, host-delegated transport, shallow snapshot compaction, built-in `bsqlite` plain-SQL persistence, zero-closure Elm UI adapter, and 2-seat commercial licensing & blind relay stack for [Blood](https://blood-lang.org) / **verx**.

- **Blood toolchain**: `0.0.25`
- **Pure core (`caps: []`, zero FFI)**: `sync.core`, `sync.state`, `sync.blob`, `sync.license`, `sync.entitle`, `sync.policy`, `sync.issuer`, `sync.gateway`, `sync.transport`, `sync.projection`, `sync.ui`, `sync.stress`, and `fibrine_*`
- **Flat 2-level layout**: all packages live directly under `pkg/<name>/` (no vendored third-party code) so any Blood workspace can depend on them individually via `.Git { url, tag, path }`.

---

## Packages

### Core Engine & Storage
| Package | Path | Caps | Description |
| --- | --- | --- | --- |
| `sync.core` | `pkg/core` | `[]` | CRDT-native state-vector delta sync, compaction, ChaCha20-Poly1305 blind cloud envelopes |
| `sync.state` | `pkg/state` | `[]` | App state SDK: LWW settings/profile, OR-Set tags, PN-Counters, `MovableList`, cycle-free `MovableTree`, `RichText` + local-aware undo/redo, `EphemeralStore` (LWW + TTL), `QueryIndex`, binary `"FIBW"`/`"FIBR"` wire codec |
| `sync.vault` | `pkg/vault` | `.Fs, .Net, .Clock` | Pure library: multi-doc E2EE vault manager, `key_epoch` workspace key rotation, shallow snapshot compaction & restart reload, host-delegated `Link` sync |
| `sync.blob` | `pkg/blob` | `[]` | Content-addressed E2EE blob framing & chunking |
| `sync.blob.fs` | `pkg/blob_fs` | `.Fs` | Disk-backed E2EE `BlobStore` |
| `sync.sqlite` | `pkg/sqlite` | `bsqlite` | Built-in `bsqlite` WAL plain-SQL persistence (12 normalized tables) covering CRDT delta logs, snapshots, query projections, `SeatRegistry`, revocations, and disk-reopen survival |

### Host-Delegated Transport & Blind Relay
| Package | Path | Caps | Description |
| --- | --- | --- | --- |
| `sync.transport` | `pkg/transport` | `[]` | `pub shareable service Link` (`Direct` / `Relay` / `WebSocket`) + deterministic `Link.Memory` |
| `sync.transport.ws` | `pkg/transport_ws` | `.Net` | Lightweight RFC 6455 WebSocket + HTTP/1.1 Upgrade client/server over `std.sys.Net` |
| `sync.transport.bquic` | `pkg/transport_bquic` | `.Net, .Clock` (FFI) | Native QUIC v1 + OpenSSL TLS 1.3 (RFC 7250 Ed25519 raw-key) `Link` layer |
| `sync.relay` | `pkg/relay` | `.Net, .Scheduler` | Blind E2EE WebSocket relay + catch-up server wired through `sync.gateway.RelayAuthMiddleware` with sender-spoof prevention |
| `sync.http_api` | `pkg/http_api` | `http`, `bsqlite` | Native Blood `http.App` (`SyncRelayApp`) exposing `/sync/v1/{healthz,push,pull,seats,entitlement/reconcile}` on route IDs `200..205` (with `register_routes_without_healthz` for `verx/server/serving`) |

### Commercial Seat Licensing & Edge Enforcement
| Package | Path | Caps | Description |
| --- | --- | --- | --- |
| `sync.license` | `pkg/license` | `[]` | Ed25519 signed offline license & device capability tokens |
| `sync.entitle` | `pkg/entitle` | `[]` | Canonical `Lease` (`Ed25519` default, `P256` Secure Enclave tag), multi-`issuer_kid` verification, offline grace state machine, monotonic `ClockGuard` |
| `sync.policy` | `pkg/policy` | `[]` | Local `SyncPolicy` hooks (`before_sync`, `before_push`, `before_pull`, `feature`, `accept_peer`) |
| `sync.issuer` | `pkg/issuer` | `[]` | Unified `EntitlementIssuer` (license code / email session / StoreKit 2 JWS hook), persistent 2-seat `SeatRegistry` with swap quota & cooldown, and **`SignedCloudGrant` Ed25519 offline verifier (`verify_signed_cloud_grant`) & `CloudEntitlementGrant` reconciliation** with `opraying/verx-cloud` (canonical `"sync_grant"` payload verification, expiry/grace checks, immediate seat sync & revocation propagation) |
| `sync.gateway` | `pkg/gateway` | `[]` | `RelayAuthMiddleware` hard edge enforcement (signature, expiry, `seat_epoch`, revocation, active seat membership, sender identity verification) |

### Projection, UI & Verification
| Package | Path | Caps | Description |
| --- | --- | --- | --- |
| `sync.projection` | `pkg/projection` | `[]` | Plain-SQL DDL & parameterized DML projection from `QueryIndex.drain_deltas()` (4 tables: `records`, `record_tags`, `records_fts`, `sync_meta`) |
| `sync.ui` | `pkg/ui` | `[]` | Zero-closure, zero-signal Elm UI `LiveAdapter` with prefix-scoped dirty tracking and `waits_key()` |
| `sync.stress` | `pkg/stress` | `[]` | Deterministic 4-replica chaos test suite (reordering, duplicates, partitions, concurrent moves/cycles, shallow snapshots, mid-sync key rotation) |

### Flattened Upstream Libraries (11 packages)
- `pkg/fibrine_{core,text,doc,richtext,undo,sync,store}` — from [`elcoosp/fibrine`](https://github.com/elcoosp/fibrine) (Apache-2.0)
- `pkg/bquic`, `pkg/bquic_{native,wire,recovery}` — from [`DwieDave/bquic`](https://github.com/DwieDave/bquic) (MIT)

---

## v0.2.0: Persistent Seats & HTTP Relay

See [CHANGELOG.md](CHANGELOG.md) for the release summary.

- **`sync.sqlite`**: 12 normalized tables on built-in `bsqlite`: the four projection tables (`records`, `record_tags`, `records_fts`, `sync_meta`) plus `sync_envelopes`, `sync_cursors`, `sync_registries`, `sync_seats`, `sync_revoked_devices`, `sync_swap_history`, `sync_wrapped_keys`, and `sync_sealed_blobs`. Initialize a shared database with `sync.sqlite.apply_schema()`.
- **`sync.http_api`**: `SyncRelayApp` implements built-in `http.App` with these routes:
  - `200`: `GET /healthz`
  - `201`: `GET /sync/v1/healthz`
  - `202`: `POST /sync/v1/push`
  - `203`: `GET /sync/v1/pull`
  - `204`: `GET /sync/v1/seats`
  - `205`: `POST /sync/v1/entitlement/reconcile`

  Use `register_routes_without_healthz` when the host already registers `/healthz`.
- **Signed cloud grants**: `sync.issuer.verify_signed_cloud_grant` verifies the Ed25519 signature of a `SignedCloudGrant`, rejects grants expired beyond their offline grace period and grants with invalid signatures, and returns an entitlement for reconciliation. The HTTP reconciliation endpoint uses this verifier before updating seats.
- **Seat enforcement**: a commercial 2-seat registry rejects an additional device with `IssueError.SeatLimit`. `SeatRegistry.swap_seat` validates the replacement, cooldown, and swap quota before mutating the registry, then revokes the old device, increments `seat_epoch`, and admits the replacement. `RelayAuthMiddleware` requires `lease.seat_epoch == registry.seat_epoch`, as does the HTTP relay; any mismatch is rejected as `GatewayError.StaleSeatEpoch`.
- **Anti-spoofing**: a pushed envelope's `sender_pubkey` must match the authenticated lease's `device_pubkey`. The relay middleware rejects mismatches with `GatewayError.SenderMismatch`; the HTTP push endpoint returns `403` with `sender_mismatch`.

## Quick Verification

```bash
blood check
BLOOD_NO_VERDICT_CACHE=1 blood test
blood run example.quickstart.main
blood run example.vault_sync.main
```
