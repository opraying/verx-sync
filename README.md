# verx-sync

Local-first E2EE CRDT sync, host-delegated transport, shallow snapshot compaction, plain-SQL projection, zero-closure Elm UI adapter, and 2-seat commercial licensing & blind relay stack for [Blood](https://blood-lang.org) / **verx**.

- **Blood toolchain**: `0.0.25`
- **Pure core (`caps: []`, zero FFI)**: `sync.core`, `sync.state`, `sync.blob`, `sync.license`, `sync.entitle`, `sync.policy`, `sync.issuer`, `sync.gateway`, `sync.transport`, `sync.projection`, `sync.ui`, `sync.stress`, and `fibrine_*`
- **Flat 2-level layout**: all 28 packages live directly under `pkg/<name>/` (no `vendor/` folder) so any Blood workspace can depend on them individually via `.Git { url, tag, path }`.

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

### Host-Delegated Transport & Blind Relay
| Package | Path | Caps | Description |
| --- | --- | --- | --- |
| `sync.transport` | `pkg/transport` | `[]` | `pub shareable service Link` (`Direct` / `Relay` / `WebSocket`) + deterministic `Link.Memory` |
| `sync.transport.ws` | `pkg/transport_ws` | `.Net` | Lightweight RFC 6455 WebSocket + HTTP/1.1 Upgrade client/server over `std.sys.Net` |
| `sync.transport.bquic` | `pkg/transport_bquic` | `.Net, .Clock` (FFI) | Native QUIC v1 + OpenSSL TLS 1.3 (RFC 7250 Ed25519 raw-key) `Link` layer |
| `sync.relay` | `pkg/relay` | `.Net, .Scheduler` | Blind E2EE WebSocket relay + catch-up server wired through `sync.gateway.RelayAuthMiddleware` |

### Commercial Seat Licensing & Edge Enforcement
| Package | Path | Caps | Description |
| --- | --- | --- | --- |
| `sync.license` | `pkg/license` | `[]` | Ed25519 signed offline license & device capability tokens |
| `sync.entitle` | `pkg/entitle` | `[]` | Canonical `Lease` (`Ed25519` default, `P256` Secure Enclave tag), multi-`issuer_kid` verification, offline grace state machine, monotonic `ClockGuard` |
| `sync.policy` | `pkg/policy` | `[]` | Local `SyncPolicy` hooks (`before_sync`, `before_push`, `before_pull`, `feature`, `accept_peer`) |
| `sync.issuer` | `pkg/issuer` | `[]` | Unified `EntitlementIssuer` (license code / email session / StoreKit 2 JWS hook) & persistent 2-seat `SeatRegistry` with swap quota & cooldown |
| `sync.gateway` | `pkg/gateway` | `[]` | `RelayAuthMiddleware` hard edge enforcement (signature, expiry, `seat_epoch`, revocation, active seat membership) |

### Projection, UI & Verification
| Package | Path | Caps | Description |
| --- | --- | --- | --- |
| `sync.projection` | `pkg/projection` | `[]` | Plain-SQL DDL & parameterized DML projection from `QueryIndex.drain_deltas()` (4 tables: `records`, `record_tags`, `records_fts`, `sync_meta`) |
| `sync.ui` | `pkg/ui` | `[]` | Zero-closure, zero-signal Elm UI `LiveAdapter` with prefix-scoped dirty tracking and `waits_key()` |
| `sync.stress` | `pkg/stress` | `[]` | Deterministic 4-replica chaos test suite (reordering, duplicates, partitions, concurrent moves/cycles, shallow snapshots, mid-sync key rotation) |

### Flattened Upstream Libraries (11 packages)
- `pkg/fibrine_{core,text,doc,richtext,undo,sync,store}` — from [`elcoosp/fibrine`](https://github.com/elcoosp/fibrine) (Apache-2.0)
- `pkg/bquic`, `pkg/bquic_{native,wire,recovery}` — from [`DwieDave/bquic`](https://github.com/DwieDave/bquic) (MIT)

See [`UPSTREAM.md`](UPSTREAM.md) for pinned commit SHAs, local patches, and how to sync upstream.

---

## Using `verx-sync` via Blood Git Dependencies

Add the packages you need directly in your `package.blood` using Blood's `.Git` dependency source:

```blood
deps: [
    // Pure CRDT state & E2EE sync core (caps: [])
    Dep { name: "sync.core", source: .Git { url: "https://github.com/opraying/verx-sync.git", tag: "v0.1.2", path: "pkg/core" } }
    Dep { name: "sync.state", source: .Git { url: "https://github.com/opraying/verx-sync.git", tag: "v0.1.2", path: "pkg/state" } }
    Dep { name: "sync.blob", source: .Git { url: "https://github.com/opraying/verx-sync.git", tag: "v0.1.2", path: "pkg/blob" } }
    Dep { name: "sync.license", source: .Git { url: "https://github.com/opraying/verx-sync.git", tag: "v0.1.2", path: "pkg/license" } }

    // Host-delegated transport, plain-SQL projection, and Elm UI adapter (caps: [])
    Dep { name: "sync.transport", source: .Git { url: "https://github.com/opraying/verx-sync.git", tag: "v0.1.2", path: "pkg/transport" } }
    Dep { name: "sync.projection", source: .Git { url: "https://github.com/opraying/verx-sync.git", tag: "v0.1.2", path: "pkg/projection" } }
    Dep { name: "sync.ui", source: .Git { url: "https://github.com/opraying/verx-sync.git", tag: "v0.1.2", path: "pkg/ui" } }

    // Commercial 2-seat entitlement, policy, issuer, and relay gateway (caps: [])
    Dep { name: "sync.entitle", source: .Git { url: "https://github.com/opraying/verx-sync.git", tag: "v0.1.2", path: "pkg/entitle" } }
    Dep { name: "sync.policy", source: .Git { url: "https://github.com/opraying/verx-sync.git", tag: "v0.1.2", path: "pkg/policy" } }
    Dep { name: "sync.issuer", source: .Git { url: "https://github.com/opraying/verx-sync.git", tag: "v0.1.2", path: "pkg/issuer" } }
    Dep { name: "sync.gateway", source: .Git { url: "https://github.com/opraying/verx-sync.git", tag: "v0.1.2", path: "pkg/gateway" } }

    // Optional native/networked layers:
    Dep { name: "sync.transport.ws", source: .Git { url: "https://github.com/opraying/verx-sync.git", tag: "v0.1.2", path: "pkg/transport_ws" }, caps: [.Net] }
    Dep { name: "sync.relay", source: .Git { url: "https://github.com/opraying/verx-sync.git", tag: "v0.1.2", path: "pkg/relay" }, caps: [.Net, .Scheduler] }
    Dep { name: "sync.transport.bquic", source: .Git { url: "https://github.com/opraying/verx-sync.git", tag: "v0.1.2", path: "pkg/transport_bquic" }, caps: [.Net, .Clock], allow_ffi: true }
]
```

> Note: `verx-sync` has zero reverse dependencies on host UI DSLs, SQLite bindings, or server frameworks — dependency direction is strictly `host/app -> verx-sync`. See [`INTEGRATION.md`](INTEGRATION.md) for host adapter recipes.

---

## Examples

Runnable examples live in the top-level `examples/` directory (workspace members `examples/*`). `pkg/vault` is a pure library package with no executable entry.

```bash
# Minimal in-memory tour: two peers sync settings, records + tags, concurrent
# MovableList / MovableTree moves, RichText + undo_local, presence, sync.ui dirty
# tracking, and sync.projection plain-SQL deltas over binary "FIBW" wire frames
blood run example.quickstart.main

# Full end-to-end showcase: 2-seat issuer + swap + key rotation + RelayAuthMiddleware,
# Link.Memory + live QUIC v1 + live WebSocket blind relay, shallow snapshot reload,
# and plain-SQL projection
blood run example.vault_sync.main
```

| Example | Path | Description |
| --- | --- | --- |
| `example.quickstart` | `examples/quickstart` | Small, self-contained in-memory walkthrough of `sync.state`, `sync.ui`, and `sync.projection` |
| `example.vault_sync` | `examples/vault_sync` | Five-stage end-to-end showcase built on the `sync.vault` library |

---

## Development & Verification

```bash
# Type-check all 28 library packages plus the examples
blood check

# Run the full test suite (unit tests, QUIC v1 & WebSocket relay tests, 4-replica chaos suite)
blood test

# Check if upstream fibrine / bquic have new commits
python3 scripts/sync_upstream.py --check
```

On macOS, `pkg/bquic_native` links against Homebrew OpenSSL (`/opt/homebrew/include`, `/opt/homebrew/lib`). On Linux, it links against system `libssl` / `libcrypto`.

## License

MIT (see [`LICENSE`](LICENSE)). Upstream packages under `pkg/fibrine_*` are Apache-2.0 and `pkg/bquic*` are MIT; see [`UPSTREAM.md`](UPSTREAM.md).
