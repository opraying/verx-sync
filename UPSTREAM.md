# Upstream Dependencies & Local Modifications

Upstream Blood libraries used by `verx-sync` are copied directly into flat 2-level directories under `pkg/<pkg>/` (using `snake_case` package naming, without a `vendor/` folder) so upstream provenance and local edits remain transparent.

---

## Summary Table

| Local Paths | Upstream Repository | License | Ref / Tag | Exact Commit SHA | Commit Date (UTC) | Local Code Changes |
|---|---|---|---|---|---|---|
| `pkg/fibrine_core`, `pkg/fibrine_text`, `pkg/fibrine_doc`, `pkg/fibrine_richtext`, `pkg/fibrine_undo`, `pkg/fibrine_sync`, `pkg/fibrine_store` | https://github.com/elcoosp/fibrine | Apache-2.0 | `main` | `c7985ef4a12fe00a7ef32cdfd90de635605fd84d` | 2026-12-29T02:15:50Z | Flattened paths & `fibrine_*` package/namespace names; 5 offline `caps: []` edits in `fibrine_sync` & `fibrine_store` (`patches/fibrine.patch`) |
| `pkg/bquic`, `pkg/bquic_native`, `pkg/bquic_wire`, `pkg/bquic_recovery` | https://github.com/DwieDave/bquic | MIT | `main` | `72cb34c3898413d4e545e44d9ea6126a7a6d4653` | 2026-12-27T03:14:26Z | Flattened paths & `bquic_*` package/namespace names; system/Homebrew OpenSSL link flags in `bquic_native` (`patches/bquic.patch`) |

> **Pruned unused upstream packages**: `biroh` (`iroh`, `iroh.wait`), `deps/uint`, and `bquic.live` were only used by the early M0/M1 `verx.quic_demo` prototype and were removed when flattening `verx-sync`.

---

## Syncing Upstream

Use `scripts/sync_upstream.py` (Python 3 stdlib only) with local patches in `patches/{fibrine,bquic}.patch`:

```bash
# Check how many commits upstream main is ahead of UPSTREAM.md
python3 scripts/sync_upstream.py --check

# Preview a sync without modifying pkg/
python3 scripts/sync_upstream.py --repo all --dry-run

# Sync one or both upstreams (also updates UPSTREAM.md and runs blood check/test on sync packages only)
python3 scripts/sync_upstream.py --repo bquic [--ref main|<sha|tag>] [--no-test]
python3 scripts/sync_upstream.py --repo fibrine [--ref main|<sha|tag>] [--no-test]
python3 scripts/sync_upstream.py --repo all [--ref main] [--no-test]
```

Each sync fetches into `/tmp/sync-upstream-<repo>`, copies only the mapped packages (excluding upstream `*_tests*.blood` and vendored binaries), mechanically renames dotted `fibrine.*` / `bquic.*` identifiers to `snake_case`, applies `patches/<repo>.patch` (with `git apply --3way` fallback), updates this file, and runs `blood check` + `blood test` scoped strictly to `pkg/*`.

---

## Detailed Notes & File-by-File Modifications

### 1. `pkg/fibrine_*` — `elcoosp/fibrine`
- **Upstream**: https://github.com/elcoosp/fibrine
- **License**: Apache-2.0
- **Ref**: `main` (`c7985ef4a12fe00a7ef32cdfd90de635605fd84d`, 2026-12-29)
- **Copied packages (7 total, all `caps: []`, pure Blood, zero FFI, zero `unsafe`)**:
  - `pkg/fibrine_core` (`fibrine_core`) — Clock, Stamp, OpId, Lww, LwwMap, MvReg, OrSet, PnCounter
  - `pkg/fibrine_text` (`fibrine_text`) — Rga, Fugue, TextReplica, Scalar
  - `pkg/fibrine_doc` (`fibrine_doc`) — DocMap, DocVal, nested CRDT documents
  - `pkg/fibrine_richtext` (`fibrine_richtext`) — RichText, Peritext-style Marks, Spans
  - `pkg/fibrine_undo` (`fibrine_undo`) — Local-aware UndoStack / UndoGroup
  - `pkg/fibrine_sync` (`fibrine_sync`) — StateVector, OpLog, SyncMessage, canonical `"FIBW"` binary wire framing, compact v2 text payload codec (`fugue_wire.blood`)
  - `pkg/fibrine_store` (`fibrine_store`) — `"FIBR"`/`"FIBL"` columnar SoA op-log encoding, `"FIBS"` RGA/Fugue snapshots (`snapshot.blood`), `"FIBD"` document containers (`container.blood`), and BLAKE3 content addressing
- **Flattening & naming alignment**: Moved from `fibrine/fibrine.<name>` to `pkg/fibrine_<name>` and renamed dotted `fibrine.<name>` package/namespace identifiers to `fibrine_<name>` to match `verx-sync`'s flat 2-level `snake_case` convention.
- **Omitted upstream files**:
  - All upstream `*_tests*.blood` files (to keep `blood test` scoped and fast).
  - In `fibrine_sync`: omitted `reconcile.blood` and `audit.blood` (require remote `merkle` dep).
  - In `fibrine_store`: omitted `compress.blood` (requires remote `snappy` dep).
- **Local code edits (tracked in `patches/fibrine.patch`, 5 files)**:
  1. `pkg/fibrine_sync/package.blood` — Removed remote `merkle` and `thrombin` deps (`caps: []` offline build).
  2. `pkg/fibrine_sync/protocol.blood` — Retained `SyncMessage`, `SyncMessage.empty`, `absorb`, and `logs_equal`; omitted `MerkleIndex`-dependent `pull` / `sync_round`.
  3. `pkg/fibrine_sync/wire.blood` — Replaced `@derive(Copy, Eq, thrombin.Error)` with `@derive(Copy, Eq, Show)` on `WireError` and removed `@thrombin.Error(...)` attributes.
  4. `pkg/fibrine_store/package.blood` — Removed remote `snappy` and `thrombin` deps (`caps: []` offline build).
  5. `pkg/fibrine_store/store.blood` — Replaced `@derive(Copy, Eq, thrombin.Error)` with `@derive(Copy, Eq, Show)` on `StoreError` and removed `@thrombin.Error(...)` attributes.

### 2. `pkg/bquic*` — `DwieDave/bquic`
- **Upstream**: https://github.com/DwieDave/bquic
- **License**: MIT
- **Ref**: `main` (`72cb34c3898413d4e545e44d9ea6126a7a6d4653`, 2026-12-27; v0.2.1 line)
- **Copied packages (4 total)**:
  - `pkg/bquic` (`bquic`) — QUIC v1 connection, streams, paths, retry/token, ACK frequency, qlog
  - `pkg/bquic_native` (`bquic_native`) — OpenSSL TLS 1.3 handshake + UDP burst C bindings
  - `pkg/bquic_wire` (`bquic_wire`) — QUIC frames, packet headers, packet protection
  - `pkg/bquic_recovery` (`bquic_recovery`) — ACK, loss detection, BBR/CUBIC congestion control
- **Flattening & naming alignment**: Moved from `bquic/pkg/bquic[/<subpkg>]` to `pkg/bquic` and `pkg/bquic_<subpkg>`, and renamed dotted `bquic.<subpkg>` package/namespace identifiers to `bquic_<subpkg>`.
- **Omitted upstream files**: All upstream `*_tests*.blood` files, `live/`, `speed/`, `from_quic/`, and vendored OpenSSL binaries under `native/{linux,macos}/`.
- **Local code edits (tracked in `patches/bquic.patch`, 1 file)**:
  1. `pkg/bquic_native/package.blood` — Linked against system OpenSSL on Linux and Homebrew OpenSSL (`/opt/homebrew/include`, `/opt/homebrew/lib`) on macOS instead of vendored OpenSSL.
