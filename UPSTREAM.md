# Upstream Dependencies & Local Modifications

Upstream Blood libraries used by `verx-sync` are copied directly into flat 2-level directories under `pkg/<pkg>/` (keeping the upstream dotted `fibrine.*` / `bquic.*` package and namespace names, without a separate directory for third-party code) so upstream provenance and local edits remain transparent.

---

## Summary Table

| Local Paths | Upstream Repository | License | Ref / Tag | Exact Commit SHA | Commit Date (UTC) | Local Code Changes |
|---|---|---|---|---|---|---|
| `pkg/fibrine_core`, `pkg/fibrine_text`, `pkg/fibrine_doc`, `pkg/fibrine_richtext`, `pkg/fibrine_undo`, `pkg/fibrine_sync`, `pkg/fibrine_store` | https://github.com/elcoosp/fibrine | Apache-2.0 | `main` | `c7985ef4a12fe00a7ef32cdfd90de635605fd84d` | 2026-12-29T02:15:50Z | Flattened paths only; upstream `fibrine.*` package/namespace names kept; 5 offline `caps: []` edits in `fibrine.sync` & `fibrine.store` (`patches/fibrine.patch`) |
| `pkg/bquic`, `pkg/bquic_native`, `pkg/bquic_wire`, `pkg/bquic_recovery` | https://github.com/DwieDave/bquic | MIT | `main` | `72cb34c3898413d4e545e44d9ea6126a7a6d4653` | 2026-12-27T03:14:26Z | Flattened paths only; upstream `bquic.*` package/namespace names kept; system/Homebrew OpenSSL link flags in `bquic.native` (`patches/bquic.patch`) |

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

Each sync fetches into `/tmp/sync-upstream-<repo>`, copies only the mapped packages (excluding upstream `*_tests*.blood` and vendored binaries), keeps the upstream dotted `fibrine.*` / `bquic.*` package and namespace names unchanged, applies `patches/<repo>.patch` (with `git apply --3way` fallback), updates this file, and runs `blood check` + `blood test` scoped strictly to `pkg/*`.

---

## Detailed Notes & File-by-File Modifications

### 1. `pkg/fibrine_*` — `elcoosp/fibrine`
- **Upstream**: https://github.com/elcoosp/fibrine
- **License**: Apache-2.0
- **Ref**: `main` (`c7985ef4a12fe00a7ef32cdfd90de635605fd84d`, 2026-12-29)
- **Copied packages (7 total, all `caps: []`, pure Blood, zero FFI, zero `unsafe`)**:
  - `pkg/fibrine_core` (`fibrine.core`) — Clock, Stamp, OpId, Lww, LwwMap, MvReg, OrSet, PnCounter
  - `pkg/fibrine_text` (`fibrine.text`) — Rga, Fugue, TextReplica, Scalar
  - `pkg/fibrine_doc` (`fibrine.doc`) — DocMap, DocVal, nested CRDT documents
  - `pkg/fibrine_richtext` (`fibrine.richtext`) — RichText, Peritext-style Marks, Spans
  - `pkg/fibrine_undo` (`fibrine.undo`) — Local-aware UndoStack / UndoGroup
  - `pkg/fibrine_sync` (`fibrine.sync`) — StateVector, OpLog, SyncMessage, canonical `"FIBW"` binary wire framing, compact v2 text payload codec (`fugue_wire.blood`)
  - `pkg/fibrine_store` (`fibrine.store`) — `"FIBR"`/`"FIBL"` columnar SoA op-log encoding, `"FIBS"` RGA/Fugue snapshots (`snapshot.blood`), `"FIBD"` document containers (`container.blood`), and BLAKE3 content addressing
- **Flattening & naming alignment**: Moved from `fibrine/fibrine.<name>` to `pkg/fibrine_<name>`. Package and namespace identifiers stay the upstream dotted `fibrine.<name>` names.
- **Omitted upstream files**:
  - All upstream `*_tests*.blood` files (to keep `blood test` scoped and fast).
  - In `fibrine.sync`: omitted `reconcile.blood` and `audit.blood` (require remote `merkle` dep).
  - In `fibrine.store`: omitted `compress.blood` (requires remote `snappy` dep).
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
  - `pkg/bquic_native` (`bquic.native`) — OpenSSL TLS 1.3 handshake + UDP burst C bindings
  - `pkg/bquic_wire` (`bquic.wire`) — QUIC frames, packet headers, packet protection
  - `pkg/bquic_recovery` (`bquic.recovery`) — ACK, loss detection, BBR/CUBIC congestion control
- **Flattening & naming alignment**: Moved from `bquic/pkg/bquic[/<subpkg>]` to `pkg/bquic` and `pkg/bquic_<subpkg>`. Package and namespace identifiers stay the upstream dotted `bquic` / `bquic.<subpkg>` names.
- **Omitted upstream files**: All upstream `*_tests*.blood` files, `live/`, `speed/`, `from_quic/`, and vendored OpenSSL binaries under `native/{linux,macos}/`.
- **Local code edits (tracked in `patches/bquic.patch`, 1 file)**:
  1. `pkg/bquic_native/package.blood` — Linked against system OpenSSL on Linux and Homebrew OpenSSL (`/opt/homebrew/include`, `/opt/homebrew/lib`) on macOS instead of vendored OpenSSL.
