#!/usr/bin/env python3
"""Sync flattened upstream Blood libraries (elcoosp/fibrine, DwieDave/bquic) into pkg/.

Usage:
  python3 scripts/sync_upstream.py --check
  python3 scripts/sync_upstream.py --repo bquic [--ref main|<sha|tag>] [--dry-run] [--no-test]
  python3 scripts/sync_upstream.py --repo fibrine [--ref main|<sha|tag>] [--dry-run] [--no-test]
  python3 scripts/sync_upstream.py --repo all [--ref main] [--dry-run] [--no-test]
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
PKG_DIR = REPO_ROOT / "pkg"
UPSTREAM_MD = REPO_ROOT / "UPSTREAM.md"
PATCHES_DIR = REPO_ROOT / "patches"


class RepoSpec:
    def __init__(
        self,
        key: str,
        url: str,
        display_url: str,
        default_ref: str,
        patch_name: str,
        packages: List[Tuple[str, str, Set[str], Set[str]]],
        renames: List[Tuple[str, str]],
        detail_heading_marker: str,
    ) -> None:
        self.key = key
        self.url = url
        self.display_url = display_url
        self.default_ref = default_ref
        self.patch_name = patch_name
        self.packages = packages
        self.renames = renames
        self.detail_heading_marker = detail_heading_marker


REPOS: Dict[str, RepoSpec] = {
    "fibrine": RepoSpec(
        key="fibrine",
        url="https://github.com/elcoosp/fibrine.git",
        display_url="https://github.com/elcoosp/fibrine",
        default_ref="main",
        patch_name="fibrine.patch",
        packages=[
            ("fibrine.core", "fibrine_core", set(), set()),
            ("fibrine.text", "fibrine_text", set(), set()),
            ("fibrine.doc", "fibrine_doc", set(), set()),
            ("fibrine.richtext", "fibrine_richtext", set(), set()),
            ("fibrine.undo", "fibrine_undo", set(), set()),
            ("fibrine.sync", "fibrine_sync", set(), {"reconcile.blood", "audit.blood"}),
            ("fibrine.store", "fibrine_store", set(), {"compress.blood"}),
        ],
        renames=[
            ("fibrine.core", "fibrine_core"),
            ("fibrine.text", "fibrine_text"),
            ("fibrine.doc", "fibrine_doc"),
            ("fibrine.richtext", "fibrine_richtext"),
            ("fibrine.undo", "fibrine_undo"),
            ("fibrine.sync", "fibrine_sync"),
            ("fibrine.store", "fibrine_store"),
        ],
        detail_heading_marker="elcoosp/fibrine",
    ),
    "bquic": RepoSpec(
        key="bquic",
        url="https://github.com/DwieDave/bquic.git",
        display_url="https://github.com/DwieDave/bquic",
        default_ref="main",
        patch_name="bquic.patch",
        packages=[
            (
                "pkg/bquic",
                "bquic",
                {"live", "native", "wire", "recovery", "speed", "from_quic"},
                {"CONTRACT.md"},
            ),
            (
                "pkg/bquic/native",
                "bquic_native",
                {"linux", "macos"},
                {"README.md", "native.sh", "openssl.patch"},
            ),
            ("pkg/bquic/wire", "bquic_wire", set(), set()),
            ("pkg/bquic/recovery", "bquic_recovery", set(), set()),
        ],
        renames=[
            ("bquic.native", "bquic_native"),
            ("bquic.wire", "bquic_wire"),
            ("bquic.recovery", "bquic_recovery"),
        ],
        detail_heading_marker="DwieDave/bquic",
    ),
}


def run(
    cmd: Sequence[str],
    cwd: Optional[Path] = None,
    capture: bool = False,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd else None,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        check=check,
    )


def ensure_cache_repo(spec: RepoSpec) -> Path:
    cache_dir = Path(tempfile.gettempdir()) / f"sync-upstream-{spec.key}"
    if (cache_dir / ".git").is_dir():
        run(["git", "fetch", "--quiet", "--tags", "--prune", "origin"], cwd=cache_dir)
    else:
        if cache_dir.exists():
            shutil.rmtree(cache_dir)
        run(["git", "clone", "--quiet", spec.url, str(cache_dir)])
    return cache_dir


def resolve_ref(cache_dir: Path, ref: str) -> Tuple[str, str, str]:
    """Return (full_sha, utc_iso_date, display_ref)."""
    candidates = [f"origin/{ref}", ref]
    sha: Optional[str] = None
    for cand in candidates:
        res = run(["git", "rev-parse", "--verify", f"{cand}^{{commit}}"], cwd=cache_dir, capture=True, check=False)
        if res.returncode == 0:
            sha = res.stdout.strip()
            break
    if not sha:
        raise RuntimeError(f"Could not resolve ref {ref!r} in {cache_dir}")

    raw_date = run(["git", "show", "-s", "--format=%cI", sha], cwd=cache_dir, capture=True).stdout.strip()
    parsed = dt.datetime.fromisoformat(raw_date)
    utc_iso = parsed.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # If the commit has an exact tag, note it when syncing a branch/SHA.
    tag_res = run(["git", "describe", "--tags", "--exact-match", sha], cwd=cache_dir, capture=True, check=False)
    exact_tag = tag_res.stdout.strip() if tag_res.returncode == 0 else ""
    display_ref = exact_tag if exact_tag and ref != exact_tag else ref
    return sha, utc_iso, display_ref


def parse_pinned_shas() -> Dict[str, str]:
    if not UPSTREAM_MD.is_file():
        return {}
    text = UPSTREAM_MD.read_text(encoding="utf-8")
    pinned: Dict[str, str] = {}
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cols = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cols) < 6:
            continue
        repo_url = cols[1]
        sha_cell = cols[4].strip("`")
        for key, spec in REPOS.items():
            if repo_url == spec.display_url and re.fullmatch(r"[0-9a-f]{40}", sha_cell):
                pinned[key] = sha_cell
    return pinned


def cmd_check() -> int:
    pinned = parse_pinned_shas()
    for key, spec in REPOS.items():
        cache_dir = ensure_cache_repo(spec)
        remote_sha, remote_date, _ = resolve_ref(cache_dir, spec.default_ref)
        pin_sha = pinned.get(key)
        print(f"=== {spec.key} ({spec.display_url}) ===")
        print(f"  pinned : {pin_sha or '<not found in UPSTREAM.md>'}")
        print(f"  remote : {remote_sha} ({remote_date}, origin/{spec.default_ref})")
        if not pin_sha:
            continue
        if pin_sha == remote_sha:
            print("  status : up to date (0 commits ahead)")
            continue
        cnt_res = run(
            ["git", "rev-list", "--count", f"{pin_sha}..{remote_sha}"],
            cwd=cache_dir,
            capture=True,
            check=False,
        )
        if cnt_res.returncode != 0:
            print("  status : pinned commit not an ancestor of remote HEAD (diverged or shallow)")
            continue
        ahead = int(cnt_res.stdout.strip())
        print(f"  status : {ahead} commit(s) ahead")
        log_res = run(
            ["git", "log", "--oneline", "-5", f"{pin_sha}..{remote_sha}"],
            cwd=cache_dir,
            capture=True,
        )
        for ln in log_res.stdout.strip().splitlines():
            print(f"    {ln}")
    return 0


def apply_renames(text: str, renames: Sequence[Tuple[str, str]]) -> str:
    for old, new in renames:
        text = text.replace(old, new)
    return text


def collect_package_files(
    src_dir: Path,
    skip_dirs: Set[str],
    skip_files: Set[str],
) -> List[Path]:
    files: List[Path] = []
    for entry in sorted(src_dir.iterdir(), key=lambda p: p.name):
        name = entry.name
        if name in skip_dirs or name in skip_files:
            continue
        if entry.is_dir():
            continue
        if re.search(r"_tests\d*\.blood$", name):
            continue
        files.append(entry)
    return files


def copy_packages_into(
    cache_dir: Path,
    spec: RepoSpec,
    target_pkg_dir: Path,
) -> Tuple[int, int]:
    copied = 0
    removed = 0
    for src_rel, dst_name, skip_dirs, skip_files in spec.packages:
        src_dir = cache_dir / src_rel
        if not src_dir.is_dir():
            raise RuntimeError(f"Expected upstream package dir missing: {src_dir}")
        dst_dir = target_pkg_dir / dst_name
        if dst_dir.exists():
            for old in dst_dir.iterdir():
                if old.is_dir():
                    shutil.rmtree(old)
                else:
                    old.unlink()
                removed += 1
        else:
            dst_dir.mkdir(parents=True, exist_ok=True)

        for sp in collect_package_files(src_dir, skip_dirs, skip_files):
            dp = dst_dir / sp.name
            if sp.suffix == ".blood":
                content = sp.read_text(encoding="utf-8")
                dp.write_text(apply_renames(content, spec.renames), encoding="utf-8")
            else:
                shutil.copy2(sp, dp)
            copied += 1
    return copied, removed


def update_upstream_md(spec: RepoSpec, sha: str, utc_iso: str, display_ref: str) -> None:
    if not UPSTREAM_MD.is_file():
        return
    lines = UPSTREAM_MD.read_text(encoding="utf-8").splitlines(keepends=True)
    short_date = utc_iso[:10]
    in_detail_section = False
    out: List[str] = []
    for line in lines:
        # Summary table row
        if line.startswith("|") and spec.display_url in line:
            stripped = line.rstrip("\n")
            cols = [c.strip() for c in stripped.strip("|").split("|")]
            if len(cols) >= 7:
                cols[3] = f"`{display_ref}`"
                cols[4] = f"`{sha}`"
                cols[5] = utc_iso
                line = "| " + " | ".join(cols) + " |\n"
        # Detailed Notes section header tracking
        if line.startswith("### "):
            in_detail_section = spec.detail_heading_marker in line
        elif in_detail_section and line.startswith("- **Ref**:"):
            line = f"- **Ref**: `{display_ref}` (`{sha}`, {short_date})\n"
        out.append(line)
    UPSTREAM_MD.write_text("".join(out), encoding="utf-8")


def sync_one(spec: RepoSpec, ref: str, dry_run: bool) -> Tuple[str, str, str]:
    cache_dir = ensure_cache_repo(spec)
    sha, utc_iso, display_ref = resolve_ref(cache_dir, ref)
    run(["git", "checkout", "--quiet", "--detach", sha], cwd=cache_dir)

    patch_path = PATCHES_DIR / spec.patch_name
    print(f"=== Syncing {spec.key} -> {display_ref} ({sha[:12]}, {utc_iso}) ===")

    if dry_run:
        with tempfile.TemporaryDirectory(prefix=f"sync-dry-{spec.key}-") as tmp:
            tmp_root = Path(tmp)
            tmp_sync = tmp_root / "pkg"
            tmp_sync.mkdir()
            copied, _ = copy_packages_into(cache_dir, spec, tmp_sync)
            print(f"  [dry-run] would copy {copied} files across {len(spec.packages)} packages")
            if patch_path.is_file() and patch_path.stat().st_size > 0:
                chk = run(
                    ["git", "apply", "--check", str(patch_path)],
                    cwd=tmp_root,
                    capture=True,
                    check=False,
                )
                if chk.returncode == 0:
                    print(f"  [dry-run] patch {patch_path.relative_to(REPO_ROOT)} applies cleanly")
                else:
                    print(f"  [dry-run] WARNING: patch check failed:\n{chk.stderr.strip()}")
            print(f"  [dry-run] would update UPSTREAM.md to {sha} ({utc_iso})")
        return sha, utc_iso, display_ref

    copied, removed = copy_packages_into(cache_dir, spec, PKG_DIR)
    print(f"  copied {copied} files (replaced {removed} previous entries) across {len(spec.packages)} packages")

    if patch_path.is_file() and patch_path.stat().st_size > 0:
        apply_res = run(
            ["git", "apply", str(patch_path)],
            cwd=REPO_ROOT,
            capture=True,
            check=False,
        )
        if apply_res.returncode != 0:
            apply_res = run(
                ["git", "apply", "--3way", str(patch_path)],
                cwd=REPO_ROOT,
                capture=True,
                check=False,
            )
        if apply_res.returncode != 0:
            sys.stderr.write(
                f"ERROR: git apply (--3way) failed for {patch_path.relative_to(REPO_ROOT)}:\n"
                f"{apply_res.stderr}\n"
                "Resolve conflicts in pkg/, verify with blood check/test, and refresh the patch.\n"
            )
            sys.exit(apply_res.returncode)
        print(f"  applied {patch_path.relative_to(REPO_ROOT)} cleanly")

    update_upstream_md(spec, sha, utc_iso, display_ref)
    print(f"  updated UPSTREAM.md -> {sha}")
    return sha, utc_iso, display_ref


def discover_sync_packages() -> List[str]:
    pkgs: List[str] = []
    name_re = re.compile(r'^\s*name:\s*"([^"]+)"', re.MULTILINE)
    for child in sorted(PKG_DIR.iterdir(), key=lambda p: p.name):
        pkg_file = child / "package.blood"
        if not pkg_file.is_file():
            continue
        m = name_re.search(pkg_file.read_text(encoding="utf-8"))
        if m:
            pkgs.append(m.group(1))
    return pkgs


def find_blood_bin() -> str:
    found = shutil.which("blood")
    if found:
        return found
    for cand in [
        Path.home() / ".blood" / "bin" / "blood",
        Path.home() / ".local" / "bin" / "blood",
    ]:
        if cand.is_file():
            return str(cand)
    raise RuntimeError("Could not find 'blood' binary on PATH or in ~/.blood/bin")


def run_sync_tests() -> int:
    blood = find_blood_bin()
    pkgs = discover_sync_packages()
    print(f"=== Running blood check & blood test on {len(pkgs)} sync packages ===", flush=True)
    chk = run([blood, "check", *pkgs], cwd=REPO_ROOT, check=False)
    if chk.returncode != 0:
        return chk.returncode
    tst = run([blood, "test", *pkgs], cwd=REPO_ROOT, check=False)
    return tst.returncode


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sync flattened upstream Blood libraries (fibrine, bquic) into pkg/."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Compare remote HEAD against pinned SHAs in UPSTREAM.md without modifying files.",
    )
    parser.add_argument(
        "--repo",
        choices=["bquic", "fibrine", "all"],
        help="Upstream repository to sync.",
    )
    parser.add_argument(
        "--ref",
        default=None,
        help="Git branch, tag, or commit SHA to sync to (default: repo's default branch 'main').",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be synced and test-check patches without modifying pkg/.",
    )
    parser.add_argument(
        "--no-test",
        action="store_true",
        help="Skip running blood check / blood test on sync packages after syncing.",
    )
    args = parser.parse_args(argv)

    if args.check:
        return cmd_check()

    if not args.repo:
        parser.error("either --check or --repo {bquic,fibrine,all} is required")

    targets = ["fibrine", "bquic"] if args.repo == "all" else [args.repo]
    for key in targets:
        spec = REPOS[key]
        ref = args.ref or spec.default_ref
        sync_one(spec, ref, dry_run=args.dry_run)

    if not args.dry_run and not args.no_test:
        return run_sync_tests()
    return 0


if __name__ == "__main__":
    sys.exit(main())
