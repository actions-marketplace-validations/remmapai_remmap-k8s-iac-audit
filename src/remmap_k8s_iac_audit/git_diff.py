"""Git PR diff mode (--changed-since <ref>) helper."""

from __future__ import annotations

import subprocess
from pathlib import Path


class GitDiffError(RuntimeError):
    """Raised when --changed-since cannot be resolved in the current environment."""


def resolve_changed_files(base_ref: str, search_paths: list[str]) -> set[Path]:
    """Return resolved absolute Paths of files added or modified since <base_ref>.

    Raises GitDiffError with a clear message if not in a git repository or if <base_ref> is invalid.
    """
    if not base_ref or not base_ref.strip():
        raise GitDiffError("--changed-since requires a non-empty git ref.")

    # Choose a starting directory from search_paths
    cwd = Path.cwd()
    for raw in search_paths:
        p = Path(raw)
        if p.is_dir():
            cwd = p.resolve()
            break
        if p.is_file():
            cwd = p.resolve().parent
            break

    top = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    if top.returncode != 0:
        raise GitDiffError(f"Not inside a git repository (checked from '{cwd}'): cannot use --changed-since.")
    repo_root = Path(top.stdout.strip()).resolve()

    # Validate ref exists
    verify = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"{base_ref}^{{commit}}"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if verify.returncode != 0:
        raise GitDiffError(f"Invalid git ref '{base_ref}' for --changed-since.")

    # Collect committed + staged + unstaged changes relative to base_ref
    changed: set[Path] = set()
    diff_res = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=ACMR", base_ref],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if diff_res.returncode != 0:
        raise GitDiffError(f"git diff against '{base_ref}' failed: {diff_res.stderr.strip()}")
    for rel in diff_res.stdout.splitlines():
        rel_s = rel.strip()
        if rel_s:
            changed.add((repo_root / rel_s).resolve())

    # Also include untracked new files in working tree
    untracked = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if untracked.returncode == 0:
        for rel in untracked.stdout.splitlines():
            rel_s = rel.strip()
            if rel_s:
                changed.add((repo_root / rel_s).resolve())

    return changed
