"""Repository and code ingestion across GitHub URLs, local dirs, diffs, and snippets."""

from __future__ import annotations

import os
import re
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import git

from src.config_loader import load_config

InputMode = Literal["github_url", "local_dir", "pr_diff", "snippet"]

MAX_FILE_BYTES = 500 * 1024  # 500 KB cap per file
_DIFF_FILE_RE = re.compile(r"^\+\+\+\s+(?:b/)?(.+)$")
_DIFF_HUNK_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@")


def _handle_remove_readonly(func: Any, path: str, exc_info: Any) -> None:
    """Clear read-only attributes on Windows (e.g., .git pack files) and retry removal."""
    try:
        os.chmod(path, stat.S_IWRITE)
    except OSError:
        pass
    func(path)


def safe_rmtree(path: str | Path) -> None:
    """Remove a directory tree safely on Windows with read-only permission recovery."""
    target = Path(path)
    if not target.exists():
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(target, onexc=_handle_remove_readonly)
    else:
        shutil.rmtree(target, onerror=_handle_remove_readonly)


@dataclass
class LoadedRepo:
    """Container representing an ingested codebase ready for forensics and AST analysis."""

    input_mode: InputMode
    root_path: Path
    source_label: str
    python_files: list[Path] = field(default_factory=list)
    skipped_files: list[dict[str, str]] = field(default_factory=list)
    changed_lines: dict[str, list[int]] = field(default_factory=dict)
    is_temp: bool = False
    is_git_repo: bool = False
    _git_repo: git.Repo | None = field(default=None, repr=False)

    def relative_paths(self) -> list[str]:
        """Return POSIX-normalized relative paths for all ingested Python files."""
        return [p.relative_to(self.root_path).as_posix() for p in self.python_files]

    def cleanup(self) -> None:
        """Close GitPython handles and remove temporary clone/workspace directories."""
        if self._git_repo is not None:
            try:
                self._git_repo.close()
            except Exception:
                pass
            self._git_repo = None
        if self.is_temp and self.root_path.exists():
            safe_rmtree(self.root_path)

    def __enter__(self) -> LoadedRepo:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.cleanup()


def _collect_python_files(
    root_path: Path,
    excluded_dirs: set[str],
    max_python_files: int,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> tuple[list[Path], list[dict[str, str]]]:
    """Walk root_path collecting valid .py files while skipping excluded dirs and oversized files."""
    collected: list[Path] = []
    skipped: list[dict[str, str]] = []

    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = sorted(d for d in dirnames if d not in excluded_dirs)
        for fname in sorted(filenames):
            if not fname.endswith(".py"):
                continue
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root_path).as_posix()
            try:
                size = fpath.stat().st_size
            except OSError as exc:
                skipped.append({"file": rel, "reason": f"stat_error: {exc}"})
                continue

            if size > max_file_bytes:
                skipped.append({"file": rel, "reason": f"exceeds_{max_file_bytes}_bytes"})
                continue

            if len(collected) >= max_python_files:
                skipped.append({"file": rel, "reason": "max_python_files_cap"})
                continue

            collected.append(fpath)

    return collected, skipped


def _parse_unified_diff(diff_text: str) -> tuple[dict[str, str], dict[str, list[int]]]:
    """Extract reconstructed Python file contents and changed line numbers from a unified diff."""
    files_lines: dict[str, list[str]] = {}
    changed_lines: dict[str, list[int]] = {}
    current_file: str | None = None
    current_line = 1

    for raw_line in diff_text.splitlines():
        file_match = _DIFF_FILE_RE.match(raw_line)
        if file_match:
            candidate = file_match.group(1).strip()
            if candidate != "/dev/null" and candidate.endswith(".py"):
                current_file = candidate.lstrip("./")
                files_lines.setdefault(current_file, [])
                changed_lines.setdefault(current_file, [])
            else:
                current_file = None
            continue

        if current_file is None:
            continue

        hunk_match = _DIFF_HUNK_RE.match(raw_line)
        if hunk_match:
            current_line = int(hunk_match.group(1))
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            files_lines[current_file].append(raw_line[1:])
            changed_lines[current_file].append(current_line)
            current_line += 1
        elif raw_line.startswith(" "):
            files_lines[current_file].append(raw_line[1:])
            current_line += 1
        # Deleted lines ('-') are omitted from the post-change snapshot.

    reconstructed = {
        path: "\n".join(lines) + ("\n" if lines else "")
        for path, lines in files_lines.items()
        if lines
    }
    return reconstructed, changed_lines


class RepoLoader:
    """Load Python repositories from URL, local path, unified PR diff, or raw snippet."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = config or load_config()
        ing_cfg = cfg.get("ingestion", {})
        self.max_python_files: int = int(ing_cfg.get("max_python_files", 500))
        self.clone_depth: int = int(ing_cfg.get("clone_depth", 200))
        self.excluded_dirs: set[str] = set(
            ing_cfg.get(
                "excluded_dirs",
                [".git", ".venv", "venv", "env", "__pycache__", "node_modules", "dist", "build"],
            )
        )

    def load_github_url(self, url: str) -> LoadedRepo:
        """Shallow-clone a public GitHub repository into a managed temporary directory."""
        temp_dir = Path(tempfile.mkdtemp(prefix="codesentinel_repo_"))
        git_repo: git.Repo | None = None
        try:
            git_repo = git.Repo.clone_from(url, temp_dir, depth=self.clone_depth)
            py_files, skipped = _collect_python_files(
                temp_dir, self.excluded_dirs, self.max_python_files
            )
            return LoadedRepo(
                input_mode="github_url",
                root_path=temp_dir,
                source_label=url,
                python_files=py_files,
                skipped_files=skipped,
                is_temp=True,
                is_git_repo=True,
                _git_repo=git_repo,
            )
        except Exception:
            if git_repo is not None:
                try:
                    git_repo.close()
                except Exception:
                    pass
            safe_rmtree(temp_dir)
            raise

    def load_local_dir(self, directory: str | Path) -> LoadedRepo:
        """Load Python files from an existing local directory without modifying it."""
        root = Path(directory).resolve()
        if not root.exists() or not root.is_dir():
            raise FileNotFoundError(f"Local directory does not exist: {root}")

        py_files, skipped = _collect_python_files(
            root, self.excluded_dirs, self.max_python_files
        )
        is_git = False
        git_repo: git.Repo | None = None
        try:
            git_repo = git.Repo(root, search_parent_directories=True)
            is_git = True
        except (git.InvalidGitRepositoryError, git.NoSuchPathError):
            is_git = False

        return LoadedRepo(
            input_mode="local_dir",
            root_path=root,
            source_label=str(root),
            python_files=py_files,
            skipped_files=skipped,
            is_temp=False,
            is_git_repo=is_git,
            _git_repo=git_repo,
        )

    def load_pr_diff(self, diff_source: str | Path) -> LoadedRepo:
        """Load modified Python files reconstructed from a unified PR diff string or file."""
        diff_path = Path(diff_source) if isinstance(diff_source, Path) else None
        if diff_path is None and isinstance(diff_source, str) and "\n" not in diff_source:
            candidate = Path(diff_source)
            if candidate.exists() and candidate.is_file():
                diff_path = candidate

        diff_text = diff_path.read_text(encoding="utf-8") if diff_path else str(diff_source)
        reconstructed, changed_lines = _parse_unified_diff(diff_text)

        temp_dir = Path(tempfile.mkdtemp(prefix="codesentinel_diff_"))
        try:
            for rel_path, content in list(reconstructed.items())[: self.max_python_files]:
                out_file = (temp_dir / rel_path).resolve()
                # Guard against path traversal inside malformed diff headers.
                if temp_dir.resolve() not in out_file.parents and out_file != temp_dir.resolve():
                    continue
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_text(content, encoding="utf-8")

            py_files, skipped = _collect_python_files(
                temp_dir, self.excluded_dirs, self.max_python_files
            )
            return LoadedRepo(
                input_mode="pr_diff",
                root_path=temp_dir,
                source_label=str(diff_path) if diff_path else "pr_diff",
                python_files=py_files,
                skipped_files=skipped,
                changed_lines=changed_lines,
                is_temp=True,
                is_git_repo=False,
            )
        except Exception:
            safe_rmtree(temp_dir)
            raise

    def load_snippet(self, code: str, filename: str = "snippet.py") -> LoadedRepo:
        """Save a raw Python code snippet to a temporary virtual file for scanning."""
        safe_name = Path(filename).name
        if not safe_name.endswith(".py"):
            safe_name = f"{safe_name}.py"

        temp_dir = Path(tempfile.mkdtemp(prefix="codesentinel_snippet_"))
        try:
            target_file = temp_dir / safe_name
            target_file.write_text(code, encoding="utf-8")
            return LoadedRepo(
                input_mode="snippet",
                root_path=temp_dir,
                source_label=safe_name,
                python_files=[target_file],
                is_temp=True,
                is_git_repo=False,
            )
        except Exception:
            safe_rmtree(temp_dir)
            raise

    def load(self, source: str | Path, mode: InputMode | None = None) -> LoadedRepo:
        """Auto-detect or dispatch loading for any supported input mode."""
        if mode == "github_url":
            return self.load_github_url(str(source))
        if mode == "local_dir":
            return self.load_local_dir(source)
        if mode == "pr_diff":
            return self.load_pr_diff(source)
        if mode == "snippet":
            return self.load_snippet(str(source))

        text = str(source)
        if re.match(r"^(https?://|git@)", text.strip()):
            return self.load_github_url(text.strip())
        if "\n" not in text and Path(text).exists():
            p = Path(text)
            if p.is_dir():
                return self.load_local_dir(p)
            if p.suffix in {".diff", ".patch"}:
                return self.load_pr_diff(p)
            if p.suffix == ".py":
                return self.load_snippet(p.read_text(encoding="utf-8"), filename=p.name)
        if "+++ " in text and "@@ " in text:
            return self.load_pr_diff(text)
        return self.load_snippet(text)

