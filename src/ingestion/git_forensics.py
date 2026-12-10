"""Git commit-history forensics and bug-prone 'Time-Bomb' file ranking."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

import git

from src.config_loader import load_config
from src.ingestion.repo_loader import LoadedRepo


@dataclass
class FileGitMetrics:
    """Per-file Git churn and developer-behavior forensic metrics."""

    file_path: str
    is_git_repo: bool = False
    commits_total: int = 0
    commits_30d: int = 0
    lines_added: int = 0
    lines_deleted: int = 0
    loc: int = 0
    churn_intensity: float = 0.0
    unique_authors: int = 0
    off_hours_commit_ratio: float = 0.0
    fix_keyword_ratio: float = 0.0
    time_bomb_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _count_loc(file_path: Path) -> int:
    try:
        with file_path.open("r", encoding="utf-8", errors="ignore") as handle:
            return sum(1 for _ in handle)
    except OSError:
        return 0


class GitForensicsAnalyzer:
    """Extracts per-file Git churn metrics and ranks bug-prone Time-Bomb files."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = config or load_config()
        ing_cfg = cfg.get("ingestion", {})
        gf_cfg = ing_cfg.get("git_forensics", {})
        self.max_commits: int = int(ing_cfg.get("clone_depth", 200))
        self.recent_window_days: int = int(gf_cfg.get("recent_window_days", 30))
        self.off_hours_start: int = int(gf_cfg.get("off_hours_start", 23))
        self.off_hours_end: int = int(gf_cfg.get("off_hours_end", 5))
        keywords = gf_cfg.get(
            "fix_keywords", ["fix", "bug", "hotfix", "patch", "vuln", "cve"]
        )
        escaped = "|".join(re.escape(k.lower()) for k in keywords)
        self._fix_pattern = re.compile(rf"\b({escaped})\b", re.IGNORECASE)

    def _is_off_hours(self, hour: int) -> bool:
        if self.off_hours_start > self.off_hours_end:
            return hour >= self.off_hours_start or hour < self.off_hours_end
        return self.off_hours_start <= hour < self.off_hours_end

    def _zero_defaults(self, loaded_repo: LoadedRepo) -> dict[str, FileGitMetrics]:
        metrics: dict[str, FileGitMetrics] = {}
        for py_file in loaded_repo.python_files:
            rel = py_file.relative_to(loaded_repo.root_path).as_posix()
            metrics[rel] = FileGitMetrics(
                file_path=rel,
                is_git_repo=False,
                loc=_count_loc(py_file),
            )
        return metrics

    def analyze(
        self, loaded_repo: LoadedRepo, top_k_time_bombs: int = 5
    ) -> dict[str, Any]:
        """Compute per-file Git metrics and top-k Time-Bomb files for a LoadedRepo."""
        if not loaded_repo.is_git_repo:
            per_file = self._zero_defaults(loaded_repo)
            return {
                "is_git_repo": False,
                "per_file": per_file,
                "time_bomb_files": [],
            }

        repo: git.Repo | None = None
        close_after = False
        try:
            repo = loaded_repo._git_repo
            if repo is None:
                repo = git.Repo(loaded_repo.root_path, search_parent_directories=True)
                close_after = True

            if repo.bare or not repo.head.is_valid():
                per_file = self._zero_defaults(loaded_repo)
                return {
                    "is_git_repo": False,
                    "per_file": per_file,
                    "time_bomb_files": [],
                }

            repo_work_root = Path(repo.working_tree_dir).resolve()
            rel_map: dict[str, str] = {}
            loc_map: dict[str, int] = {}
            for py_file in loaded_repo.python_files:
                scan_rel = py_file.relative_to(loaded_repo.root_path).as_posix()
                try:
                    git_rel = py_file.resolve().relative_to(repo_work_root).as_posix()
                except ValueError:
                    git_rel = scan_rel
                rel_map[git_rel] = scan_rel
                loc_map[scan_rel] = _count_loc(py_file)

            agg: dict[str, dict[str, Any]] = {
                scan_rel: {
                    "commits_total": 0,
                    "commits_30d": 0,
                    "added": 0,
                    "deleted": 0,
                    "authors": set(),
                    "off_hours": 0,
                    "fix_commits": 0,
                }
                for scan_rel in loc_map
            }

            commits = list(repo.iter_commits(max_count=self.max_commits))
            if not commits:
                per_file = self._zero_defaults(loaded_repo)
                return {
                    "is_git_repo": False,
                    "per_file": per_file,
                    "time_bomb_files": [],
                }

            # Anchor recent window to repo HEAD timestamp so archived CVE snapshots retain 30d signals.
            anchor_dt = commits[0].authored_datetime
            cutoff_dt = anchor_dt - timedelta(days=self.recent_window_days)

            for commit in commits:
                authored_dt = commit.authored_datetime
                is_recent = authored_dt >= cutoff_dt
                is_off_hour = self._is_off_hours(authored_dt.hour)
                msg = (commit.message or "").strip()
                is_fix = bool(self._fix_pattern.search(msg))
                author_id = (
                    (commit.author.email or commit.author.name or "unknown")
                    .strip()
                    .lower()
                )

                try:
                    file_stats = commit.stats.files
                except Exception:
                    continue

                for changed_path, stat_vals in file_stats.items():
                    norm_changed = str(changed_path).replace("\\", "/")
                    scan_rel = rel_map.get(norm_changed)
                    if scan_rel is None:
                        continue

                    entry = agg[scan_rel]
                    entry["commits_total"] += 1
                    if is_recent:
                        entry["commits_30d"] += 1
                    entry["added"] += int(stat_vals.get("insertions", 0))
                    entry["deleted"] += int(stat_vals.get("deletions", 0))
                    entry["authors"].add(author_id)
                    if is_off_hour:
                        entry["off_hours"] += 1
                    if is_fix:
                        entry["fix_commits"] += 1

            per_file: dict[str, FileGitMetrics] = {}
            for scan_rel, entry in agg.items():
                total = entry["commits_total"]
                loc = loc_map[scan_rel]
                added = entry["added"]
                deleted = entry["deleted"]
                churn_intensity = (added + deleted) / max(loc, 1)
                off_ratio = (entry["off_hours"] / total) if total > 0 else 0.0
                fix_ratio = (entry["fix_commits"] / total) if total > 0 else 0.0

                per_file[scan_rel] = FileGitMetrics(
                    file_path=scan_rel,
                    is_git_repo=True,
                    commits_total=total,
                    commits_30d=entry["commits_30d"],
                    lines_added=added,
                    lines_deleted=deleted,
                    loc=loc,
                    churn_intensity=round(churn_intensity, 4),
                    unique_authors=len(entry["authors"]),
                    off_hours_commit_ratio=round(off_ratio, 4),
                    fix_keyword_ratio=round(fix_ratio, 4),
                )

            self._score_time_bombs(per_file)
            ranked = sorted(
                per_file.values(),
                key=lambda item: (item.time_bomb_score, item.commits_30d, item.churn_intensity),
                reverse=True,
            )
            top_bombs = [m.to_dict() for m in ranked[:top_k_time_bombs] if m.commits_total > 0]
            return {
                "is_git_repo": True,
                "per_file": per_file,
                "time_bomb_files": top_bombs,
            }
        except (git.InvalidGitRepositoryError, git.NoSuchPathError, ValueError):
            per_file = self._zero_defaults(loaded_repo)
            return {
                "is_git_repo": False,
                "per_file": per_file,
                "time_bomb_files": [],
            }
        finally:
            if close_after and repo is not None:
                try:
                    repo.close()
                except Exception:
                    pass

    @staticmethod
    def _score_time_bombs(per_file: dict[str, FileGitMetrics]) -> None:
        if not per_file:
            return
        max_c30 = max((m.commits_30d for m in per_file.values()), default=0) or 1
        max_churn = max((m.churn_intensity for m in per_file.values()), default=0.0) or 1.0
        max_authors = max((m.unique_authors for m in per_file.values()), default=0) or 1

        for m in per_file.values():
            norm_c30 = m.commits_30d / max_c30 if m.commits_30d > 0 else 0.0
            norm_churn = m.churn_intensity / max_churn if m.churn_intensity > 0 else 0.0
            norm_authors = m.unique_authors / max_authors if m.unique_authors > 0 else 0.0
            composite = (
                0.35 * norm_c30
                + 0.25 * norm_churn
                + 0.20 * m.fix_keyword_ratio
                + 0.10 * m.off_hours_commit_ratio
                + 0.10 * norm_authors
            )
            m.time_bomb_score = round(min(1.0, max(0.0, composite)) * 100.0, 2)

