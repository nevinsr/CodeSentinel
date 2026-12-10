"""Offline NVD CVSS, EPSS, and CISA KEV threat intelligence lookup."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from src.config_loader import PROJECT_ROOT, load_config

_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


class OfflineThreatIntel:
    """Provides 100% offline CVSS, EPSS, and CISA KEV metrics by CWE category."""

    def __init__(
        self,
        intel_path: str | Path | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        cfg = config or load_config()
        kb_dir = PROJECT_ROOT / cfg.get("paths", {}).get("knowledge_base_dir", "data/knowledge_base")
        self.intel_path = Path(intel_path) if intel_path else kb_dir / "cwe_threat_intel.json"
        payload = json.loads(self.intel_path.read_text(encoding="utf-8"))
        self._cwes: dict[str, dict[str, Any]] = payload.get("cwes", {})
        self._fallback: dict[str, Any] = self._cwes.get(
            "Other-CWE", {"cvss_v3_median": 6.5, "epss_prob": 0.10, "in_cisa_kev": 0}
        )

    @staticmethod
    def _normalize_key(cwe_id: str | None) -> str:
        if not cwe_id:
            return "Other-CWE"
        text = str(cwe_id).strip()
        match = _CWE_RE.search(text)
        return match.group(0).upper() if match else "Other-CWE"

    def lookup(self, cwe_id: str | None) -> tuple[float, float, int]:
        """Return (cwe_avg_cvss, cwe_avg_epss, in_cisa_kev_flag) with safe fallback."""
        key = self._normalize_key(cwe_id)
        entry = self._cwes.get(key, self._fallback)
        cvss = float(entry.get("cvss_v3_median", self._fallback["cvss_v3_median"]))
        epss = float(entry.get("epss_prob", self._fallback["epss_prob"]))
        kev = int(entry.get("in_cisa_kev", self._fallback["in_cisa_kev"]))
        return cvss, epss, kev

    def lookup_dict(self, cwe_id: str | None) -> dict[str, Any]:
        """Return structured threat intel fields for a CWE."""
        cvss, epss, kev = self.lookup(cwe_id)
        key = self._normalize_key(cwe_id)
        entry = self._cwes.get(key, self._fallback)
        return {
            "cwe_key": key if key in self._cwes else "Other-CWE",
            "cwe_name": entry.get("name", "Other or Unclassified Weakness"),
            "cwe_avg_cvss": cvss,
            "cwe_avg_epss": epss,
            "in_cisa_kev_flag": kev,
        }

