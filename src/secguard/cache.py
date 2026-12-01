import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any

CACHE_VERSION = "1.1.0"
CACHE_FILENAME = ".secguard-cache.json"


def make_ai_key(
    file_content: str,
    finding: dict,
    provider: str,
    model: str,
) -> str:
    payload = json.dumps(
        {
            "file_content": file_content,
            "finding": finding,
            "provider": provider,
            "model": model,
        },
        ensure_ascii=False,
        sort_keys=True,
        default=str,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class ScanCache:
    def __init__(self, project_root: str | Path):
        self.project_root = Path(project_root)
        self.path = self.project_root / CACHE_FILENAME
        self._data = {
            "version": CACHE_VERSION,
            "ai_verdicts": {},
            "static_findings": {},
            "static_stats": {},
        }
        self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return
        except (json.JSONDecodeError, UnicodeDecodeError):
            return

        if not isinstance(data, dict) or data.get("version") != CACHE_VERSION:
            return

        ai_verdicts = data.get("ai_verdicts")
        static_findings = data.get("static_findings")
        if isinstance(ai_verdicts, dict) and isinstance(static_findings, dict):
            self._data = {
                "version": CACHE_VERSION,
                "ai_verdicts": ai_verdicts,
                "static_findings": static_findings,
                "static_stats": (
                    data.get("static_stats")
                    if isinstance(data.get("static_stats"), dict)
                    else {}
                ),
            }

    def _write(self) -> None:
        self.project_root.mkdir(parents=True, exist_ok=True)
        temporary_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.project_root,
                prefix=f"{CACHE_FILENAME}.",
                suffix=".tmp",
                delete=False,
            ) as temporary_file:
                temporary_path = Path(temporary_file.name)
                json.dump(self._data, temporary_file, ensure_ascii=False, indent=2)
                temporary_file.write("\n")
                temporary_file.flush()
                os.fsync(temporary_file.fileno())
            os.replace(temporary_path, self.path)
        finally:
            if temporary_path is not None and temporary_path.exists():
                temporary_path.unlink()

    def get_ai_verdict(self, key: str) -> dict | None:
        verdict = self._data["ai_verdicts"].get(key)
        return verdict if isinstance(verdict, dict) else None

    def set_ai_verdict(self, key: str, verdict: dict) -> None:
        self._data["ai_verdicts"][key] = verdict
        self._write()

    def get_static_findings(self, project_fingerprint: str) -> Any:
        return self._data["static_findings"].get(project_fingerprint)

    def set_static_findings(
        self,
        project_fingerprint: str,
        findings: list[dict],
        stats: dict | None = None,
    ) -> None:
        self._data["static_findings"][project_fingerprint] = findings
        if stats is not None:
            self._data["static_stats"][project_fingerprint] = stats
        self._write()

    def get_static_stats(self, project_fingerprint: str) -> dict | None:
        stats = self._data["static_stats"].get(project_fingerprint)
        return stats if isinstance(stats, dict) else None
