import fnmatch
import hashlib
import json
import os
import re
import warnings
from dataclasses import dataclass, field
from pathlib import Path
import httpx
import yaml

CONFIG_DIR = Path.home() / ".secguard"
CONFIG_FILE = CONFIG_DIR / "config.json"


@dataclass
class ProjectConfig:
    """Project-level scanning options loaded from the target root."""

    exclude_paths: list[str] = field(default_factory=list)
    custom_sanitizers: list[str] = field(default_factory=list)
    custom_rules: list[dict] = field(default_factory=list)
    rules_file: list[Path] = field(default_factory=list)
    fail_on: str | None = None
    max_file_size: int | None = None
    workers: int | None = None
    min_severity: str | None = None
    no_ai: bool | None = None

    @classmethod
    def load(
        cls,
        root: str | Path,
        config_path: str | Path | None = None,
    ) -> "ProjectConfig":
        root = Path(root)
        if config_path is not None:
            path = Path(config_path)
        else:
            candidates = (
                root / ".secguard.yml",
                root / ".secguard.yaml",
                root / ".secguard.json",
            )
            path = next((candidate for candidate in candidates if candidate.is_file()), None)
        if path is None:
            return cls()
        if not path.is_file():
            raise ValueError(f"Project configuration file '{path}' does not exist.")
        try:
            text = path.read_text(encoding="utf-8")
            data = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
        except (OSError, json.JSONDecodeError, yaml.YAMLError, ValueError) as error:
            raise ValueError(f"Could not parse project configuration '{path}': {error}") from error
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ValueError(f"Project configuration '{path}' must contain an object.")
        values = {}
        for key in ("exclude_paths", "custom_sanitizers", "custom_rules"):
            value = data.get(key, [])
            if not isinstance(value, list):
                raise ValueError(f"Project configuration '{path}': '{key}' must be a list.")
            values[key] = value
        raw_rules_files = data.get("rules_file", [])
        if isinstance(raw_rules_files, str):
            raw_rules_files = [raw_rules_files]
        if not isinstance(raw_rules_files, list) or not all(
            isinstance(item, str) and item.strip()
            for item in raw_rules_files
        ):
            raise ValueError(
                f"Project configuration '{path}': 'rules_file' must be a path or a list of paths."
            )
        values["rules_file"] = [
            (path.parent / Path(rule_path.strip())).resolve()
            if not Path(rule_path.strip()).is_absolute()
            else Path(rule_path.strip())
            for rule_path in raw_rules_files
        ]
        if not all(isinstance(item, str) for item in values["exclude_paths"]):
            raise ValueError(f"Project configuration '{path}': 'exclude_paths' entries must be strings.")
        if not all(isinstance(item, str) for item in values["custom_sanitizers"]):
            raise ValueError(f"Project configuration '{path}': 'custom_sanitizers' entries must be strings.")
        for rule in values["custom_rules"]:
            if not isinstance(rule, dict) or not all(
                isinstance(rule.get(key), str) and rule[key]
                for key in ("id", "pattern", "issue", "severity")
            ):
                raise ValueError("Each custom rule must define id, pattern, issue, and severity.")
            try:
                re.compile(rule["pattern"])
            except re.error as error:
                raise ValueError(f"Invalid custom rule pattern '{rule['id']}': {error}") from error
        fail_on = data.get("fail_on")
        if fail_on is not None and not isinstance(fail_on, str):
            raise ValueError(f"Project configuration '{path}': 'fail_on' must be a string or null.")

        max_file_size = data.get("max_file_size")
        if max_file_size is not None and (
            not isinstance(max_file_size, int) or isinstance(max_file_size, bool)
            or max_file_size < 0
        ):
            raise ValueError(
                f"Project configuration '{path}': 'max_file_size' must be an integer of zero or greater."
            )
        workers = data.get("workers")
        if workers is not None and (
            not isinstance(workers, int) or isinstance(workers, bool) or workers < 1
        ):
            raise ValueError(
                f"Project configuration '{path}': 'workers' must be an integer of at least 1."
            )
        min_severity = data.get("min_severity")
        if min_severity is not None:
            if not isinstance(min_severity, str) or min_severity.upper() not in {
                "LOW", "MEDIUM", "HIGH", "CRITICAL",
            }:
                raise ValueError(
                    f"Project configuration '{path}': 'min_severity' must be LOW, MEDIUM, HIGH, or CRITICAL."
                )
            min_severity = min_severity.upper()
        no_ai = data.get("no_ai")
        if no_ai is not None and not isinstance(no_ai, bool):
            raise ValueError(
                f"Project configuration '{path}': 'no_ai' must be a boolean."
            )
        return cls(
            **values,
            fail_on=fail_on,
            max_file_size=max_file_size,
            workers=workers,
            min_severity=min_severity,
            no_ai=no_ai,
        )

    def excludes(self, relative_path: str) -> bool:
        normalized = relative_path.replace("\\", "/")
        if normalized.startswith("./"):
            normalized = normalized[2:]
        for pattern in self.exclude_paths:
            pattern = pattern.replace("\\", "/").rstrip("/")
            if (
                fnmatch.fnmatchcase(normalized, pattern)
                or Path(normalized).match(pattern)
                or normalized == pattern
                or normalized.startswith(pattern + "/")
            ):
                return True
        return False


class BaselineManager:
    """Read, write, and compare finding fingerprints in a JSON baseline."""

    @staticmethod
    def compute_fingerprint(finding: dict) -> str:
        raw_file = str(finding.get("file") or finding.get("abs_path") or "")
        file_key = Path(raw_file.replace("\\", "/")).name.strip()
        raw_issue = " ".join(str(finding.get("issue") or "").split())
        issue_key = re.sub(r"\bsource line \d+\b", "source line <n>", raw_issue, flags=re.IGNORECASE)
        code_key = " ".join(str(finding.get("code") or "").split())
        return hashlib.sha256(
            f"{file_key}|{issue_key}|{code_key}".encode("utf-8")
        ).hexdigest()

    @classmethod
    def save_baseline(cls, path: str | Path, findings: list[dict]) -> None:
        for finding in findings:
            finding["fingerprint"] = cls.compute_fingerprint(finding)
        fingerprints = sorted({finding["fingerprint"] for finding in findings})
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(
                {"fingerprints": fingerprints, "findings": findings},
                indent=2,
            ) + "\n",
            encoding="utf-8",
        )

    @classmethod
    def load_fingerprints(cls, path: str | Path) -> set[str]:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return set()
        except (OSError, json.JSONDecodeError) as error:
            raise ValueError(f"Could not read baseline '{path}': {error}") from error
        if isinstance(data, dict):
            fingerprints = data.get("fingerprints", [])
            if not isinstance(fingerprints, list) or not all(
                isinstance(item, (str, dict)) for item in fingerprints
            ):
                raise ValueError(f"Baseline '{path}' must contain a fingerprints list.")
            known = {entry for entry in fingerprints if isinstance(entry, str)}
            records = [entry for entry in fingerprints if isinstance(entry, dict)]
            for key, entries in data.items():
                if key == "fingerprints":
                    continue
                if key in {"findings", "records"} and not isinstance(entries, list):
                    raise ValueError(
                        f"Baseline '{path}' must contain finding records as a list."
                    )
                if isinstance(entries, list):
                    records.extend(entry for entry in entries if isinstance(entry, dict))
            if "file" in data and any(key in data for key in ("issue", "code")):
                records.append(data)
        elif isinstance(data, list):
            if not all(isinstance(entry, (str, dict)) for entry in data):
                raise ValueError(
                    f"Baseline '{path}' must contain fingerprints or finding records."
                )
            known = {entry for entry in data if isinstance(entry, str)}
            records = [entry for entry in data if isinstance(entry, dict)]
        else:
            raise ValueError(
                f"Baseline '{path}' must contain fingerprints or finding records."
            )
        known.update(cls.compute_fingerprint(entry) for entry in records)
        return known

    @classmethod
    def filter_new_findings(cls, path: str | Path, findings: list[dict]) -> list[dict]:
        known = cls.load_fingerprints(path)
        return [
            finding for finding in findings
            if cls.compute_fingerprint(finding) not in known
        ]


NON_CHAT_MODEL_MARKERS = (
    "whisper", "orpheus", "tts", "guard", "playai", "embed", "moderation",
    "imagen", "veo", "allam", "safeguard",
)
PREFERRED_GROQ_MODELS = (
    "llama-3.3-70b-versatile",
    "qwen/qwen3-32b",
    "moonshotai/kimi-k2-instruct",
)


def fetch_active_models(base_url: str, api_key: str) -> list[str]:
    """Fetch available chat models and omit known non-chat models."""
    try:
        url = f"{base_url.rstrip('/')}/models"
        headers = {"Authorization": f"Bearer {api_key}"}
        resp = httpx.get(url, headers=headers, timeout=8.0)
        if resp.status_code != 200:
            return []

        payload = resp.json()
        entries = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(entries, list):
            return []

        models = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            model_id = entry.get("id")
            if not isinstance(model_id, str) or not model_id:
                continue
            if any(marker in model_id.lower() for marker in NON_CHAT_MODEL_MARKERS):
                continue
            models.append(model_id)
        return models
    except (httpx.HTTPError, ValueError, TypeError, AttributeError):
        return []


def order_active_models(models: list[str]) -> list[str]:
    preferred_order = {
        model: index for index, model in enumerate(PREFERRED_GROQ_MODELS)
    }

    def priority(item: tuple[int, str]) -> tuple[int, int]:
        index, model = item
        normalized = model.lower()
        if "llama-4" in normalized or "llama-3" in normalized:
            return 0, index
        if "qwen3" in normalized or "gpt-oss" in normalized:
            return len(preferred_order) + 2, index
        if normalized in preferred_order:
            return preferred_order[normalized] + 1, index
        if "32b" in normalized or "versatile" in normalized:
            return len(preferred_order) + 3, index
        if "20b" in normalized:
            return len(preferred_order) + 4, index
        return len(preferred_order) + 5, index

    return [
        model
        for _, model in sorted(enumerate(models), key=priority)
    ]


def select_active_model(models: list[str]) -> str | None:
    ordered_models = order_active_models(models)
    return ordered_models[0] if ordered_models else None


def select_next_active_model(models: list[str], tried: set[str]) -> str | None:
    return next(
        (model for model in order_active_models(models) if model not in tried),
        None,
    )


def fetch_active_model(base_url: str, api_key: str, fallback: str) -> str:
    """Fetch an active model or return the provider-specific fallback."""
    return select_active_model(fetch_active_models(base_url, api_key)) or fallback


def detect_provider_from_key(raw_key: str) -> dict:
    """Detect the provider and active model from the API key prefix."""
    key = raw_key.strip()

    if not key or key.lower() == "ollama":
        return {
            "provider": "ollama",
            "base_url": "http://localhost:11434/v1",
            "api_key": "ollama",
            "model": "qwen2.5-coder:7b",
        }

    if key.startswith("gsk_"):
        base_url = "https://api.groq.com/openai/v1"
        models = fetch_active_models(base_url, key)
        model = select_active_model(models)
        if model is None:
            raise ValueError(
                "Could not fetch Groq chat models. Check the API key and access to /models."
            )
        return {
            "provider": "groq",
            "base_url": base_url,
            "api_key": key,
            "model": model,
            "models": models,
        }

    if key.startswith("AIza"):
        base_url = "https://generativelanguage.googleapis.com/v1beta/openai/"
        return {
            "provider": "gemini",
            "base_url": base_url,
            "api_key": key,
            "model": fetch_active_model(base_url, key, "gemini-2.5-flash"),
        }

    if key.startswith("sk-or-"):
        base_url = "https://openrouter.ai/api/v1"
        return {
            "provider": "openrouter",
            "base_url": base_url,
            "api_key": key,
            "model": fetch_active_model(base_url, key, "qwen/qwen-2.5-coder-32b-instruct:free"),
        }

    raise ValueError(
        "Unrecognized API key. Enter a valid Groq (gsk_...), Gemini (AIza...), or OpenRouter (sk-or-...) key."
    )


def save_config(provider_name: str, base_url: str, api_key: str, model: str) -> None:
    """Save user settings to a local JSON file."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    data = {
        "provider": provider_name,
        "base_url": base_url,
        "api_key": api_key,
        "model": model,
    }
    CONFIG_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        os.chmod(CONFIG_FILE, 0o600)
    except OSError as error:
        warnings.warn(
            f"Could not set configuration file permissions to 0o600: {error}",
            RuntimeWarning,
            stacklevel=2,
        )


def load_config() -> dict | None:
    """Read saved settings, returning None if no settings have been saved."""
    if not CONFIG_FILE.exists():
        return None
    try:
        return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
