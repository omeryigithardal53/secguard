import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import yaml


LANGUAGE_EXTENSIONS = {
    "python": {".py"},
    "javascript": {".js", ".jsx", ".mjs", ".cjs"},
    "typescript": {".ts", ".tsx", ".mts", ".cts"},
    "php": {".php"},
    "c": {".c", ".h", ".cpp", ".cc", ".hpp"},
    "yaml": {".yml", ".yaml"},
    "terraform": {".tf"},
    "shell": {".sh"},
    "powershell": {".ps1"},
    "batch": {".bat"},
    "html": {".html"},
    "css": {".css"},
    "json": {".json"},
    "sql": {".sql"},
    "dockerfile": {".dockerfile"},
    "text": {".txt", ".log", ".md", ".env", ".ini", ".conf", ".cfg"},
}
LANGUAGE_ALIASES = {
    "py": "python",
    "js": "javascript",
    "ts": "typescript",
    "c++": "c",
}
VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
MAX_MATCHES_PER_RULE = 25


@dataclass(frozen=True)
class CustomRule:
    id: str
    message: str
    severity: str
    pattern_text: str
    pattern: re.Pattern[str]
    cwe: str | None = None
    languages: tuple[str, ...] = ()
    fix_hint: str | None = None

    def applies_to(self, extension: str) -> bool:
        return not self.languages or any(
            extension.lower() in LANGUAGE_EXTENSIONS[language]
            for language in self.languages
        )

    def cache_record(self) -> dict:
        return {
            "id": self.id,
            "message": self.message,
            "severity": self.severity,
            "pattern": self.pattern_text,
            "cwe": self.cwe,
            "languages": self.languages,
            "fix_hint": self.fix_hint,
        }


def _validate_rule(rule: object, path: Path, index: int) -> CustomRule:
    prefix = f"Custom rules file '{path}', rule {index}"
    if not isinstance(rule, dict):
        raise ValueError(f"{prefix} must be a mapping.")

    required = ("id", "message", "severity", "pattern")
    missing = [
        key for key in required
        if not isinstance(rule.get(key), str) or not rule[key].strip()
    ]
    if missing:
        raise ValueError(
            f"{prefix} is missing required non-empty field(s): {', '.join(missing)}."
        )

    severity = rule["severity"].upper()
    if severity not in VALID_SEVERITIES:
        raise ValueError(
            f"{prefix} has invalid severity '{rule['severity']}'; "
            "expected LOW, MEDIUM, HIGH, or CRITICAL."
        )
    try:
        pattern = re.compile(rule["pattern"])
    except re.error as error:
        raise ValueError(f"{prefix} has invalid regex in 'pattern': {error}") from error

    raw_languages = rule.get("languages", [])
    if not isinstance(raw_languages, list) or not all(
        isinstance(language, str) and language.strip()
        for language in raw_languages
    ):
        raise ValueError(f"{prefix}: 'languages' must be a list of language names.")
    languages = tuple(
        dict.fromkeys(
            LANGUAGE_ALIASES.get(language.strip().lower(), language.strip().lower())
            for language in raw_languages
        )
    )
    unknown_languages = sorted(set(languages) - LANGUAGE_EXTENSIONS.keys())
    if unknown_languages:
        supported = ", ".join(sorted(LANGUAGE_EXTENSIONS))
        raise ValueError(
            f"{prefix} has unsupported language(s): {', '.join(unknown_languages)}. "
            f"Supported languages: {supported}."
        )

    cwe = rule.get("cwe")
    if cwe is not None and (not isinstance(cwe, str) or not cwe.strip()):
        raise ValueError(f"{prefix}: 'cwe' must be a non-empty string when provided.")
    fix_hint = rule.get("fix_hint")
    if fix_hint is not None and not isinstance(fix_hint, str):
        raise ValueError(f"{prefix}: 'fix_hint' must be a string when provided.")

    return CustomRule(
        id=rule["id"].strip(),
        message=rule["message"].strip(),
        severity=severity,
        pattern_text=rule["pattern"],
        pattern=pattern,
        cwe=cwe.strip() if isinstance(cwe, str) else None,
        languages=languages,
        fix_hint=fix_hint,
    )


def load_custom_rules(paths: Iterable[str | Path]) -> list[CustomRule]:
    loaded: list[CustomRule] = []
    for raw_path in paths:
        path = Path(raw_path)
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except OSError as error:
            raise ValueError(f"Could not read custom rules file '{path}': {error}") from error
        except yaml.YAMLError as error:
            raise ValueError(f"Could not parse custom rules file '{path}': {error}") from error

        if not isinstance(data, dict):
            raise ValueError(f"Custom rules file '{path}' must contain a mapping.")
        rules = data.get("rules")
        if not isinstance(rules, list):
            raise ValueError(
                f"Custom rules file '{path}' must contain a top-level 'rules' list."
            )
        loaded.extend(
            _validate_rule(rule, path, index)
            for index, rule in enumerate(rules, start=1)
        )
    return loaded


def find_custom_rule_findings(
    rules: list[CustomRule],
    content: str,
    file_path: Path,
    relative_path: str,
    extension: str,
) -> list[dict]:
    lines = content.splitlines()
    findings = []
    for rule in rules:
        if not rule.applies_to(extension):
            continue
        for match_index, match in enumerate(rule.pattern.finditer(content)):
            if match_index >= MAX_MATCHES_PER_RULE:
                break
            line_number = content.count("\n", 0, match.start()) + 1
            line = lines[line_number - 1] if line_number <= len(lines) else ""
            finding = {
                "file": relative_path,
                "abs_path": str(file_path),
                "line": line_number,
                "is_binary": False,
                "issue": rule.message,
                "explanation": f"Matched custom rule '{rule.id}'.",
                "code": (line.strip() or match.group(0))[:500],
                "context": match.group(0)[:1500],
                "severity": rule.severity,
                "rule_id": rule.id,
                "custom_rule": True,
            }
            if rule.cwe:
                finding["cwe"] = rule.cwe
            if rule.fix_hint is not None:
                finding["fix_hint"] = rule.fix_hint
            findings.append(finding)
    return findings
