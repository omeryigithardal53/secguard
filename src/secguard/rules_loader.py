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
    "go": {".go"},
    "java": {".java"},
    "yaml": {".yml", ".yaml"},
    "dockerfile": {".dockerfile"},
    "terraform": {".tf"},
    "shell": {".sh"},
    "powershell": {".ps1"},
    "batch": {".bat"},
    "html": {".html"},
    "css": {".css"},
    "json": {".json"},
    "sql": {".sql"},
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
MAX_RULE_LINE_LENGTH = 1500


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
    extensions: tuple[str, ...] = ()
    pattern_not_text: str | None = None
    pattern_not: re.Pattern[str] | None = None
    category: str = "Custom Rule"
    owasp: str | None = None
    remediation: str | None = None

    def applies_to(self, extension: str) -> bool:
        extension = extension.lower()
        if not self.languages and not self.extensions:
            return True
        language_match = any(
            extension in LANGUAGE_EXTENSIONS[language]
            for language in self.languages
        )
        extension_match = extension in self.extensions
        return language_match or extension_match

    def cache_record(self) -> dict:
        return {
            "id": self.id,
            "message": self.message,
            "severity": self.severity,
            "pattern": self.pattern_text,
            "pattern_not": self.pattern_not_text,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "category": self.category,
            "languages": self.languages,
            "extensions": self.extensions,
            "fix_hint": self.fix_hint,
            "remediation": self.remediation,
        }


def discover_default_rule_paths(project_root: str | Path) -> list[Path]:
    root = Path(project_root)
    paths = []
    default_file = root / ".secguard-rules.yml"
    rules_directory = root / ".secguard" / "rules"
    if default_file.is_file():
        paths.append(default_file)
    if rules_directory.is_dir():
        paths.append(rules_directory)
    return paths


def _validate_rule(rule: object, path: Path, index: int) -> CustomRule:
    prefix = f"Custom rules file '{path}', rule {index}"
    if not isinstance(rule, dict):
        raise ValueError(f"{prefix} must be a mapping.")

    rule_id = rule.get("id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise ValueError(f"{prefix} is missing required non-empty field: id.")

    title = rule.get("title")
    message = rule.get("message")
    description = next(
        (
            value.strip()
            for value in (title, message)
            if isinstance(value, str) and value.strip()
        ),
        None,
    )
    if description is None:
        raise ValueError(
            f"{prefix} is missing required non-empty field: title or message."
        )

    pattern_text = rule.get("pattern")
    if not isinstance(pattern_text, str) or not pattern_text.strip():
        raise ValueError(f"{prefix} is missing required non-empty field: pattern.")
    try:
        pattern = re.compile(pattern_text)
    except re.error as error:
        raise ValueError(f"{prefix} has invalid regex in 'pattern': {error}") from error

    pattern_not_text = rule.get("pattern_not")
    pattern_not = None
    if pattern_not_text is not None:
        if not isinstance(pattern_not_text, str) or not pattern_not_text.strip():
            raise ValueError(f"{prefix}: 'pattern_not' must be a non-empty regex.")
        try:
            pattern_not = re.compile(pattern_not_text)
        except re.error as error:
            raise ValueError(
                f"{prefix} has invalid regex in 'pattern_not': {error}"
            ) from error

    severity = rule.get("severity", "MEDIUM")
    if not isinstance(severity, str) or severity.upper() not in VALID_SEVERITIES:
        expected = ", ".join(sorted(VALID_SEVERITIES))
        raise ValueError(
            f"{prefix} has invalid severity '{severity}'; expected {expected}."
        )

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

    raw_extensions = rule.get("extensions", [])
    if not isinstance(raw_extensions, list) or not all(
        isinstance(extension, str) and extension.strip()
        for extension in raw_extensions
    ):
        raise ValueError(f"{prefix}: 'extensions' must be a list of extensions.")
    extensions = tuple(dict.fromkeys(
        extension.strip().lower()
        if extension.strip().startswith(".")
        else f".{extension.strip().lower()}"
        for extension in raw_extensions
    ))

    metadata = {}
    for field in ("cwe", "owasp", "category", "remediation"):
        value = rule.get(field)
        if field == "remediation" and value is None:
            value = rule.get("fix_hint")
        if value is not None and (not isinstance(value, str) or not value.strip()):
            label = "remediation or fix_hint" if field == "remediation" else field
            raise ValueError(f"{prefix}: '{label}' must be a non-empty string.")
        metadata[field] = value.strip() if isinstance(value, str) else None

    return CustomRule(
        id=rule_id.strip(),
        message=description,
        severity=severity.upper(),
        pattern_text=pattern_text,
        pattern=pattern,
        pattern_not_text=pattern_not_text,
        pattern_not=pattern_not,
        languages=languages,
        extensions=extensions,
        fix_hint=metadata["remediation"],
        category=metadata["category"] or "Custom Rule",
        cwe=metadata["cwe"],
        owasp=metadata["owasp"],
        remediation=metadata["remediation"],
    )


def _yaml_files(path: Path) -> list[Path]:
    if path.is_dir():
        try:
            return sorted(
                (
                    candidate
                    for candidate in path.rglob("*")
                    if candidate.is_file()
                    and candidate.suffix.lower() in {".yaml", ".yml"}
                ),
                key=lambda candidate: str(candidate),
            )
        except OSError as error:
            raise ValueError(
                f"Could not read custom rules directory '{path}': {error}"
            ) from error
    if not path.is_file():
        raise ValueError(f"Custom rules path '{path}' does not exist or is not a file.")
    if path.suffix.lower() not in {".yaml", ".yml"}:
        raise ValueError(f"Custom rules file '{path}' must use .yaml or .yml.")
    return [path]


def load_custom_rules(paths: Iterable[str | Path]) -> list[CustomRule]:
    loaded: list[CustomRule] = []
    seen_ids: set[str] = set()
    seen_files: set[Path] = set()
    for raw_path in paths:
        path = Path(raw_path)
        for rules_file in _yaml_files(path):
            resolved_file = rules_file.resolve()
            if resolved_file in seen_files:
                continue
            seen_files.add(resolved_file)
            try:
                data = yaml.safe_load(rules_file.read_text(encoding="utf-8"))
            except (OSError, UnicodeError) as error:
                raise ValueError(
                    f"Could not read custom rules file '{rules_file}': {error}"
                ) from error
            except yaml.YAMLError as error:
                raise ValueError(
                    f"Could not parse custom rules file '{rules_file}': {error}"
                ) from error

            if isinstance(data, dict):
                rules = data.get("rules")
            elif isinstance(data, list):
                rules = data
            else:
                rules = None
            if not isinstance(rules, list):
                raise ValueError(
                    f"Custom rules file '{rules_file}' must contain a 'rules' list "
                    "or a top-level rule list."
                )
            for index, raw_rule in enumerate(rules, start=1):
                rule = _validate_rule(raw_rule, rules_file, index)
                if rule.id in seen_ids:
                    raise ValueError(f"Duplicate custom rule id '{rule.id}'.")
                seen_ids.add(rule.id)
                loaded.append(rule)
    return loaded


def find_custom_rule_findings(
    rules: list[CustomRule],
    content: str,
    file_path: Path,
    relative_path: str,
    extension: str,
) -> list[dict]:
    findings = []
    for rule in rules:
        if not rule.applies_to(extension):
            continue
        match_count = 0
        for line_number, line in enumerate(content.splitlines(), start=1):
            if len(line) > MAX_RULE_LINE_LENGTH:
                continue
            if rule.pattern_not is not None and rule.pattern_not.search(line):
                continue
            for match in rule.pattern.finditer(line):
                match_count += 1
                if match_count > MAX_MATCHES_PER_RULE:
                    break
                matched_text = match.group(0)
                findings.append({
                    "file": relative_path,
                    "abs_path": str(file_path),
                    "line": line_number,
                    "is_binary": False,
                    "issue": rule.message,
                    "explanation": f"Matched custom rule '{rule.id}'.",
                    "code": (line.strip() or matched_text)[:500],
                    "context": matched_text[:1500],
                    "severity": rule.severity,
                    "rule_id": rule.id,
                    "custom_rule": True,
                    "category": rule.category,
                })
                if rule.cwe:
                    findings[-1]["cwe"] = rule.cwe
                if rule.owasp:
                    findings[-1]["owasp"] = rule.owasp
                if rule.remediation:
                    findings[-1]["remediation"] = rule.remediation
                    findings[-1]["fix_hint"] = rule.remediation
                elif rule.fix_hint:
                    findings[-1]["fix_hint"] = rule.fix_hint
            if match_count > MAX_MATCHES_PER_RULE:
                break
    return findings
