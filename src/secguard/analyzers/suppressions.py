"""Inline finding suppression parsing and matching helpers."""

import re
from pathlib import Path


def decode_source_bytes(data: bytes) -> tuple[str, str]:
    """Decode supported UTF encodings and return their reported encoding name."""
    if data.startswith((b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00")):
        return data.decode("utf-32", errors="ignore"), "utf-32"
    if data.startswith((b"\xfe\xff", b"\xff\xfe")):
        return data.decode("utf-16", errors="ignore"), "utf-16"
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig", errors="ignore"), "utf-8-sig"

    sample = data[:4096]
    if len(sample) >= 4:
        even_bytes = sample[0::2]
        odd_bytes = sample[1::2]
        even_zero_ratio = even_bytes.count(0) / len(even_bytes)
        odd_zero_ratio = odd_bytes.count(0) / len(odd_bytes)
        if odd_zero_ratio > 0.3 and even_zero_ratio < 0.1:
            return data.decode("utf-16-le", errors="ignore"), "utf-16-le"
        if even_zero_ratio > 0.3 and odd_zero_ratio < 0.1:
            return data.decode("utf-16-be", errors="ignore"), "utf-16-be"

    return data.decode("utf-8", errors="ignore"), "utf-8"


_SUPPRESSION_MARKER = re.compile(
    r"(?:#|//)\s*secguard:\s*ignore(?:\s*\[([^\]]*)\])?(?![\w-])",
    re.IGNORECASE,
)


def normalize_cwe_id(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"(?:CWE[\s_-]*)?0*(\d+)", value.strip(), re.IGNORECASE)
    if not match:
        return None
    return f"CWE-{int(match.group(1))}"


_ISSUE_CWE_PATTERNS = (
    ("CWE-78", re.compile(r"\b(?:command|shell) injection\b", re.IGNORECASE)),
    ("CWE-89", re.compile(r"\bsql injection\b", re.IGNORECASE)),
    ("CWE-22", re.compile(r"\bpath traversal\b", re.IGNORECASE)),
    ("CWE-79", re.compile(r"\b(?:cross-site scripting|xss)\b", re.IGNORECASE)),
    ("CWE-918", re.compile(r"\bssrf\b", re.IGNORECASE)),
    ("CWE-94", re.compile(r"\b(?:code injection|code execution|dynamic eval)\b", re.IGNORECASE)),
    ("CWE-601", re.compile(r"\bopen redirect\b", re.IGNORECASE)),
    ("CWE-502", re.compile(r"\bdeseriali[sz]ation\b", re.IGNORECASE)),
    ("CWE-611", re.compile(r"\b(?:xxe|xml external entit)", re.IGNORECASE)),
    ("CWE-1336", re.compile(r"\bssti\b", re.IGNORECASE)),
    ("CWE-352", re.compile(r"\bcsrf\b", re.IGNORECASE)),
)


def finding_cwe_ids(finding: dict) -> set[str]:
    raw_cwe = finding.get("cwe")
    values = raw_cwe if isinstance(raw_cwe, (list, tuple, set)) else [raw_cwe]
    expanded_values = [
        part
        for value in values
        for part in (value.split(",") if isinstance(value, str) else [value])
    ]
    normalized = {
        cwe
        for value in expanded_values
        if (cwe := normalize_cwe_id(value)) is not None
    }
    if normalized:
        return normalized
    issue = str(finding.get("issue", ""))
    return {
        cwe
        for cwe, pattern in _ISSUE_CWE_PATTERNS
        if pattern.search(issue)
    }


def _suppression_directives(
    line: str,
    suffix: str,
) -> list[tuple[str, ...] | None]:
    quote = ""
    escaped = False
    hash_comments = {
        ".py", ".php", ".sh", ".ps1", ".yml", ".yaml", ".env",
        ".ini", ".conf", ".cfg",
    }
    slash_comments = {
        ".php", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts",
        ".cts", ".c", ".h", ".cpp", ".cc", ".hpp",
    }
    for index, character in enumerate(line):
        if escaped:
            escaped = False
            continue
        if quote:
            if character == "\\":
                escaped = True
            elif character == quote:
                quote = ""
            continue
        if character in {"'", '"', "`"}:
            quote = character
            continue
        if (
            line.startswith("//", index) and suffix in slash_comments
        ) or (
            character == "#" and suffix in hash_comments
        ):
            match = _SUPPRESSION_MARKER.match(line[index:])
            if not match:
                return []
            raw_scopes = match.group(1)
            if raw_scopes is None:
                return [None]
            scopes = tuple(scope.strip() for scope in raw_scopes.split(",") if scope.strip())
            return [scopes] if scopes else []
    return []


def _normalized_issue_slug(issue: object) -> str:
    return "-".join(re.findall(r"[a-z0-9]+", str(issue).lower()))


def _suppression_matches(
    directives: list[tuple[str, ...] | None],
    finding: dict,
) -> bool:
    if any(scopes is None for scopes in directives):
        return True
    issue_slug = _normalized_issue_slug(finding.get("issue", ""))
    finding_cwes = finding_cwe_ids(finding)
    for scopes in directives:
        for scope in scopes or ():
            cwe = normalize_cwe_id(scope)
            if cwe:
                if cwe in finding_cwes:
                    return True
                continue
            issue_scope = _normalized_issue_slug(scope)
            if issue_scope and (
                issue_slug == issue_scope
                or f"-{issue_scope}-" in f"-{issue_slug}-"
            ):
                return True
    return False


def _has_suppression_comment(line: str, suffix: str) -> bool:
    return bool(_suppression_directives(line, suffix))


def _mark_suppressed_findings(
    findings: list[dict],
    max_text_bytes: int = 20 * 1024 * 1024,
) -> int:
    source_cache: dict[Path, list[str]] = {}
    suppressed_count = 0
    for finding in findings:
        finding.setdefault("suppressed", False)
        if finding.get("is_history") or finding.get("suppressed"):
            continue
        path = Path(str(finding.get("abs_path", "")))
        try:
            lineno = int(finding.get("line", 0))
        except (TypeError, ValueError):
            continue
        if lineno < 1:
            continue
        try:
            if path not in source_cache:
                if not path.is_file() or path.stat().st_size > max_text_bytes:
                    source_cache[path] = []
                else:
                    lines, _ = decode_source_bytes(path.read_bytes())
                    source_cache[path] = lines.splitlines()
        except (OSError, ValueError):
            source_cache[path] = []
            continue
        source_lines = source_cache[path]
        if lineno > len(source_lines):
            continue
        current_line = source_lines[lineno - 1]
        previous_line = source_lines[lineno - 2] if lineno > 1 else ""
        suffix = path.suffix.lower()
        directives = [
            *_suppression_directives(current_line, suffix),
            *_suppression_directives(previous_line, suffix),
        ]
        if _suppression_matches(directives, finding):
            finding["suppressed"] = True
            suppressed_count += 1
    return suppressed_count
