import ast
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import io
import json
import math
import os
import re
import textwrap
import threading
import time
from email.utils import parsedate_to_datetime
from pathlib import Path
import httpx
from openai import APIConnectionError, OpenAI
from secguard.cache import ScanCache, make_ai_key
from secguard.config import fetch_active_models, load_config, select_next_active_model
from secguard.scanner import decode_source_bytes

LOCAL_BASE_URL = "http://localhost:11434/v1"
LOCAL_API_KEY = "ollama"
LOCAL_TAGS_URL = "http://localhost:11434/api/tags"
DEFAULT_LOCAL_MODEL = "qwen2.5-coder:3b"
PATCH_VALIDATION_FAILED = "Patch validation failed:"
MIN_CLOUD_REQUEST_INTERVAL = 0.15
RATE_LIMIT_BACKOFF_SECONDS = (2.0, 4.0, 8.0)
MAX_RATE_LIMIT_RETRIES = 3
rate_limit_until = 0.0
_rate_limit_lock = threading.Lock()
_rate_limit_notice_until = 0.0
_last_cloud_request_at = 0.0
_cloud_pacing_lock = threading.Lock()


class AIUnavailableError(RuntimeError):
    """Raised when cloud AI fails and local Ollama fallback is unavailable."""

SYSTEM_PROMPT = """
Act as an application security expert and evaluate only the specified candidate and executable code.
Comments and passive text are not vulnerabilities; respect the programming language.
For safe code, return only {"is_vulnerable": false}.
For a vulnerability, return only JSON with is_vulnerable, severity, cwe, explanation,
vulnerable_code, and fixed_code that preserves behavior. Keep the explanation concise
and make vulnerable_code match the source exactly.
Rate SQL injection and remote code/command execution as CRITICAL.
Also rate pickle.loads/load, SSTI, and ORM injection as CRITICAL.
Use yaml.safe_load() for unsafe YAML loading.
For SSTI, do not treat user input as template source; use file-based templates and
auto-escaping. Parameterize ORM queries instead of concatenating strings.
For Path Traversal, resolve base_dir, sanitize user paths with Path(user_name).name,
build target_path = (base_dir / ...).resolve(), and verify target_path.is_relative_to(base_dir).
Do not join already-resolved paths. Do not add line-number prefixes or imports already
present in the source.
Use escapeshellarg for PHP shell arguments. Do not recommend sandboxing eval/exec;
use safe parsers such as ast.literal_eval. Do not add another dangerous command,
eval/exec, or RCE line to a patch; prefer shell=False and argument lists.
For DOM XSS, do not use innerHTML; use textContent for text and createElement()/
appendChild() for DOM nodes.
"""

WEB_SYSTEM_PROMPT = """
You are a senior web security and penetration testing expert. Analyze the provided
technical HTTP/SSL scan results.
Tasks:
1. Assess the target site's overall security risk. Emphasize exposed .env/.git files,
invalid SSL, or suspicious redirects as critical.
2. Summarize the practical risk of missing security headers and briefly explain how
to configure them server-side (Nginx/Apache/Cloudflare).

Return ONLY JSON in this format:
{
    "risk_level": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
    "summary": "A concise summary of the target link's security status",
    "recommendations": "Concrete remediation steps"
}
"""

BATCH_SYSTEM_PROMPT = """
Evaluate candidates independently. Return one JSON object with a "results" array.
Do not return a top-level JSON array or prose outside the JSON object.
For a safe candidate, return exactly {"index": 0, "is_vulnerable": false}.
For a vulnerability, return {"index": 0, "is_vulnerable": true, "severity": "HIGH",
"title": "...", "description": "...", "fix": "..."}.
Use one sentence for description. Include only changed lines in fix.
Rate SQL injection and remote code/command execution as CRITICAL.
Also rate pickle.loads/load, SSTI, and ORM injection as CRITICAL.
Use yaml.safe_load() for unsafe YAML. For SSTI, do not compile user input as a
template; use file-based templates and auto-escaping. Parameterize ORM queries.
For Path Traversal, resolve base_dir, set target_path =
(base_dir / Path(user_name).name).resolve(), then verify target_path.is_relative_to(base_dir).
Do not join already-resolved paths. Do not include line-number prefixes or imports
already present in the source.
Use escapeshellarg for PHP shell arguments. Do not recommend sandboxing eval/exec;
use safe parsers. Do not add another dangerous command or RCE line.
For DOM XSS, do not use innerHTML; use textContent or createElement()/appendChild().
Preserve the index and return no prose outside the JSON.
"""


def _detect_language(file_label: str) -> str:
    clean_name = file_label.split(" -> ")[0]
    suffix = Path(clean_name).suffix.lower()
    mapping = {
        ".py": "Python",
        ".js": "JavaScript (Node.js)",
        ".cjs": "JavaScript (Node.js CommonJS)",
        ".mjs": "JavaScript (Node.js ES Module)",
        ".ts": "TypeScript (Node.js)",
        ".json": "JSON configuration",
        ".yaml": "YAML configuration",
        ".yml": "YAML configuration",
        ".ini": "INI configuration",
        ".conf": "General configuration",
        ".cfg": "General configuration",
        ".env": "Environment configuration",
        ".php": "PHP",
        ".sql": "SQL",
        ".sh": "Bash / Shell",
        ".apk": "Android APK (Smali/DEX)",
        ".exe": "Windows PE Binary",
    }
    return mapping.get(suffix, "General source code / configuration")


def _read_full_source(finding: dict, max_chars: int = 12000) -> str:
    """Read the full text file to give AI visibility into imports and validation context."""
    if finding.get("is_binary"):
        return ""
    abs_path = finding.get("abs_path")
    if not abs_path:
        return ""
    try:
        p = Path(abs_path)
        if p.is_file() and p.stat().st_size <= max_chars * 2:
            text, _ = decode_source_bytes(p.read_bytes())
            return text[:max_chars]
    except OSError:
        pass
    return ""


def _read_source_excerpt(
    finding: dict,
    max_lines: int = 160,
    max_chars: int = 1800,
) -> str:
    return _read_source_excerpt_for_findings([finding], max_lines, max_chars)


def _read_source_excerpt_for_findings(
    findings: list[dict],
    max_lines: int = 160,
    max_chars: int = 1800,
) -> str:
    """Read leading imports and bounded windows for findings in one file."""
    if not findings or findings[0].get("is_binary") or not findings[0].get("abs_path"):
        return ""
    try:
        target_lines = sorted({
            max(1, int(finding.get("line", 1)))
            for finding in findings
        })
        windows = [
            (max(1, target_line - 8), target_line + 8)
            for target_line in target_lines
        ]
        imports = []
        window_lines = {}
        multiline_import = False

        source_text, _ = decode_source_bytes(Path(findings[0]["abs_path"]).read_bytes())
        with io.StringIO(source_text) as source_file:
            for line_number, raw_line in enumerate(source_file, start=1):
                line = raw_line.rstrip("\r\n")
                stripped = line.strip()
                if line_number <= 15:
                    if multiline_import:
                        imports.append((line_number, line))
                        multiline_import = "(" in stripped and ")" not in stripped
                    elif not stripped or stripped.startswith("#"):
                        pass
                    elif re.match(r"^(?:from\s+\S+\s+import\b|import\s+)", stripped):
                        imports.append((line_number, line))
                        multiline_import = "(" in stripped and ")" not in stripped

                if any(start <= line_number <= end for start, end in windows):
                    window_lines[line_number] = line
                if line_number >= windows[-1][1]:
                    break

        import_lines = []
        import_line_numbers = set()
        import_chars = 0
        import_budget = min(900, max_chars // 2)
        for line_number, line in imports:
            if len(import_lines) >= 20 or import_chars + len(line) + 1 > import_budget:
                break
            import_lines.append(line)
            import_line_numbers.add(line_number)
            import_chars += len(line) + 1

        overhead = len("Initial imports:\n") + len("Finding context:\n") + 2
        if not import_lines:
            overhead -= len("Initial imports:\n") + 1
        available_chars = max(0, max_chars - import_chars - overhead)
        available_lines = max_lines - len(import_lines)

        prioritized_lines = list(target_lines)
        for distance in range(1, 9):
            for target_line in target_lines:
                prioritized_lines.extend(
                    (target_line - distance, target_line + distance)
                )

        selected_window = {}
        used_chars = 0
        for line_number in prioritized_lines:
            if (
                line_number not in window_lines
                or line_number in selected_window
                or line_number in import_line_numbers
            ):
                continue
            if len(selected_window) >= available_lines:
                break
            line = window_lines[line_number]
            remaining = available_chars - used_chars
            if remaining <= 0:
                break
            if len(line) + 1 > remaining:
                if line_number in target_lines:
                    selected_window[line_number] = line[:remaining]
                    used_chars += remaining
                continue
            selected_window[line_number] = line
            used_chars += len(line) + 1

        sections = []
        if import_lines:
            sections.append("Initial imports:\n" + "\n".join(import_lines))
        if selected_window:
            sections.append(
                "Finding context:\n"
                + "\n".join(
                    selected_window[line_number]
                    for line_number in sorted(selected_window)
                )
            )
        return "\n\n".join(sections)[:max_chars]
    except (OSError, TypeError, ValueError):
        return ""


def _align_vulnerable_code(snippet: str, *sources: str) -> str | None:
    """Align the returned vulnerable block with its exact indentation in the source."""
    if not snippet or not snippet.strip():
        return None

    for src in sources:
        if src and snippet in src:
            return snippet

    target_lines = [line.strip() for line in snippet.strip().splitlines() if line.strip()]
    if not target_lines:
        return None

    for src in sources:
        if not src:
            continue
        src_lines = src.splitlines()
        for i in range(len(src_lines)):
            if src_lines[i].strip() != target_lines[0]:
                continue
            t_idx = 0
            s_idx = i
            while s_idx < len(src_lines) and t_idx < len(target_lines):
                if not src_lines[s_idx].strip():
                    s_idx += 1
                    continue
                if src_lines[s_idx].strip() == target_lines[t_idx]:
                    t_idx += 1
                    s_idx += 1
                else:
                    break
            if t_idx == len(target_lines):
                return "\n".join(src_lines[i:s_idx])

    return None


def _extract_json_dict(raw_text: str) -> dict | None:
    candidate = raw_text.strip()
    if candidate.startswith("```"):
        candidate = candidate.split("\n", 1)[-1]
        if candidate.rstrip().endswith("```"):
            candidate = candidate.rstrip()[:-3]
        candidate = candidate.strip()
        if candidate.startswith("json"):
            candidate = candidate[4:].strip()

    try:
        parsed = json.loads(candidate)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", candidate, re.DOTALL)
        if not match:
            return None
        try:
            parsed = json.loads(match.group(0))
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None


def _extract_json_list(raw_text: str) -> list | None:
    candidate = raw_text.strip()
    if candidate.startswith("```"):
        candidate = candidate.split("\n", 1)[-1]
        if candidate.rstrip().endswith("```"):
            candidate = candidate.rstrip()[:-3]
        candidate = candidate.strip()
        if candidate.startswith("json"):
            candidate = candidate[4:].strip()

    def as_result_list(parsed: object) -> list | None:
        if isinstance(parsed, list):
            return parsed
        if not isinstance(parsed, dict):
            return None
        for key in ("results", "findings"):
            if isinstance(parsed.get(key), list):
                return parsed[key]
        if "index" in parsed and "is_vulnerable" in parsed:
            return [parsed]
        return None

    try:
        return as_result_list(json.loads(candidate))
    except json.JSONDecodeError:
        decoder = json.JSONDecoder()
        for index, character in enumerate(candidate):
            if character not in "[{":
                continue
            try:
                parsed, _ = decoder.raw_decode(candidate, index)
            except json.JSONDecodeError:
                continue
            result_list = as_result_list(parsed)
            if result_list is not None:
                return result_list
        return None


def _validate_with_feedback(
    raw_text: str,
    context: str,
    full_source: str = "",
    lang: str = "Python",
    issue: str = "",
) -> tuple[dict | None, str]:
    """Validate a response and return feedback for one retry when invalid."""
    result = _extract_json_dict(raw_text)
    if result is None:
        return None, "Response is not a valid JSON object; return raw JSON only."

    if type(result.get("is_vulnerable")) is not bool:
        return None, "'is_vulnerable' must be a boolean (true/false)."

    if not result["is_vulnerable"]:
        result.setdefault("severity", "LOW")
        result.setdefault("explanation", "")
        result.setdefault("vulnerable_code", "")
        result.setdefault("fixed_code", "")
        result.setdefault("cwe", "")
        return _apply_finding_policy({"issue": issue}, result, lang), ""

    severity = result.get("severity")
    if not isinstance(severity, str) or severity.upper() not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return None, "'severity' must be CRITICAL, HIGH, MEDIUM, or LOW."
    result["severity"] = severity.upper()

    if not all(isinstance(result.get(key), str) for key in ("explanation", "vulnerable_code", "fixed_code")):
        return None, "'explanation', 'vulnerable_code', and 'fixed_code' must be strings."

    result.setdefault("cwe", "")

    if result["is_vulnerable"]:
        aligned = _align_vulnerable_code(result["vulnerable_code"], context, full_source)
        if not aligned:
            return None, (
                "'vulnerable_code' does not exactly match lines in the provided code "
                "context. Copy the target line and relevant lines exactly."
            )
        result["vulnerable_code"] = aligned
        result["fixed_code"] = _clean_patch_text(
            result["fixed_code"],
            full_source,
            lang,
        )

        patch_feedback = _unsafe_patch_feedback(result["fixed_code"], lang, issue)
        if patch_feedback:
            return None, patch_feedback

        if lang.casefold().startswith("python") and result["fixed_code"].strip():
            try:
                ast.parse(result["fixed_code"].lstrip())
            except SyntaxError:
                if full_source and aligned in full_source:
                    patched_preview = full_source.replace(aligned, result["fixed_code"], 1)
                    try:
                        ast.parse(patched_preview)
                    except SyntaxError as e:
                        return None, (
                            f"Generated 'fixed_code' contains a Python SyntaxError "
                            f"({e.msg}); correct the syntax."
                        )

    return _apply_finding_policy({"issue": issue}, result, lang), ""


def _clean_patch_text(fixed_code: str, full_source: str, code_language: str) -> str:
    lines = [
        re.sub(
            r"^(\s*)[+-] ",
            r"\1",
            re.sub(r"^(\s*)\d+:[ \t]?", r"\1", line),
        )
        for line in fixed_code.splitlines()
    ]
    if not code_language.casefold().startswith("python"):
        return "\n".join(lines)

    def import_keys(node: ast.AST) -> set[tuple]:
        if isinstance(node, ast.Import):
            return {
                ("import", alias.name, alias.asname)
                for alias in node.names
            }
        if isinstance(node, ast.ImportFrom):
            return {
                ("from", node.level, node.module, alias.name, alias.asname)
                for alias in node.names
            }
        return set()

    seen_imports = set()
    try:
        source_tree = ast.parse(full_source) if full_source else None
    except SyntaxError:
        source_tree = None
    if source_tree is not None:
        for node in ast.walk(source_tree):
            seen_imports.update(import_keys(node))

    cleaned_lines = []
    for line in lines:
        stripped = line.strip()
        try:
            parsed_line = ast.parse(stripped)
        except SyntaxError:
            parsed_line = None
        if parsed_line and len(parsed_line.body) == 1:
            node = parsed_line.body[0]
            keys = import_keys(node)
            if keys:
                new_keys = keys - seen_imports
                if not new_keys:
                    continue
                seen_imports.update(keys)
                if isinstance(node, ast.Import) and len(new_keys) != len(keys):
                    aliases = [
                        alias
                        for alias in node.names
                        if ("import", alias.name, alias.asname) in new_keys
                    ]
                    line = line[:len(line) - len(line.lstrip())] + "import " + ", ".join(
                        alias.name + (f" as {alias.asname}" if alias.asname else "")
                        for alias in aliases
                    )
                elif isinstance(node, ast.ImportFrom) and len(new_keys) != len(keys):
                    aliases = [
                        alias
                        for alias in node.names
                        if ("from", node.level, node.module, alias.name, alias.asname) in new_keys
                    ]
                    prefix = "." * node.level + (node.module or "")
                    line = (
                        line[:len(line) - len(line.lstrip())]
                        + f"from {prefix} import "
                        + ", ".join(
                            alias.name + (f" as {alias.asname}" if alias.asname else "")
                            for alias in aliases
                        )
                    )
        cleaned_lines.append(line)
    return "\n".join(cleaned_lines)


def _unsafe_patch_feedback(
    fixed_code: str,
    code_language: str,
    issue: str = "",
) -> str:
    if not fixed_code.strip():
        return ""
    if re.search(r"\.innerHTML\s*\+?=", fixed_code, re.IGNORECASE):
        return (
            "DOM XSS patches must not assign to innerHTML; use textContent for text "
            "and createElement()/appendChild() for DOM nodes."
        )
    if re.search(r"\beval\s*\(", fixed_code):
        return "Do not use eval() in the patch; use a safe parser such as ast.literal_eval."
    if re.search(r"\bexec\s*\(", fixed_code):
        return "Do not execute code with exec() in the patch; use a safe, restricted implementation."
    if re.search(r"\bshell\s*=\s*True\b", fixed_code, re.IGNORECASE):
        return "Do not use shell=True; run the command with shell=False and an argument list."
    if re.search(r"\bos\.(?:system|popen)\s*\(", fixed_code):
        return "Do not run shell commands with os.system/os.popen."
    if re.search(r"\b(?:pickle|cPickle|dill)\.loads?\s*\(", fixed_code):
        return "Do not load untrusted data with pickle/dill."
    if "yaml" in issue.casefold() and re.search(
        r"\byaml\.load\s*\(",
        fixed_code,
    ) and not re.search(r"\bSafeLoader\b", fixed_code):
        return "Use yaml.safe_load() instead of yaml.load()."
    if re.search(
        r"\bsubprocess\.(?:run|call|Popen|check_call|check_output)\s*\(\s*"
        r"(?:f[\"']|[\"'][^\"']*(?:\+|%))",
        fixed_code,
    ):
        return "Do not construct a dynamic shell command string; use shell=False and an argument list."
    if re.search(
        r"\bPath\s*\([^)]*\)\.resolve\s*\(\s*\)\s*/\s*"
        r"Path\s*\([^)]*\)\.resolve\s*\(\s*\)",
        fixed_code,
    ):
        return "Do not join resolved paths in a Path Traversal patch; sanitize the basename and join it to a trusted root."
    if (
        code_language.casefold().startswith("python")
        and "path traversal" in issue.casefold()
        and not _path_containment_is_resolved(fixed_code)
    ):
        return "A Path Traversal patch must call `.resolve()` on base_dir and target_path, sanitize the basename, and verify is_relative_to()."
    if re.search(r"\bis_relative_to\s*\(", fixed_code) and not _path_containment_is_resolved(fixed_code):
        return "Resolve base_dir and the sanitized target path before calling is_relative_to()."

    php_shell_call = re.search(
        r"\b(?:shell_exec|exec|system|passthru|popen|proc_open|pcntl_exec)\s*\(",
        fixed_code,
    )
    if (
        code_language.casefold() == "php"
        and php_shell_call
        and not re.search(r"\bescapeshellarg\s*\(", fixed_code)
    ):
        return "Escape PHP shell arguments with escapeshellarg()."
    return ""


def _path_containment_is_resolved(fixed_code: str) -> bool:
    try:
        tree = ast.parse(textwrap.dedent(fixed_code))
    except SyntaxError:
        return False

    def is_path_call(node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Call)
            and (
                isinstance(node.func, ast.Name) and node.func.id == "Path"
                or isinstance(node.func, ast.Attribute) and node.func.attr == "Path"
            )
        )

    def is_resolved_path(node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "resolve"
            and is_path_call(node.func.value)
        )

    def is_sanitized_name(node: ast.AST) -> bool:
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "name"
            and is_path_call(node.value)
        ):
            return True
        return (
            isinstance(node, ast.Call)
            and (
                isinstance(node.func, ast.Name) and node.func.id == "basename"
                or isinstance(node.func, ast.Attribute) and node.func.attr == "basename"
            )
        )

    assignments: list[tuple[str, int, ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            assignments.extend(
                (target.id, node.end_lineno, node.value)
                for target in node.targets
                if isinstance(target, ast.Name)
            )
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            if isinstance(node.target, ast.Name):
                assignments.append((node.target.id, node.end_lineno, node.value))

    containment_checks = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "is_relative_to"
        and node.args
    ]
    if not containment_checks:
        return False

    for check in containment_checks:
        latest_assignments = {}
        for name, line_number, value in sorted(assignments, key=lambda item: item[1]):
            if line_number < check.lineno:
                latest_assignments[name] = value
        target = check.func.value
        base = check.args[0]
        if not isinstance(target, ast.Name) or not isinstance(base, ast.Name):
            return False
        base_value = latest_assignments.get(base.id)
        target_value = latest_assignments.get(target.id)
        if not is_resolved_path(base_value) or not isinstance(target_value, ast.Call):
            return False
        if not (
            isinstance(target_value.func, ast.Attribute)
            and target_value.func.attr == "resolve"
            and isinstance(target_value.func.value, ast.BinOp)
            and isinstance(target_value.func.value.op, ast.Div)
        ):
            return False
        joined_path = target_value.func.value
        if (
            not isinstance(joined_path.left, ast.Name)
            or joined_path.left.id != base.id
            or not is_sanitized_name(joined_path.right)
        ):
            return False
    return True


def _requires_critical_severity(issue: str) -> bool:
    return bool(re.search(
        r"\bsqli\b|sql\s*injection|sql\s*enj|rce|remote\s+code\s+execution|"
        r"command\s+injection|code\s+execution|command\s+execution|"
        r"\bpickle\b|\bssti\b|template\s+injection|orm\s+injection",
        issue,
        re.IGNORECASE,
    ))


def _apply_finding_policy(
    finding: dict,
    verdict: dict | None,
    lang: str = "Python",
) -> dict | None:
    if verdict is None:
        return None
    result = dict(verdict)
    issue = str(finding.get("issue", ""))
    if result.get("is_vulnerable") and _requires_critical_severity(issue):
        result["severity"] = "CRITICAL"
    if result.get("is_vulnerable") and re.search(
        r"weak cryptographic hash.*\b(?:md5|sha1)\b",
        issue,
        re.IGNORECASE,
    ):
        result["severity"] = "MEDIUM"
    if "cors" in issue.casefold():
        result["title"] = "Unsafe CORS Configuration"
    return result


def _safe_patch_fallback(
    issue: str,
    vulnerable_code: str = "",
) -> str:
    if re.search(r"\b(?:DOM\s*)?XSS\b", issue, re.IGNORECASE):
        safe_code = re.sub(
            r"\b(?:innerHTML|outerHTML)\b(?=\s*\+?=)",
            "textContent",
            vulnerable_code,
            flags=re.IGNORECASE,
        )
        if safe_code != vulnerable_code:
            return safe_code
        return (
            f"{PATCH_VALIDATION_FAILED} use textContent for text and "
            "createElement()/appendChild() for DOM nodes."
        )
    if "path traversal" in issue.casefold():
        return (
            f"{PATCH_VALIDATION_FAILED} resolve the trusted base directory and "
            "target path, sanitize the basename, and verify containment."
        )
    return f"{PATCH_VALIDATION_FAILED} review the finding and apply a secure fix manually."


def _preserve_rejected_patch_finding(
    finding: dict,
    raw_text: str,
    feedback: str,
    context: str,
    full_source: str,
    code_language: str,
) -> dict | None:
    candidate = _extract_json_dict(raw_text)
    if not isinstance(candidate, dict) or candidate.get("is_vulnerable") is not True:
        return None
    severity = candidate.get("severity")
    if not isinstance(severity, str) or severity.upper() not in {
        "CRITICAL", "HIGH", "MEDIUM", "LOW",
    }:
        return None
    if not all(
        isinstance(candidate.get(key), str)
        for key in ("explanation", "vulnerable_code", "fixed_code")
    ):
        return None

    issue = str(finding.get("issue", ""))
    fixed_code = _clean_patch_text(candidate["fixed_code"], full_source, code_language)
    rejected_patch = bool(_unsafe_patch_feedback(fixed_code, code_language, issue)) or (
        "SyntaxError" in feedback
    )
    if not rejected_patch:
        return None
    aligned_code = _align_vulnerable_code(
        candidate["vulnerable_code"],
        context,
        full_source,
    )
    if not aligned_code:
        return None

    preserved = dict(candidate)
    preserved["severity"] = severity.upper()
    preserved["vulnerable_code"] = aligned_code
    preserved["fixed_code"] = _safe_patch_fallback(
        issue,
        aligned_code,
    )
    preserved["patch_applicable"] = not preserved["fixed_code"].startswith(
        PATCH_VALIDATION_FAILED
    )
    return _apply_finding_policy(finding, preserved, code_language)


def _validate_finding_response(raw_text: str, context: str) -> dict | None:
    result, _ = _validate_with_feedback(raw_text, context)
    return result


def _call_chat_completion(
    client: OpenAI,
    model: str,
    messages: list[dict],
    *,
    local: bool = False,
    max_tokens: int | None = None,
) -> str:
    options = {
        "model": model,
        "messages": messages,
        "temperature": 0.1,
    }
    if local:
        options.update({"max_tokens": max_tokens or 512, "timeout": 120.0})
    else:
        normalized_model = model.lower()
        if "gpt-oss" in normalized_model or "qwen" in normalized_model:
            options.update({
                "reasoning_effort": "low",
                "max_tokens": max_tokens or 500,
            })
        if "gpt-oss" in normalized_model:
            options.setdefault("max_tokens", max_tokens or 500)
        elif "qwen3" in normalized_model:
            options.update({
                "extra_body": {"reasoning_format": "hidden"},
                "max_tokens": max_tokens or 500,
            })
        elif max_tokens is not None:
            options["max_tokens"] = max_tokens

    try:
        response = client.chat.completions.create(
            **options,
            response_format={"type": "json_object"},
        )
    except TypeError:
        retry_options = options
        if "extra_body" in options:
            retry_options = {**options}
            retry_options.pop("extra_body")
        try:
            response = client.chat.completions.create(
                **retry_options,
                response_format={"type": "json_object"},
            )
        except Exception as error:
            if (
                "reasoning_effort" in options
                and _reasoning_effort_unsupported(error)
            ):
                retry_options = {**options}
                retry_options.pop("reasoning_effort", None)
                response = client.chat.completions.create(
                    **retry_options,
                    response_format={"type": "json_object"},
                )
                return (response.choices[0].message.content or "").strip()
            if _is_local_fallback_error(error) or (
                local and getattr(error, "status_code", None) in {404, 500}
            ):
                raise
            response = client.chat.completions.create(**retry_options)
    except Exception as error:
        if (
            "reasoning_effort" in options
            and _reasoning_effort_unsupported(error)
        ):
            retry_options = {**options}
            retry_options.pop("reasoning_effort", None)
            response = client.chat.completions.create(
                **retry_options,
                response_format={"type": "json_object"},
            )
            return (response.choices[0].message.content or "").strip()
        if _is_local_fallback_error(error) or (
            local and getattr(error, "status_code", None) in {404, 500}
        ):
            raise
        response = client.chat.completions.create(
            **options,
        )
    return (response.choices[0].message.content or "").strip()


def _reasoning_effort_unsupported(error: Exception) -> bool:
    if getattr(error, "status_code", None) != 400:
        return False
    message = str(error).casefold()
    return "reasoning_effort" in message and any(
        phrase in message
        for phrase in ("unsupported", "not support", "unknown", "invalid", "parameter")
    )


def _is_local_fallback_error(error: Exception) -> bool:
    if getattr(error, "status_code", None) in {401, 403, 429, 503}:
        return True
    return isinstance(error, (APIConnectionError, httpx.TransportError, ConnectionError, TimeoutError))


def _retry_after_seconds(error: Exception) -> float | None:
    response = getattr(error, "response", None)
    headers = getattr(response, "headers", None)
    retry_after = headers.get("Retry-After") if headers else None
    if retry_after is None:
        return None
    try:
        seconds = float(retry_after)
        return max(0.0, seconds) if math.isfinite(seconds) else None
    except (TypeError, ValueError, OverflowError):
        try:
            return max(0.0, parsedate_to_datetime(retry_after).timestamp() - time.time())
        except (TypeError, ValueError, OverflowError):
            return None


def _wait_for_shared_rate_limit() -> None:
    global rate_limit_until
    while True:
        with _rate_limit_lock:
            cooldown_until = rate_limit_until
            delay = cooldown_until - time.monotonic()
            if delay <= 0:
                if rate_limit_until == cooldown_until:
                    rate_limit_until = 0.0
                return

        time.sleep(delay)
        with _rate_limit_lock:
            if rate_limit_until == cooldown_until:
                rate_limit_until = 0.0
                return


def _pace_cloud_request() -> None:
    global _last_cloud_request_at
    with _cloud_pacing_lock:
        now = time.monotonic()
        delay = _last_cloud_request_at + MIN_CLOUD_REQUEST_INTERVAL - now
        if delay > 0:
            time.sleep(delay)
            now = time.monotonic()
        _last_cloud_request_at = now


def _schedule_shared_rate_limit(delay: float) -> tuple[float, bool]:
    global rate_limit_until
    with _rate_limit_lock:
        now = time.monotonic()
        if rate_limit_until > now:
            return rate_limit_until - now, False
        rate_limit_until = now + delay
        return delay, True


def _claim_rate_limit_notice() -> bool:
    global _rate_limit_notice_until
    with _rate_limit_lock:
        now = time.monotonic()
        if now < _rate_limit_notice_until:
            return False
        _rate_limit_notice_until = now + 60.0
        return True


def _uses_groq(cfg: dict) -> bool:
    return cfg.get("provider") == "groq" or "api.groq.com" in cfg.get("base_url", "")


def _next_live_groq_model(cfg: dict, tried_models: set[str]) -> str | None:
    models = fetch_active_models(cfg["base_url"], cfg["api_key"])
    return select_next_active_model(models, tried_models)


def _local_config() -> dict:
    model = os.getenv("SECGUARD_LOCAL_MODEL")
    if not model:
        try:
            response = httpx.get(LOCAL_TAGS_URL, timeout=1.0)
        except httpx.HTTPError as error:
            raise RuntimeError(
                "Could not connect to Ollama at localhost:11434. "
                "Ensure Ollama is installed and running."
            ) from error

        if response.status_code != 200:
            raise RuntimeError(
                f"Could not retrieve the Ollama model list "
                f"(HTTP {response.status_code})."
            )

        try:
            payload = response.json()
        except (ValueError, AttributeError) as error:
            raise RuntimeError("Ollama returned an invalid model list.") from error
        models = payload.get("models") if isinstance(payload, dict) else None
        if not isinstance(models, list):
            raise RuntimeError("Ollama returned an invalid model list.")

        model_names = []
        for item in models:
            if isinstance(item, dict):
                name = item.get("name") or item.get("model")
                if isinstance(name, str) and name:
                    model_names.append(name)
        if not model_names:
            raise RuntimeError("No Ollama models are installed.")

        model = next(
            (name for name in model_names if "qwen2.5-coder" in name.lower()),
            model_names[0],
        )
        print(f"Using Ollama model: {model}")

    return {
        "base_url": LOCAL_BASE_URL,
        "api_key": LOCAL_API_KEY,
        "model": model or DEFAULT_LOCAL_MODEL,
    }


def _ollama_is_available() -> bool:
    try:
        response = httpx.get(LOCAL_TAGS_URL, timeout=1.0)
    except (httpx.HTTPError, OSError):
        return False
    return response.status_code == 200


def _local_request_error(
    error: Exception,
) -> RuntimeError | None:
    status_code = getattr(error, "status_code", None)
    if status_code == 404:
        return RuntimeError(
            "The Ollama model was not found (HTTP 404). Install the model and retry."
        )
    if status_code == 500:
        return RuntimeError(
            "Ollama failed to load the model (HTTP 500); check available memory."
        )
    if isinstance(error, (APIConnectionError, httpx.TransportError, ConnectionError, TimeoutError)):
        return RuntimeError(
            "Could not connect to Ollama at localhost:11434. "
            "Ensure Ollama is installed and running."
        )
    return None


def _cloud_failure_with_local_option(
    error: Exception,
    local_error: Exception | None = None,
) -> AIUnavailableError:
    status_code = getattr(error, "status_code", None)
    detail = f" (HTTP {status_code})" if status_code is not None else ""
    message = f"Cloud AI request failed{detail}."
    if local_error:
        message = f"{message} {local_error}"
    else:
        message = f"{message} Local Ollama at {LOCAL_TAGS_URL} is unavailable."
    return AIUnavailableError(message)


def _completion_requester(cfg: dict, local: bool):
    state = {
        "client": OpenAI(base_url=cfg["base_url"], api_key=cfg["api_key"]),
        "model": cfg["model"],
        "using_local": local,
        "tried_models": {cfg["model"]},
    }

    def request_completion(
        request_messages: list[dict],
        *,
        max_tokens: int | None = None,
    ) -> str:
        rate_limit_retries = 0
        model_switches = 0
        max_attempts = MAX_RATE_LIMIT_RETRIES + 5
        for _attempt in range(max_attempts):
            try:
                if not state["using_local"]:
                    _wait_for_shared_rate_limit()
                    _pace_cloud_request()
                    _wait_for_shared_rate_limit()
                return _call_chat_completion(
                    state["client"],
                    state["model"],
                    request_messages,
                    local=state["using_local"],
                    max_tokens=max_tokens,
                )
            except Exception as error:
                if state["using_local"]:
                    local_error = _local_request_error(error)
                    if local_error:
                        raise local_error from error
                    raise
                status_code = getattr(error, "status_code", None)
                retry_after = _retry_after_seconds(error) if status_code == 429 else None
                if (
                    status_code == 429
                    and retry_after is not None
                    and retry_after > RATE_LIMIT_BACKOFF_SECONDS[-1]
                    and model_switches < 3
                    and _uses_groq(cfg)
                ):
                    next_model = _next_live_groq_model(cfg, state["tried_models"])
                    if next_model:
                        previous_model = state["model"]
                        state["model"] = next_model
                        state["tried_models"].add(next_model)
                        model_switches += 1
                        if _claim_rate_limit_notice():
                            print(
                                f"Groq request returned HTTP {status_code}; "
                                f"switching model from {previous_model} to "
                                f"{next_model}."
                            )
                        continue
                if status_code == 429 and rate_limit_retries < MAX_RATE_LIMIT_RETRIES:
                    delay = (
                        retry_after
                        if retry_after is not None
                        else RATE_LIMIT_BACKOFF_SECONDS[rate_limit_retries]
                    )
                    rate_limit_retries += 1
                    wait_seconds, scheduled = _schedule_shared_rate_limit(delay)
                    if scheduled and _claim_rate_limit_notice():
                        print(
                            f"Cloud API rate limited (HTTP 429); retry "
                            f"{rate_limit_retries}/{MAX_RATE_LIMIT_RETRIES} in "
                            f"{wait_seconds:g}s."
                        )
                    _wait_for_shared_rate_limit()
                    continue
                should_recover_model = (
                    status_code in {400, 404}
                    or status_code == 429
                )
                if (
                    should_recover_model
                    and model_switches < 3
                    and _uses_groq(cfg)
                ):
                    next_model = _next_live_groq_model(cfg, state["tried_models"])
                    if next_model:
                        previous_model = state["model"]
                        state["model"] = next_model
                        state["tried_models"].add(next_model)
                        model_switches += 1
                        if _claim_rate_limit_notice():
                            print(
                                f"Groq request returned HTTP {status_code}; "
                                f"switching model from {previous_model} to "
                                f"{next_model}."
                            )
                        continue

                if not _is_local_fallback_error(error):
                    raise
                if not _ollama_is_available():
                    raise _cloud_failure_with_local_option(error) from error

                try:
                    local_cfg = _local_config()
                except RuntimeError as local_error:
                    raise _cloud_failure_with_local_option(
                        error,
                        local_error,
                    ) from error

                status_code = getattr(error, "status_code", None)
                detail = (
                    f"HTTP {status_code}"
                    if status_code is not None
                    else "connection error"
                )
                print(f"Cloud request failed ({detail}); switching to local Ollama.")
                state["client"] = OpenAI(
                    base_url=local_cfg["base_url"],
                    api_key=local_cfg["api_key"],
                )
                state["model"] = local_cfg["model"]
                state["using_local"] = True
                try:
                    return _call_chat_completion(
                        state["client"],
                        state["model"],
                        request_messages,
                        local=True,
                    )
                except Exception as local_error:
                    parsed_error = _local_request_error(local_error)
                    if parsed_error:
                        raise parsed_error from local_error
                    raise
        raise RuntimeError(f"AI analysis failed after {max_attempts} attempts.")

    return request_completion, state


def _system_prompt(prompt: str) -> str:
    language_instruction = (
        "Write all triage explanations, summaries, and reasoning in English. "
        "Keep code, JSON keys, severity values, and identifiers unchanged."
    )
    return f"{prompt.rstrip()}\n\n{language_instruction}"


def _format_code_flow(code_flow: object, max_steps: int = 12) -> str:
    if not isinstance(code_flow, list) or not code_flow:
        return ""
    formatted = []
    for index, step in enumerate(code_flow[:max_steps], start=1):
        if not isinstance(step, dict):
            continue
        file_name = str(step.get("file", "")).strip()
        line = step.get("line", "")
        message = str(step.get("message", "")).strip()
        code = str(step.get("code", "")).strip()[:180]
        location = f"{file_name}:{line}" if file_name and line else file_name or str(line)
        parts = [f"{index}. {location}" if location else f"{index}."]
        if message:
            parts.append(message)
        if code:
            parts.append(f"`{code}`")
        formatted.append(" - ".join(parts))
    return "\n".join(formatted)


def analyze_finding(
    finding: dict,
    local: bool = False,
) -> dict | None:
    """Submit a finding to the selected AI engine and validate its verdict."""
    cfg = _local_config() if local else load_config()
    if not cfg:
        raise RuntimeError("AI configuration was not found. Run 'secguard config' first.")
    request_completion, _ = _completion_requester(cfg, local)

    code_language = _detect_language(finding["file"])
    context = finding.get("context", "")
    function_context = str(finding.get("function_context", ""))
    call_chain = str(finding.get("call_chain", ""))
    code_flow_text = _format_code_flow(finding.get("code_flow"))
    if function_context:
        context = f"{context}\n\nSurrounding function:\n{function_context}"
    if call_chain:
        context = f"{context}\n\nCross-file call chain:\n{call_chain}"
    if code_flow_text:
        context = f"{context}\n\nCode flow steps:\n{code_flow_text}"
    full_source = _read_full_source(finding)

    source_excerpt = _read_source_excerpt(finding)
    full_file_section = ""
    if source_excerpt and source_excerpt.strip() != context.strip():
        full_file_section = f"\n\nAdditional source context:\n{source_excerpt}"

    user_content = (
        f"File: {finding['file']}\n"
        f"Language: {code_language}\n"
        f"Encoding: {finding.get('encoding', 'unknown')}\n"
        f"Issue: {finding['issue']}\n"
        f"Line: {finding['line']}\n"
        f"Code:\n{finding['code']}\n\n"
        f"Context:\n{context}"
        f"{full_file_section}"
    )

    messages = [
        {"role": "system", "content": _system_prompt(SYSTEM_PROMPT)},
        {"role": "user", "content": user_content},
    ]

    raw_text = request_completion(messages, max_tokens=1000)
    result, feedback = _validate_with_feedback(
        raw_text,
        context,
        full_source,
        code_language,
        str(finding.get("issue", "")),
    )
    if result is not None:
        return _apply_finding_policy(finding, result, code_language)

    messages.append({"role": "assistant", "content": raw_text})
    messages.append({
        "role": "user",
        "content": (
            f"The response failed validation: {feedback}\n"
            "Correct the response and return only valid JSON matching the required schema."
        ),
    })
    retry_text = request_completion(messages, max_tokens=1000)
    retry_result, retry_feedback = _validate_with_feedback(
        retry_text,
        context,
        full_source,
        code_language,
        str(finding.get("issue", "")),
    )
    if retry_result is not None:
        return _apply_finding_policy(finding, retry_result, code_language)
    return (
        _preserve_rejected_patch_finding(
            finding,
            retry_text,
            retry_feedback,
            context,
            full_source,
            code_language,
        )
        or _preserve_rejected_patch_finding(
            finding,
            raw_text,
            feedback,
            context,
            full_source,
            code_language,
        )
    )


def _read_finding_code_window(
    finding: dict,
    source_text: str | None = None,
) -> str:
    try:
        target_line = max(1, int(finding.get("line", 1)))
    except (TypeError, ValueError):
        target_line = 1

    abs_path = finding.get("abs_path")
    if abs_path and not finding.get("is_binary"):
        start_line = max(1, target_line - 12)
        end_line = target_line + 12
        try:
            if source_text is None:
                source_text, _ = decode_source_bytes(Path(abs_path).read_bytes())
            lines = source_text.splitlines()
            import_lines = [
                f"{number}: {line[:180]}"
                for number, line in enumerate(lines[:20], start=1)
                if re.match(
                    r"^\s*(?:from\s+\S+\s+import\b|import\s+|"
                    r"(?:const|let|var)\s+.*\s+from\s+|require\s*\(|"
                    r"<\?php|use\s+[\w\\]+;)",
                    line,
                )
            ][:8]
            window = [
                f"{number}: {lines[number - 1][:180]}"
                for number in range(start_line, min(end_line, len(lines)) + 1)
            ]
            sections = []
            if import_lines:
                sections.append("Imports: " + " | ".join(import_lines))
            if window:
                sections.append("Source: " + " | ".join(window))
            function_context = str(finding.get("function_context", ""))
            call_chain = str(finding.get("call_chain", ""))
            code_flow_text = _format_code_flow(finding.get("code_flow"))
            if function_context:
                sections.append(f"Function: {function_context[:500]}")
            if call_chain:
                sections.append(f"Call chain: {call_chain[:500]}")
            if code_flow_text:
                sections.append(f"Code flow:\n{code_flow_text[:900]}")
            if sections:
                return "\n".join(sections)[:3200]
        except OSError:
            pass

    context = str(finding.get("context", "")).splitlines()
    code_flow_text = _format_code_flow(finding.get("code_flow"))
    if context:
        first_line = max(1, target_line - 12)
        window = "\n".join(
            f"{first_line + offset}: {line[:180]}"
            for offset, line in enumerate(context[:25])
        )
        if code_flow_text:
            window = f"{window}\nCode flow:\n{code_flow_text[:900]}"
        return window[:3200]
    if code_flow_text:
        return f"{str(finding.get('code', ''))[:300]}\nCode flow:\n{code_flow_text[:900]}"[:3200]
    return str(finding.get("code", ""))[:300]


def _batch_context_header(index: int, finding: dict) -> str:
    return f"[finding {index} | {finding.get('file', '')}:{finding.get('line', 1)}]"


def _batch_context_size(findings: list[dict], windows: list[str]) -> int:
    return sum(
        len(_batch_context_header(index, finding)) + len(window) + 1
        for index, (finding, window) in enumerate(zip(findings, windows))
    ) + max(0, len(findings) - 1) * 2


def _render_batch_context(findings: list[dict], windows: list[str]) -> str:
    blocks = []
    remaining = min(12000, max(3200, len(findings) * 750))
    for position, (finding, window) in enumerate(zip(findings, windows)):
        index = position
        separator = "\n\n" if blocks else ""
        header = _batch_context_header(index, finding)
        remaining_findings = len(findings) - position
        available = max(
            0,
            min(
                remaining - len(separator) - len(header) - 1,
                max(250, remaining // max(1, remaining_findings) - len(header) - 1),
            ),
        )
        block = f"{header}\n{window[:available]}"
        blocks.append(block)
        remaining -= len(separator) + len(block)
    return "\n\n".join(blocks)


def _analyze_finding_batch(
    findings: list[dict],
    local: bool = False,
    context_windows: list[str] | None = None,
) -> list[dict | None]:
    cfg = _local_config() if local else load_config()
    if not cfg:
        raise RuntimeError("AI configuration was not found. Run 'secguard config' first.")
    request_completion, state = _completion_requester(cfg, local=local)

    if context_windows is None:
        context_windows = [_read_finding_code_window(finding) for finding in findings]
    labeled_context = _render_batch_context(findings, context_windows)

    batch_items = [
        {
            "index": index,
            "file": finding.get("file", ""),
            "line": finding.get("line"),
            "language": _detect_language(finding.get("file", "")),
            "issue": finding.get("issue", ""),
            "code": finding.get("code", ""),
        }
        for index, finding in enumerate(findings)
    ]
    user_content = (
        "Evaluate these findings against the supplied code context. "
        'Return only a JSON object with a "results" array in the required format.\n\n'
        f"Code context:\n{labeled_context}\n\n"
        "Findings:\n"
        f"{json.dumps(batch_items, ensure_ascii=False)}"
    )
    raw_text = request_completion(
        [
            {
                "role": "system",
                "content": _system_prompt(BATCH_SYSTEM_PROMPT),
            },
            {"role": "user", "content": user_content},
        ],
        max_tokens=min(4096, 600 + 220 * len(findings)),
    )

    parsed = _extract_json_list(raw_text)
    indexed_results = {}
    source_cache: dict[str, str] = {}
    if parsed is not None:
        for result in parsed:
            if not isinstance(result, dict):
                continue
            index = result.get("index")
            if type(index) is not int or not 0 <= index < len(findings):
                continue
            is_vulnerable = result.get("is_vulnerable")
            if is_vulnerable is False:
                if index not in indexed_results:
                    indexed_results[index] = {
                        "index": index,
                        "is_vulnerable": False,
                        "severity": "LOW",
                        "title": "",
                        "explanation": "",
                        "vulnerable_code": "",
                        "fixed_code": "",
                        "suggested_fix": "",
                        "cwe": "",
                    }
                continue

            severity = result.get("severity")
            title = result.get("title")
            description = result.get("description")
            fix = result.get("fix")
            issue = str(findings[index].get("issue", ""))
            language = _detect_language(findings[index].get("file", ""))
            abs_path = str(findings[index].get("abs_path") or "")
            if abs_path and abs_path not in source_cache:
                source_cache[abs_path] = _read_full_source(findings[index])
            clean_fix = (
                _clean_patch_text(fix, source_cache.get(abs_path, ""), language)
                if isinstance(fix, str)
                else fix
            )
            patch_feedback = (
                _unsafe_patch_feedback(clean_fix, language, issue)
                if isinstance(clean_fix, str)
                else ""
            )
            if (
                is_vulnerable is not True
                or not isinstance(severity, str)
                or severity.upper() not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
                or not all(isinstance(value, str) for value in (title, description, clean_fix))
            ):
                continue
            if patch_feedback:
                clean_fix = _safe_patch_fallback(
                    issue,
                    findings[index].get("code", ""),
                )
                description = (
                    f"{description} The proposed patch was rejected by safety checks; "
                    "do not repeat unsafe code."
                )
            if _requires_critical_severity(issue):
                severity = "CRITICAL"
            if "cors" in issue.casefold():
                title = "Unsafe CORS Configuration"
            if index not in indexed_results:
                indexed_results[index] = {
                    **result,
                    "severity": severity.upper(),
                    "explanation": description,
                    "fixed_code": clean_fix,
                    "suggested_fix": clean_fix,
                    "vulnerable_code": findings[index].get("code", ""),
                    "cwe": "",
                    "patch_applicable": not clean_fix.startswith(
                        PATCH_VALIDATION_FAILED
                    ),
                }

    verdicts = []
    for index, finding in enumerate(findings):
        verdict = indexed_results.get(index)
        if verdict is None:
            verdicts.append(analyze_finding(finding, local=local))
            continue
        if verdict.get("is_vulnerable") and verdict.get("fixed_code"):
            verdict.setdefault("suggested_fix", verdict["fixed_code"])
        verdicts.append(
            _apply_finding_policy(
                finding,
                verdict,
                _detect_language(finding.get("file", "")),
            )
        )
    return verdicts


def analyze_findings(
    findings: list[dict],
    local: bool = False,
    cache: ScanCache | None = None,
) -> list[dict | None]:
    """Analyze findings in bounded cross-file batches while preserving order."""
    if not findings:
        return []

    results: list[dict | None] = [None] * len(findings)
    uncached_indexes = []
    for index, finding in enumerate(findings):
        fixed_code = finding.get("fixed_code") or finding.get("suggested_fix")
        if type(finding.get("is_vulnerable")) is bool and (
            not finding["is_vulnerable"]
            or (
                isinstance(fixed_code, str)
                and fixed_code.strip()
                and finding.get("patch_applicable") is not False
            )
        ):
            verdict = {
                key: value
                for key, value in finding.items()
                if key in {
                    "is_vulnerable", "severity", "title", "explanation",
                    "vulnerable_code", "cwe", "patch_applicable",
                }
            }
            verdict["fixed_code"] = fixed_code or ""
            verdict["suggested_fix"] = fixed_code or ""
            results[index] = _apply_finding_policy(
                finding,
                verdict,
                _detect_language(finding.get("file", "")),
            )
        else:
            uncached_indexes.append(index)

    cache_keys = {}
    if cache is not None and uncached_indexes:
        cfg = _local_config() if local else (load_config() or {})
        provider = str(
            cfg.get("provider")
            or cfg.get("base_url")
            or ("ollama" if local else "unknown")
        )
        model = str(cfg.get("model", "unknown"))
        source_content_cache: dict[str, str] = {}
        cache_misses = []
        for index in uncached_indexes:
            finding = findings[index]
            abs_path = str(finding.get("abs_path") or "")
            if abs_path:
                if abs_path not in source_content_cache:
                    try:
                        source_bytes = Path(abs_path).read_bytes()
                        source_content_cache[abs_path] = hashlib.sha256(
                            source_bytes
                        ).hexdigest()
                    except OSError:
                        source_content_cache[abs_path] = ""
                file_content = source_content_cache[abs_path]
            else:
                file_content = str(
                    finding.get("context")
                    or finding.get("code")
                    or ""
                )
            key = make_ai_key(file_content, finding, provider, model)
            cache_keys[index] = key
            cached_verdict = cache.get_ai_verdict(key)
            if cached_verdict is None:
                cache_misses.append(index)
            else:
                results[index] = _apply_finding_policy(
                    finding,
                    cached_verdict,
                    _detect_language(finding.get("file", "")),
                )
        uncached_indexes = cache_misses

    grouped_indexes: dict[str, list[int]] = {}
    for index in uncached_indexes:
        finding = findings[index]
        file_key = str(finding.get("abs_path") or finding.get("file") or index)
        grouped_indexes.setdefault(file_key, []).append(index)

    batch_indexes = []
    for indexes in grouped_indexes.values():
        for start in range(0, len(indexes), 15):
            batch_indexes.append(indexes[start:start + 15])
    source_cache: dict[str, str] = {}
    windows = {}
    for index in uncached_indexes:
        finding = findings[index]
        abs_path = str(finding.get("abs_path") or "")
        if abs_path and abs_path not in source_cache:
            try:
                source_cache[abs_path], _ = decode_source_bytes(
                    Path(abs_path).read_bytes()
                )
            except OSError:
                source_cache[abs_path] = ""
        windows[index] = _read_finding_code_window(
            finding,
            source_cache.get(abs_path) if abs_path else None,
        )

    with ThreadPoolExecutor(max_workers=1 if local else 2) as executor:
        futures = {
            executor.submit(
                _analyze_finding_batch,
                [findings[index] for index in indexes],
                local,
                [windows[index] for index in indexes],
            ): indexes
            for indexes in batch_indexes
        }
        for future in as_completed(futures):
            indexes = futures[future]
            verdicts = future.result()
            for index, verdict in zip(indexes, verdicts):
                results[index] = verdict
                if cache is not None and verdict is not None:
                    cache.set_ai_verdict(cache_keys[index], verdict)
    return results


def analyze_url_report(report: dict) -> dict | None:
    """Request an AI analysis of the web scan report."""
    cfg = load_config()
    if not cfg:
        raise RuntimeError("AI configuration was not found. Run 'secguard config' first.")

    client = OpenAI(base_url=cfg["base_url"], api_key=cfg["api_key"])
    user_content = (
        "Web security scan data:\n"
        f"{json.dumps(report, indent=2, ensure_ascii=False)}"
    )

    raw_text = _call_chat_completion(
        client,
        cfg["model"],
        [
            {
                "role": "system",
                "content": _system_prompt(WEB_SYSTEM_PROMPT),
            },
            {"role": "user", "content": user_content},
        ],
    )
    return _extract_json_dict(raw_text)
