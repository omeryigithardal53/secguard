import difflib
import json
import re
from datetime import datetime, timezone
from urllib.parse import quote

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SARIF_LEVELS = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def _severity_counts(findings: list[dict]) -> dict[str, int]:
    return {
        severity: sum(
            str(finding.get("severity", "")).upper() == severity
            for finding in findings
        )
        for severity in SEVERITIES
    }


def _patch_diff(finding: dict) -> str:
    vulnerable = str(finding.get("vulnerable_code", ""))
    fixed = str(finding.get("fixed_code", ""))
    if not vulnerable or not fixed or vulnerable == fixed:
        return "No recommended patch diff."

    file_path = str(finding.get("file", "file"))
    diff = difflib.unified_diff(
        vulnerable.splitlines(),
        fixed.splitlines(),
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
        lineterm="",
    )
    return "\n".join(diff)


def render_markdown_report(findings: list[dict]) -> str:
    counts = _severity_counts(findings)
    unknown_count = len(findings) - sum(counts.values())
    lines = [
        "# SecGuard Security Report",
        "",
        f"Total findings: **{len(findings)}**",
        "",
        (
            "| Total | Critical | High | Medium | Low | Unknown |"
        ),
        "| ---: | ---: | ---: | ---: | ---: | ---: |",
        (
            f"| {len(findings)} | {counts['CRITICAL']} | {counts['HIGH']} | "
            f"{counts['MEDIUM']} | {counts['LOW']} | {unknown_count} |"
        ),
    ]

    if not findings:
        lines.extend(["", "No verified findings."])

    for index, finding in enumerate(findings, start=1):
        file_path = str(finding.get("file", "Unknown file"))
        line_number = finding.get("line", "?")
        lines.extend([
            "",
            f"## {index}. {finding.get('issue', 'Security finding')}",
            "",
            f"- **File:** `{file_path}:{line_number}`",
            f"- **Severity:** {str(finding.get('severity', 'UNKNOWN')).upper()}",
            f"- **CWE:** {finding.get('cwe') or 'Not specified'}",
            f"- **Description:** {finding.get('explanation', '')}",
        ])
        if finding.get("rule_id"):
            lines.append(f"- **Rule ID:** `{finding['rule_id']}`")
        if finding.get("custom_rule"):
            lines.append("- **Rule source:** Custom")
        if "ai_verified" in finding:
            lines.append(f"- **AI verified:** {'Yes' if finding['ai_verified'] else 'No'}")
        if finding.get("fix_hint"):
            lines.append(f"- **Fix hint:** {finding['fix_hint']}")
        code_flow = finding.get("code_flow")
        if isinstance(code_flow, list) and code_flow:
            lines.extend(["", "### Code flow"])
            for step in code_flow:
                if not isinstance(step, dict):
                    lines.append(f"- {step}")
                    continue
                location = f"{step.get('file', file_path)}:{step.get('line', '?')}"
                description = step.get("message") or step.get("code") or ""
                lines.append(f"- `{location}`: {description}")
        if finding.get("call_chain"):
            lines.append(f"- **Call chain:** `{finding['call_chain']}`")
        if finding.get("commit"):
            lines.append(f"- **Commit:** `{finding['commit']}`")
        if finding.get("suppressed"):
            lines.append(
                "- **Status:** Suppressed (`secguard: ignore`)"
            )
        lines.extend([
            "",
            "### Recommended patch diff",
            "",
            "```diff",
            _patch_diff(finding),
            "```",
        ])

    return "\n".join(lines) + "\n"


def _rule_id(finding: dict) -> str:
    custom_rule_id = finding.get("rule_id")
    if isinstance(custom_rule_id, str) and custom_rule_id.strip():
        return custom_rule_id.strip()
    cwe = finding.get("cwe")
    if isinstance(cwe, str) and re.fullmatch(r"CWE-\d+", cwe, re.IGNORECASE):
        return cwe.upper()
    issue = str(finding.get("issue", "Security finding"))
    issue = re.sub(r"\([^)]*\)", " ", issue)
    issue = re.sub(
        r"\b(?:[A-Za-z0-9_.-]+[/\\])*[A-Za-z0-9_.-]+\."
        r"(?:py|js|jsx|mjs|cjs|ts|tsx|php|c|h|go|java|rb|rs)\b",
        " ",
        issue,
        flags=re.IGNORECASE,
    )
    if re.search(r"\b(?:xss|cross[- ]site scripting)\b", issue, re.IGNORECASE):
        return "xss"
    rule_id = re.sub(r"[^A-Za-z0-9._-]+", "-", issue)
    rule_id = re.sub(r"-+", "-", rule_id).strip("-").lower()
    return rule_id or "security-finding"


def _sarif_rule(finding: dict, rule_id: str) -> dict:
    issue = str(finding.get("issue", "Security finding"))
    severity = str(finding.get("severity", "LOW")).upper()
    rule = {
        "id": rule_id,
        "name": issue,
        "shortDescription": {"text": issue},
        "help": {
            "text": str(
                finding.get("remediation")
                or finding.get("fix_hint")
                or "Review the finding and apply a secure fix."
            )
        },
        "defaultConfiguration": {"level": SARIF_LEVELS.get(severity, "warning")},
    }
    properties = {}
    cwe = finding.get("cwe")
    if isinstance(cwe, str) and re.fullmatch(r"CWE-\d+", cwe, re.IGNORECASE):
        cwe_number = cwe.split("-", 1)[1]
        rule["helpUri"] = f"https://cwe.mitre.org/data/definitions/{cwe_number}.html"
        properties["tags"] = ["security", f"external/cwe/{cwe.lower()}"]
    for field in ("category", "owasp", "remediation"):
        if finding.get(field):
            properties[field] = finding[field]
    if properties:
        rule["properties"] = properties
    return rule


def _sarif_result(finding: dict, rule_id: str) -> dict:
    severity = str(finding.get("severity", "LOW")).upper()
    file_path = str(finding.get("file", "unknown"))
    issue = str(finding.get("issue", ""))
    explanation = str(finding.get("explanation") or "No explanation provided.")
    line_number = finding.get("line", 1)
    try:
        line_number = max(1, int(line_number))
    except (TypeError, ValueError):
        line_number = 1

    def artifact_uri(path: str) -> str:
        normalized = path.replace("\\", "/")
        return quote(normalized, safe="/:")

    result = {
        "ruleId": rule_id,
        "level": SARIF_LEVELS.get(severity, "warning"),
        "message": {
            "text": (
                ". ".join(part for part in (issue, explanation) if part)
                if finding.get("is_dependency")
                else ". ".join(part for part in (issue, explanation) if part)
            )
        },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": artifact_uri(file_path)},
                "region": {"startLine": line_number},
            },
        }],
    }
    code_flow = finding.get("code_flow")
    if not (isinstance(code_flow, list) and code_flow):
        call_chain = finding.get("call_chain")
        if isinstance(call_chain, str) and call_chain.strip():
            code_flow = []
            for segment in call_chain.split(" -> "):
                matched = re.match(r"^(.*?):(\d+)(?:\s+\((.*)\))?$", segment.strip())
                if matched:
                    step_file = matched.group(1)
                    step_line = int(matched.group(2))
                    description = matched.group(3) or segment.strip()
                else:
                    step_file = file_path
                    step_line = line_number
                    description = segment.strip()
                code_flow.append({
                    "file": step_file,
                    "line": step_line,
                    "message": f"Taint flow step: {description}",
                })
    if isinstance(code_flow, list) and code_flow:
        locations = []
        for step in code_flow:
            if not isinstance(step, dict):
                continue
            step_file = artifact_uri(str(step.get("file") or file_path))
            step_line = step.get("line", 1)
            try:
                step_line = max(1, int(step_line))
            except (TypeError, ValueError):
                step_line = 1
            locations.append({
                "location": {
                    "physicalLocation": {
                        "artifactLocation": {"uri": step_file},
                        "region": {"startLine": step_line},
                    },
                    "message": {
                        "text": str(
                            step.get("message")
                            or step.get("code")
                            or "Taint passes through this location."
                        )
                    },
                },
            })
        if locations:
            result["codeFlows"] = [{
                "threadFlows": [{"locations": locations}],
            }]
    properties = {}
    if finding.get("commit"):
        properties["commit"] = str(finding["commit"])
        properties["isHistoryFinding"] = True
    if "ai_verified" in finding:
        properties["ai_verified"] = bool(finding["ai_verified"])
    if finding.get("fix_hint"):
        properties["fix_hint"] = str(finding["fix_hint"])
    for field in ("category", "owasp", "remediation"):
        if finding.get(field):
            properties[field] = finding[field]
    cwe = finding.get("cwe")
    if cwe:
        properties["cwe"] = str(cwe)
        if isinstance(cwe, str) and re.fullmatch(r"CWE-\d+", cwe, re.IGNORECASE):
            properties.setdefault("tags", []).append(
                f"external/cwe/{cwe.lower()}"
            )
    vulnerability_ids = finding.get("vulnerability_ids")
    if isinstance(vulnerability_ids, list) and vulnerability_ids:
        properties["vulnerabilityIds"] = vulnerability_ids
    if properties:
        result["properties"] = properties
    if finding.get("suppressed"):
        result["suppressions"] = [{
            "kind": "inSource",
            "justification": "Suppressed by a secguard: ignore comment",
        }]

    vulnerable = str(finding.get("vulnerable_code", ""))
    fixed = str(finding.get("fixed_code", ""))
    if vulnerable and fixed and vulnerable != fixed:
        result["fixes"] = [{
            "description": {"text": "AI-recommended secure patch"},
            "artifactChanges": [{
                "artifactLocation": {"uri": artifact_uri(file_path)},
                "replacements": [{
                    "deletedRegion": {
                        "startLine": line_number,
                        "endLine": line_number + max(1, len(vulnerable.splitlines())) - 1,
                    },
                    "insertedContent": {"text": fixed},
                }],
            }],
        }]
    return result


def render_sarif_report(findings: list[dict]) -> str:
    rules: dict[str, dict] = {}
    results = []
    for finding in findings:
        rule_id = _rule_id(finding)
        rules.setdefault(rule_id, _sarif_rule(finding, rule_id))
        results.append(_sarif_result(finding, rule_id))

    report = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "SecGuard", "rules": list(rules.values())}},
            "results": results,
        }],
    }
    return json.dumps(report, ensure_ascii=False, indent=2) + "\n"


def render_text_report(findings: list[dict]) -> str:
    lines = [
        "SecGuard Security Report",
        f"Total verified findings: {len(findings)}",
    ]
    for finding in findings:
        location = (
            f"{finding.get('file', 'Unknown file')}:"
            f"{finding.get('line', '?')}"
        )
        if finding.get("commit"):
            location += f" (commit {finding['commit']})"
        lines.extend([
            "",
            f"[{str(finding.get('severity', 'UNKNOWN')).upper()}] {location}",
            f"CWE: {finding.get('cwe') or 'Not specified'}",
            f"Description: {finding.get('explanation', '')}",
            _patch_diff(finding),
        ])
        if finding.get("rule_id"):
            lines.append(f"Rule ID: {finding['rule_id']}")
        if finding.get("custom_rule"):
            lines.append("Rule source: Custom")
        if "ai_verified" in finding:
            lines.append(
                f"AI verified: {'Yes' if finding['ai_verified'] else 'No'}"
            )
        if finding.get("fix_hint"):
            lines.append(f"Fix hint: {finding['fix_hint']}")
        code_flow = finding.get("code_flow")
        if isinstance(code_flow, list) and code_flow:
            lines.append("Code flow:")
            for step in code_flow:
                if not isinstance(step, dict):
                    lines.append(f"  - {step}")
                    continue
                location = (
                    f"{step.get('file', finding.get('file', 'Unknown file'))}:"
                    f"{step.get('line', '?')}"
                )
                description = step.get("message") or step.get("code") or ""
                lines.append(f"  - {location}: {description}")
        if finding.get("call_chain"):
            lines.append(f"Call chain: {finding['call_chain']}")
    return "\n".join(lines) + "\n"


def render_table_report(findings: list[dict]) -> str:
    return render_text_report(findings)


def _json_finding(finding: dict) -> dict:
    line = finding.get("line")
    try:
        line = int(line)
    except (TypeError, ValueError):
        line = None

    fix = finding.get("fix") or finding.get("fixed_code")
    if not fix and finding.get("fixed_version"):
        fix = f"Upgrade to version {finding['fixed_version']}"

    result = {
        "file": str(finding.get("file", "unknown")),
        "line": line,
        "severity": str(finding.get("severity", "UNKNOWN")).upper(),
        "title": str(finding.get("title") or finding.get("issue", "Security finding")),
        "cwe": finding.get("cwe"),
        "description": str(
            finding.get("description") or finding.get("explanation", "")
        ),
        "fix": str(fix or ""),
        "suppressed": bool(finding.get("suppressed", False)),
    }
    if finding.get("commit"):
        result["commit"] = str(finding["commit"])
        result["is_history"] = True
    for field in (
        "ai_verified",
        "code_flow",
        "call_chain",
        "fix_hint",
        "rule_id",
        "custom_rule",
        "category",
        "owasp",
        "remediation",
    ):
        if field in finding:
            result[field] = finding[field]
    return result


def render_json_report(
    findings: list[dict],
    target: str,
    scan_time: datetime | None = None,
) -> str:
    timestamp = scan_time or datetime.now(timezone.utc)
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    report = {
        "target": str(target),
        "scan_time": timestamp.isoformat(),
        "summary": {
            "total_findings": len(findings),
            "severity_distribution": _severity_counts(findings),
        },
        "findings": [_json_finding(finding) for finding in findings],
    }
    return json.dumps(report, ensure_ascii=False, indent=2) + "\n"
