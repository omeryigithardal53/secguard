import json
import re
import sys
from pathlib import Path

import httpx


OSV_QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_TIMEOUT_SECONDS = 10.0
IGNORED_DIRECTORIES = {".git", ".venv", "venv", "node_modules", "__pycache__"}
REQUIREMENT_PATTERN = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([^\s;#]+)"
)
NPM_VERSION_PATTERN = re.compile(
    r"^[~^]?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$"
)
CVE_OR_GHSA_PATTERN = re.compile(
    r"^(?:CVE-\d{4}-\d+|GHSA-[A-Z0-9]{4}(?:-[A-Z0-9]{4}){2})$",
    re.IGNORECASE,
)


def _warn(message: str) -> None:
    print(f"Uyarı: {message}", file=sys.stderr)


def _manifest_paths(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.name in {"requirements.txt", "package.json"} else []
    return sorted(
        path
        for path in target.rglob("*")
        if path.is_file()
        and path.name in {"requirements.txt", "package.json"}
        and not any(part in IGNORED_DIRECTORIES for part in path.relative_to(target).parts)
    )


def _pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _append_record(records: list[dict], index: dict, record: dict) -> None:
    key = (record["ecosystem"], record["name"].casefold(), record["version"])
    if key not in index:
        index[key] = len(records)
        records.append({**record, "locations": [record["location"]]})
        return

    existing = records[index[key]]
    if record["location"] not in existing["locations"]:
        existing["locations"].append(record["location"])


def _requirements_records(path: Path, root: Path, records: list[dict], index: dict) -> None:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        _warn(f"{path} okunamadı: {error}")
        return

    relative_path = path.name if root.is_file() else path.relative_to(root).as_posix()
    for line_number, raw_line in enumerate(lines, start=1):
        requirement = raw_line.split("#", 1)[0].strip()
        match = REQUIREMENT_PATTERN.match(requirement)
        if not match:
            continue
        name, version = match.groups()
        if version.startswith("=") or "*" in version:
            continue

        vulnerable_code = f"{name}=={version}"
        _append_record(records, index, {
            "ecosystem": "PyPI",
            "name": _pypi_name(name),
            "version": version,
            "version_spec": version,
            "location": {
                "file": relative_path,
                "line": line_number,
                "vulnerable_code": vulnerable_code,
                "fixed_code_prefix": f"{name}==",
                "fixed_code_suffix": "",
            },
        })


def _package_json_records(path: Path, root: Path, records: list[dict], index: dict) -> None:
    try:
        source = path.read_text(encoding="utf-8")
        manifest = json.loads(source)
    except OSError as error:
        _warn(f"{path} okunamadı: {error}")
        return
    except json.JSONDecodeError as error:
        _warn(f"{path} geçerli JSON değil; bağımlılıklar atlandı ({error.msg}).")
        return

    if not isinstance(manifest, dict):
        return

    relative_path = path.name if root.is_file() else path.relative_to(root).as_posix()
    lines = source.splitlines()
    for section in ("dependencies", "devDependencies"):
        dependencies = manifest.get(section)
        if not isinstance(dependencies, dict):
            continue
        for name, version_spec in dependencies.items():
            if not isinstance(name, str) or not isinstance(version_spec, str):
                continue
            match = NPM_VERSION_PATTERN.fullmatch(version_spec.strip())
            if not match:
                continue

            version = match.group(1)
            property_pattern = re.compile(rf'"{re.escape(name)}"\s*:')
            line_number = next(
                (number for number, line in enumerate(lines, start=1) if property_pattern.search(line)),
                1,
            )
            vulnerable_code = f'"{name}": "{version_spec}"'
            _append_record(records, index, {
                "ecosystem": "npm",
                "name": name,
                "version": version,
                "version_spec": version_spec,
                "location": {
                    "file": relative_path,
                    "line": line_number,
                    "vulnerable_code": vulnerable_code,
                    "fixed_code_prefix": f'"{name}": "',
                    "fixed_code_suffix": '"',
                },
            })


def _fixed_version(vulnerability: dict, package: dict) -> str | None:
    for affected in vulnerability.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        affected_package = affected.get("package") or {}
        if not isinstance(affected_package, dict):
            continue
        if (
            affected_package.get("ecosystem") != package["ecosystem"]
            or str(affected_package.get("name", "")).casefold() != package["name"].casefold()
        ):
            continue
        for version_range in affected.get("ranges") or []:
            if not isinstance(version_range, dict):
                continue
            for event in version_range.get("events") or []:
                if not isinstance(event, dict):
                    continue
                fixed = event.get("fixed")
                if isinstance(fixed, str) and fixed:
                    return fixed
    return None


def _severity(vulnerability: dict) -> str:
    database_specific = vulnerability.get("database_specific") or {}
    database_severity = database_specific.get("severity")
    if isinstance(database_severity, str):
        normalized = database_severity.strip().upper()
        if normalized == "MODERATE":
            normalized = "MEDIUM"
        if normalized in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            return normalized

    for severity in vulnerability.get("severity") or []:
        try:
            score = float(severity.get("score"))
        except (AttributeError, TypeError, ValueError):
            continue
        if score >= 9:
            return "CRITICAL"
        if score >= 7:
            return "HIGH"
        if score >= 4:
            return "MEDIUM"
        if score > 0:
            return "LOW"
    return "UNKNOWN"


def _cwe(vulnerability: dict) -> str | None:
    database_specific = vulnerability.get("database_specific") or {}
    cwe_ids = database_specific.get("cwe_ids") or []
    for cwe in cwe_ids:
        if isinstance(cwe, str) and re.fullmatch(r"CWE-\d+", cwe, re.IGNORECASE):
            return cwe.upper()
    return None


def _vulnerability_ids(vulnerability: dict) -> list[str]:
    aliases = vulnerability.get("aliases") or []
    all_ids = [vulnerability.get("id"), *(aliases if isinstance(aliases, list) else [])]
    matching = []
    for identifier in all_ids:
        if isinstance(identifier, str) and CVE_OR_GHSA_PATTERN.fullmatch(identifier):
            if identifier.upper() not in matching:
                matching.append(identifier.upper())
    return matching or ([vulnerability["id"]] if isinstance(vulnerability.get("id"), str) else [])


def _findings_for_vulnerability(vulnerability: dict, package: dict) -> list[dict]:
    identifiers = _vulnerability_ids(vulnerability)
    if not identifiers:
        return []

    fixed_version = _fixed_version(vulnerability, package)
    summary = str(
        vulnerability.get("summary")
        or vulnerability.get("details")
        or "OSV.dev güvenlik açığı bildirimi."
    )
    ids_text = ", ".join(identifiers)
    issue = f"Bağımlılık zafiyeti: {ids_text}"
    fixed_code = ""
    if package["version_spec"] != package["version"]:
        summary = (
            f"{summary} Manifest sürüm aralığı {package['version_spec']}; "
            f"OSV sorgusu alt sınır sürümü {package['version']} üzerinden yapıldı."
        )
    if fixed_version:
        fixed_code = (
            package["location"]["fixed_code_prefix"]
            + fixed_version
            + package["location"]["fixed_code_suffix"]
        )
        summary = f"{summary} Güvenli sürüm önerisi: {fixed_version}."

    findings = []
    for location in package["locations"]:
        findings.append({
            "file": location["file"],
            "line": location["line"],
            "is_binary": False,
            "is_vulnerable": True,
            "is_dependency": True,
            "package": package["name"],
            "ecosystem": package["ecosystem"],
            "version": package["version"],
            "version_spec": package["version_spec"],
            "vulnerability_ids": identifiers,
            "fixed_version": fixed_version,
            "issue": issue,
            "severity": _severity(vulnerability),
            "cwe": _cwe(vulnerability) or "",
            "explanation": summary,
            "code": location["vulnerable_code"],
            "context": location["vulnerable_code"],
            "vulnerable_code": location["vulnerable_code"],
            "fixed_code": fixed_code,
        })
    return findings


def scan_dependencies(target_path: str | Path) -> list[dict]:
    """Scan supported manifests and query OSV.dev once for all pinned dependencies."""
    root = Path(target_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Hedef yol bulunamadı: {root}")

    records: list[dict] = []
    record_indexes: dict[tuple[str, str, str], int] = {}
    for path in _manifest_paths(root):
        if path.name == "requirements.txt":
            _requirements_records(path, root, records, record_indexes)
        elif path.name == "package.json":
            _package_json_records(path, root, records, record_indexes)

    if not records:
        return []

    queries = [
        {
            "package": {"name": record["name"], "ecosystem": record["ecosystem"]},
            "version": record["version"],
        }
        for record in records
    ]
    try:
        response = httpx.post(
            OSV_QUERY_BATCH_URL,
            json={"queries": queries},
            timeout=OSV_TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        payload = response.json()
        results = payload.get("results") if isinstance(payload, dict) else None
    except httpx.HTTPError as error:
        _warn(f"OSV.dev bağlantısı başarısız oldu; bağımlılık taraması atlandı ({error}).")
        return []
    except (AttributeError, TypeError, ValueError) as error:
        _warn(f"OSV.dev yanıtı okunamadı; bağımlılık taraması atlandı ({error}).")
        return []

    if (
        not isinstance(results, list)
        or len(results) != len(records)
        or any(not isinstance(result, dict) for result in results)
    ):
        _warn("OSV.dev yanıtı beklenen toplu sonuç biçiminde değil; bağımlılık taraması atlandı.")
        return []

    findings = []
    for record, result in zip(records, results):
        for vulnerability in result.get("vulns") or []:
            if not isinstance(vulnerability, dict):
                continue
            findings.extend(_findings_for_vulnerability(vulnerability, record))
    return findings
