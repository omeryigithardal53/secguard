from concurrent.futures import ThreadPoolExecutor
import json
import math
import re
import sys
from pathlib import Path
from threading import Lock
from urllib.parse import quote

import httpx

OSV_QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
OSV_TIMEOUT_SECONDS = 10.0
OSV_HYDRATE_WORKERS = 8
IGNORED_DIRECTORIES = {".git", ".venv", "venv", "node_modules", "__pycache__"}
REQUIREMENT_PATTERN = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*"
    r"(?:(==|>=|~=|>)\s*([^\s,;#]+))?\s*$"
)
NPM_VERSION_PATTERN = re.compile(
    r"^[~^]?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$"
)
NPM_LOCK_VERSION_PATTERN = re.compile(
    r"^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$"
)
CVE_OR_GHSA_PATTERN = re.compile(
    r"^(?:CVE-\d{4}-\d+|GHSA-[A-Z0-9]{4}(?:-[A-Z0-9]{4}){2})$",
    re.IGNORECASE,
)


def _warn(message: str) -> None:
    print(f"Warning: {message}", file=sys.stderr)


def _manifest_paths(target: Path) -> list[Path]:
    def supported(name: str) -> bool:
        normalized = name.lower()
        return (
            normalized == "package.json"
            or normalized == "package-lock.json"
            or normalized.startswith("requirements") and normalized.endswith(".txt")
        )

    if target.is_file():
        return [target] if supported(target.name) else []
    return sorted(
        path
        for path in target.rglob("*")
        if path.is_file()
        and supported(path.name)
        and not any(part in IGNORED_DIRECTORIES for part in path.relative_to(target).parts)
    )


def _pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _append_record(records: list[dict], index: dict, record: dict) -> None:
    key = (
        record["ecosystem"],
        record["name"].casefold(),
        record["version"],
        record["version_spec"],
    )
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
    except (OSError, UnicodeError) as error:
        _warn(f"{path} could not be read: {error}")
        return

    relative_path = path.name if root.is_file() else path.relative_to(root).as_posix()
    for line_number, raw_line in enumerate(lines, start=1):
        requirement = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        match = REQUIREMENT_PATTERN.fullmatch(requirement)
        if not match:
            continue
        name, operator, requested_version = match.groups()
        if operator == "==" and (
            not requested_version
            or requested_version.startswith("=")
            or "*" in requested_version
        ):
            continue

        is_pinned = operator == "=="
        version = requested_version if operator else None
        version_spec = (
            requested_version
            if is_pinned
            else f"{operator}{requested_version}"
            if operator
            else "unspecified"
        )
        _append_record(records, index, {
            "ecosystem": "PyPI",
            "name": _pypi_name(name),
            "version": version,
            "version_spec": version_spec,
            "version_pinned": is_pinned,
            "location": {
                "file": relative_path,
                "line": line_number,
                "vulnerable_code": requirement,
                "fixed_code_prefix": f"{name}==",
                "fixed_code_suffix": "",
            },
        })


def _package_json_records(path: Path, root: Path, records: list[dict], index: dict) -> None:
    try:
        source = path.read_text(encoding="utf-8")
        manifest = json.loads(source)
    except (OSError, UnicodeError) as error:
        _warn(f"{path} could not be read: {error}")
        return
    except json.JSONDecodeError as error:
        _warn(f"{path} is not valid JSON; dependencies were skipped ({error.msg}).")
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
            version_spec = version_spec.strip()
            match = NPM_VERSION_PATTERN.fullmatch(version_spec)
            if match:
                version = match.group(1)
            elif version_spec.lower() in {"*", "latest"}:
                version = None
            else:
                continue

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
                "version_pinned": version is not None and version_spec == version,
                "location": {
                    "file": relative_path,
                    "line": line_number,
                    "vulnerable_code": vulnerable_code,
                    "fixed_code_prefix": f'"{name}": "',
                    "fixed_code_suffix": '"',
                },
            })


def _lock_package_name(package_path: str) -> str:
    if "node_modules/" not in package_path:
        return ""
    remainder = package_path.rsplit("node_modules/", 1)[1].strip("/")
    parts = remainder.split("/")
    if not parts or not parts[0]:
        return ""
    if parts[0].startswith("@"):
        return "/".join(parts[:2]) if len(parts) > 1 else ""
    return parts[0]


def _lock_entry_line(lines: list[str], key: str, version: str) -> int:
    property_pattern = re.compile(rf'^\s*"{re.escape(key)}"\s*:')
    version_pattern = re.compile(
        rf'^\s*"version"\s*:\s*"{re.escape(version)}"\s*,?\s*$'
    )
    for index, line in enumerate(lines):
        if not property_pattern.search(line):
            continue
        if any(version_pattern.search(candidate) for candidate in lines[index + 1:index + 24]):
            return index + 1
    return next(
        (index for index, line in enumerate(lines, start=1) if property_pattern.search(line)),
        1,
    )


def _append_npm_lock_record(
    name: str,
    version: str,
    package_path: str,
    relative_path: str,
    lines: list[str],
    records: list[dict],
    index: dict,
):
    normalized_version = NPM_LOCK_VERSION_PATTERN.fullmatch(version)
    if not normalized_version:
        return
    resolved_version = normalized_version.group(1)
    _append_record(records, index, {
        "ecosystem": "npm",
        "name": name,
        "version": resolved_version,
        "version_spec": resolved_version,
        "version_pinned": True,
        "location": {
            "file": relative_path,
            "line": _lock_entry_line(lines, package_path, version),
            "vulnerable_code": f"{name}@{resolved_version}",
            "fixed_code_prefix": f"{name}@",
            "fixed_code_suffix": "",
        },
    })


def _package_lock_records(path: Path, root: Path, records: list[dict], index: dict) -> None:
    try:
        source = path.read_text(encoding="utf-8")
        manifest = json.loads(source)
    except (OSError, UnicodeError) as error:
        _warn(f"{path} could not be read: {error}")
        return
    except json.JSONDecodeError as error:
        _warn(f"{path} is not valid JSON; dependencies were skipped ({error.msg}).")
        return

    if not isinstance(manifest, dict):
        _warn(f"{path} is not a valid package-lock object; dependencies were skipped.")
        return

    relative_path = path.name if root.is_file() else path.relative_to(root).as_posix()
    lines = source.splitlines()
    packages = manifest.get("packages")
    if isinstance(packages, dict) and packages:
        for package_path, package in packages.items():
            if not isinstance(package_path, str) or not isinstance(package, dict):
                continue
            name = _lock_package_name(package_path)
            version = package.get("version")
            if name and isinstance(version, str):
                _append_npm_lock_record(
                    name, version, package_path, relative_path, lines, records, index
                )
        return

    def visit_dependencies(dependencies: object):
        if not isinstance(dependencies, dict):
            return
        for name, dependency in dependencies.items():
            if not isinstance(name, str) or not isinstance(dependency, dict):
                continue
            version = dependency.get("version")
            if isinstance(version, str):
                _append_npm_lock_record(
                    name, version, name, relative_path, lines, records, index
                )
            visit_dependencies(dependency.get("dependencies"))

    visit_dependencies(manifest.get("dependencies"))


def _fixed_version(vulnerability: dict, package: dict) -> str | None:
    affected_packages = vulnerability.get("affected")
    if not isinstance(affected_packages, list):
        return None
    for affected in affected_packages:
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
        ranges = affected.get("ranges")
        if not isinstance(ranges, list):
            continue
        for version_range in ranges:
            if not isinstance(version_range, dict):
                continue
            events = version_range.get("events")
            if not isinstance(events, list):
                continue
            for event in events:
                if not isinstance(event, dict):
                    continue
                fixed = event.get("fixed")
                if isinstance(fixed, str) and fixed:
                    return fixed
    return None


def _cvss_roundup(value: float) -> float:
    int_input = round(value * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _cvss_vector_to_score(vector: str) -> float | None:
    """Parse a CVSS v3.0, v3.1, or (if `cvss` is installed) v4.0 vector string."""
    if not isinstance(vector, str):
        return None
    cleaned = vector.strip()
    match = re.match(r"^CVSS:(3\.0|3\.1|4\.0)/(.+)$", cleaned)
    if not match:
        return None
    version, body = match.groups()

    if version == "4.0":
        try:
            from cvss import CVSS4  # type: ignore[import-not-found]
        except ImportError:
            return None
        try:
            return float(CVSS4(cleaned).base_score)
        except Exception:
            return None

    metrics: dict[str, str] = {}
    for part in body.split("/"):
        if ":" not in part:
            continue
        key, val = part.split(":", 1)
        metrics[key.strip().upper()] = val.strip().upper()

    av_weights = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    ac_weights = {"L": 0.77, "H": 0.44}
    cia_weights = {"H": 0.56, "L": 0.22, "N": 0.0}

    required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    if any(k not in metrics for k in required):
        return None
    scope = metrics["S"]
    if scope not in {"U", "C"}:
        return None
    pr_weights = (
        {"N": 0.85, "L": 0.62, "H": 0.27}
        if scope == "U"
        else {"N": 0.85, "L": 0.68, "H": 0.50}
    )
    ui_weights = {"N": 0.85, "R": 0.62}
    try:
        av = av_weights[metrics["AV"]]
        ac = ac_weights[metrics["AC"]]
        pr = pr_weights[metrics["PR"]]
        ui = ui_weights[metrics["UI"]]
        c = cia_weights[metrics["C"]]
        i = cia_weights[metrics["I"]]
        a = cia_weights[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = (
        min(impact + exploitability, 10.0)
        if scope == "U"
        else min(1.08 * (impact + exploitability), 10.0)
    )
    return _cvss_roundup(raw)


def _severity(vulnerability: dict) -> str:
    database_specific = vulnerability.get("database_specific") or {}
    ecosystem_specific = vulnerability.get("ecosystem_specific") or {}
    candidates = []

    def add_name(value):
        if not isinstance(value, str):
            return
        normalized = value.strip().upper()
        if normalized == "MODERATE":
            normalized = "MEDIUM"
        if normalized in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            candidates.append(normalized)

    def add_score(value):
        if isinstance(value, str):
            parsed_score = _cvss_vector_to_score(value)
            if parsed_score is not None:
                value = parsed_score
        try:
            score = float(value)
        except (TypeError, ValueError, OverflowError):
            return
        if score >= 9:
            candidates.append("CRITICAL")
        elif score >= 7:
            candidates.append("HIGH")
        elif score >= 4:
            candidates.append("MEDIUM")
        elif score > 0:
            candidates.append("LOW")

    if isinstance(database_specific, dict):
        add_name(database_specific.get("severity"))
    if isinstance(ecosystem_specific, dict):
        add_name(ecosystem_specific.get("severity"))
    affected_packages = vulnerability.get("affected")
    if isinstance(affected_packages, list):
        for affected in affected_packages:
            if not isinstance(affected, dict):
                continue
            affected_eco = affected.get("ecosystem_specific")
            if isinstance(affected_eco, dict):
                add_name(affected_eco.get("severity"))
    for key in ("severity", "severities"):
        entries = vulnerability.get(key)
        if isinstance(entries, str):
            add_name(entries)
            add_score(entries)
        elif isinstance(entries, dict):
            entries = list(entries.values())
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, str):
                    add_name(entry)
                    add_score(entry)
                elif isinstance(entry, dict):
                    add_name(entry.get("severity") or entry.get("level"))
                    add_score(entry.get("score"))

    if not candidates:
        return "UNKNOWN"
    rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    return max(candidates, key=rank.__getitem__)


def _cwe(vulnerability: dict) -> str | None:
    database_specific = vulnerability.get("database_specific") or {}
    cwe_ids = database_specific.get("cwe_ids") if isinstance(database_specific, dict) else []
    if not isinstance(cwe_ids, list):
        return None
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
        or "OSV.dev vulnerability advisory."
    )
    ids_text = ", ".join(identifiers)
    issue = f"Dependency vulnerability: {ids_text}"
    fixed_code = ""
    if package["version"] is None:
        summary = (
            f"{summary} The manifest does not pin a version "
            f"({package['version_spec']}); the OSV query used only package "
            f"{package['name']} in the {package['ecosystem']} ecosystem."
        )
    elif not package.get(
        "version_pinned",
        package["version_spec"] == package["version"],
    ):
        summary = (
            f"{summary} The manifest version is not fully pinned "
            f"({package['version_spec']}); the OSV query used lower-bound "
            f"version {package['version']}."
        )
    if fixed_version:
        fixed_code = (
            package["location"]["fixed_code_prefix"]
            + fixed_version
            + package["location"]["fixed_code_suffix"]
        )
        summary += f" Safe version recommendation: {fixed_version}."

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
            "version": package["version"] or "unspecified",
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


def _needs_hydration(vulnerability: dict) -> bool:
    """Return True when an OSV querybatch entry is a minimal stub lacking metadata."""
    vuln_id = vulnerability.get("id")
    if not isinstance(vuln_id, str) or not vuln_id.strip():
        return False
    metadata_keys = (
        "severity",
        "severities",
        "database_specific",
        "ecosystem_specific",
        "affected",
        "summary",
        "details",
    )
    return not any(key in vulnerability for key in metadata_keys)


def _fetch_osv_vuln(
    vuln_id: str,
    cache: dict[str, dict | None],
    lock: Lock | None = None,
) -> dict | None:
    if lock is not None:
        with lock:
            if vuln_id in cache:
                return cache[vuln_id]
    elif vuln_id in cache:
        return cache[vuln_id]

    url = OSV_VULN_URL.format(vuln_id=quote(vuln_id, safe=""))
    data: dict | None = None
    try:
        response = httpx.get(url, timeout=OSV_TIMEOUT_SECONDS)
        response.raise_for_status()
        payload = response.json()
        if isinstance(payload, dict):
            data = payload
    except (httpx.HTTPError, AttributeError, TypeError, ValueError):
        data = None

    if lock is not None:
        with lock:
            cache[vuln_id] = data
    else:
        cache[vuln_id] = data
    return data


def _hydrate_vulnerability(
    vulnerability: dict,
    cache: dict[str, dict | None],
    lock: Lock | None = None,
) -> dict:
    """Hydrate minimal OSV querybatch stubs and resolve missing severity via aliases."""
    hydrated = vulnerability
    vuln_id = hydrated.get("id")
    if _needs_hydration(hydrated) and isinstance(vuln_id, str):
        full = _fetch_osv_vuln(vuln_id, cache, lock)
        if isinstance(full, dict):
            hydrated = {**hydrated, **full}

    if _severity(hydrated) == "UNKNOWN":
        aliases = hydrated.get("aliases")
        if isinstance(aliases, list):
            ordered_aliases = [
                a for a in aliases
                if isinstance(a, str) and a.upper().startswith("GHSA-")
            ] + [
                a for a in aliases
                if isinstance(a, str) and a.upper().startswith("CVE-")
            ]
            for alias_id in ordered_aliases:
                if alias_id == hydrated.get("id"):
                    continue
                alias_data = _fetch_osv_vuln(alias_id, cache, lock)
                if not isinstance(alias_data, dict):
                    continue
                if _severity(alias_data) != "UNKNOWN":
                    merged = dict(hydrated)
                    for field in ("severity", "severities"):
                        if alias_data.get(field) and not merged.get(field):
                            merged[field] = alias_data[field]
                    alias_db = alias_data.get("database_specific")
                    if isinstance(alias_db, dict):
                        merged_db = dict(merged.get("database_specific") or {})
                        if alias_db.get("severity") and not merged_db.get("severity"):
                            merged_db["severity"] = alias_db["severity"]
                        if alias_db.get("cwe_ids") and not merged_db.get("cwe_ids"):
                            merged_db["cwe_ids"] = alias_db["cwe_ids"]
                        merged["database_specific"] = merged_db
                    alias_eco = alias_data.get("ecosystem_specific")
                    if isinstance(alias_eco, dict) and alias_eco.get("severity"):
                        merged_eco = dict(merged.get("ecosystem_specific") or {})
                        merged_eco.setdefault("severity", alias_eco["severity"])
                        merged["ecosystem_specific"] = merged_eco
                    hydrated = merged
                    break
    return hydrated


def scan_dependencies(target_path: str | Path) -> list[dict]:
    """Scan supported manifests and query OSV.dev for resolved or ranged packages."""
    root = Path(target_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target path not found: {root}")

    records: list[dict] = []
    record_indexes: dict[tuple[str, str, str | None, str], int] = {}
    for path in _manifest_paths(root):
        name = path.name.lower()
        if name.startswith("requirements") and name.endswith(".txt"):
            _requirements_records(path, root, records, record_indexes)
        elif name == "package.json":
            _package_json_records(path, root, records, record_indexes)
        elif name == "package-lock.json":
            _package_lock_records(path, root, records, record_indexes)

    if not records:
        return []

    queries = []
    for record in records:
        query = {
            "package": {"name": record["name"], "ecosystem": record["ecosystem"]},
        }
        if record["version"] is not None:
            query["version"] = record["version"]
        queries.append(query)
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
        _warn(f"OSV.dev connection failed; dependency scan was skipped ({error}).")
        return []
    except (AttributeError, TypeError, ValueError) as error:
        _warn(f"Could not read OSV.dev response; dependency scan was skipped ({error}).")
        return []

    if not isinstance(results, list) or len(results) != len(records):
        _warn(
            "OSV.dev response is not in the expected batch format; "
            "dependency scan was skipped."
        )
        return []

    # Pre-fetch full OSV vulnerability records in parallel for querybatch stubs.
    vuln_cache: dict[str, dict | None] = {}
    cache_lock = Lock()
    ids_to_hydrate: list[str] = []
    seen_ids: set[str] = set()
    for result in results:
        if not isinstance(result, dict):
            continue
        vulns = result.get("vulns")
        if not isinstance(vulns, list):
            continue
        for vulnerability in vulns:
            if not isinstance(vulnerability, dict):
                continue
            if _needs_hydration(vulnerability):
                vid = vulnerability["id"]
                if vid not in seen_ids:
                    seen_ids.add(vid)
                    ids_to_hydrate.append(vid)

    if ids_to_hydrate:
        workers = min(OSV_HYDRATE_WORKERS, len(ids_to_hydrate))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            list(
                executor.map(
                    lambda vid: _fetch_osv_vuln(vid, vuln_cache, cache_lock),
                    ids_to_hydrate,
                )
            )

    findings = []
    for record, result in zip(records, results):
        if not isinstance(result, dict):
            _warn("A malformed package result in the OSV.dev batch response was skipped.")
            continue
        vulnerabilities = result.get("vulns")
        if vulnerabilities is None:
            vulnerabilities = []
        if not isinstance(vulnerabilities, list):
            _warn(f"Malformed vulnerability list for OSV.dev package {record['name']} was skipped.")
            continue
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                continue
            vulnerability = _hydrate_vulnerability(
                vulnerability, vuln_cache, cache_lock
            )
            if (
                record["version"] is None
                and _severity(vulnerability) not in {"CRITICAL", "HIGH"}
            ):
                continue
            findings.extend(_findings_for_vulnerability(vulnerability, record))
    return findings
