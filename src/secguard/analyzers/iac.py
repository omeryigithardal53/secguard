"""Static checks for infrastructure-as-code files."""

import re
from pathlib import Path


def _is_hardcoded_iac_value(value: str) -> bool:
    value = value.strip().strip("\"'").strip()
    if not value or value.lower() in {"null", "none", "~"}:
        return False
    if re.fullmatch(r"\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|<[^>]+>", value):
        return False
    return True


def _docker_secret_assignments(text: str) -> bool:
    sensitive_name = re.compile(
        r"(?i)(?:PASS(?:WORD|WD)?|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY)"
    )
    assignments = re.finditer(
        r"""(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(?P<value>"[^"]*"|'[^']*'|[^\s]+)""",
        text,
    )
    for assignment in assignments:
        if sensitive_name.search(assignment.group("name")) and _is_hardcoded_iac_value(
            assignment.group("value")
        ):
            return True

    legacy = re.match(r"""(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)\s+(?P<value>.+)$""", text.strip())
    return bool(
        legacy
        and sensitive_name.search(legacy.group("name"))
        and _is_hardcoded_iac_value(legacy.group("value"))
    )


def _add_iac_finding(line_issues: dict[int, str], lineno: int, issue: str):
    existing = line_issues.get(lineno)
    if existing is None:
        line_issues[lineno] = issue
    elif issue not in existing:
        line_issues[lineno] = f"{existing}; {issue}"


def _terraform_without_comment(line: str) -> str:
    quote = None
    escaped = False
    index = 0
    while index < len(line):
        character = line[index]
        if quote:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
        elif character in {"\"", "'"}:
            quote = character
        elif character == "#" or line[index:index + 2] == "//":
            return line[:index]
        index += 1
    return line


def _terraform_brace_delta(line: str) -> int:
    depth = 0
    quote = None
    escaped = False
    for character in _terraform_without_comment(line):
        if quote:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
        elif character in {"\"", "'"}:
            quote = character
        elif character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
    return depth


def _terraform_block_end(lines: list[str], start: int) -> int:
    depth = 0
    for index in range(start, len(lines)):
        depth += _terraform_brace_delta(lines[index])
        if depth <= 0:
            return index
    return len(lines) - 1


def _terraform_resolve_variables(line: str, variables: dict[str, str]) -> str:
    return re.sub(
        r"\bvar\.([A-Za-z_][A-Za-z0-9_]*)\b",
        lambda match: variables.get(match.group(1), match.group(0)),
        line,
    )


def _terraform_open_ingress_line(
    lines: list[str],
    start: int,
    end: int,
    variables: dict[str, str] | None = None,
) -> int | None:
    body = [
        _terraform_resolve_variables(line, variables or {})
        for line in lines[start:end + 1]
    ]
    open_cidr_line = None
    for index, line in enumerate(body):
        if re.search(
            r"""(?i)\b(?:cidr_blocks?|ipv6_cidr_blocks?|cidr_ipv6)\s*=\s*"""
            r"""(?:\[[^\]]*(?:0\.0\.0\.0/0|::/0)[^\]]*\]|["'](?:0\.0\.0\.0/0|::/0)["'])""",
            _terraform_without_comment(line),
        ):
            open_cidr_line = start + index + 1
            break
    if open_cidr_line is None:
        return None

    values: dict[str, list[int]] = {}
    for line in body:
        for key, raw_value in re.findall(
            r"""(?i)\b(from_port|to_port|port)\s*=\s*["']?(-?\d+)""",
            _terraform_without_comment(line),
        ):
            values.setdefault(key.lower(), []).append(int(raw_value))
    ports = values.get("port", [])
    from_ports = values.get("from_port", [])
    to_ports = values.get("to_port", [])
    protocols = re.findall(
        r"""(?i)\b(?:ip_)?protocol\s*=\s*["']([^"']+)["']""",
        "\n".join(_terraform_without_comment(line) for line in body),
    )
    unrestricted_protocol = any(value.strip() == "-1" for value in protocols)
    all_ports = unrestricted_protocol or -1 in ports
    for low, high in zip(from_ports, to_ports):
        low, high = min(low, high), max(low, high)
        if (low, high) in {(0, 0), (-1, -1)} or (low <= 1 and high >= 65535):
            all_ports = True
    sensitive_ports = {22, 3389, 5432, 3306, 6379, 27017}
    covers_sensitive_port = any(
        port in sensitive_ports for port in ports
    ) or any(
        min(low, high) <= port <= max(low, high)
        for low, high in zip(from_ports, to_ports)
        for port in sensitive_ports
    )
    return open_cidr_line if all_ports or covers_sensitive_port else None


def _scan_terraform_configuration(
    lines: list[str],
    line_issues: dict[int, str],
    variables: dict[str, str] | None = None,
):
    for lineno, line in enumerate(lines, start=1):
        line_without_comment = _terraform_without_comment(line)
        if re.search(
            r"""(?i)\bacl\s*=\s*["']public-read(?:-write)?["']""",
            line_without_comment,
        ):
            _add_iac_finding(
                line_issues,
                lineno,
                "Terraform: publicly accessible S3 bucket ACL",
            )
        if re.search(
            r"""(?i)\b(?:storage_encrypted|encrypted)\s*=\s*false\b""",
            line_without_comment,
        ):
            _add_iac_finding(
                line_issues,
                lineno,
                "Terraform: unencrypted storage or RDS resource",
            )

    for start, line in enumerate(lines):
        ingress_match = re.match(r"^\s*ingress\s*\{", line)
        resource_match = re.match(
            r'^\s*resource\s+"(aws_security_group_rule|'
            r'aws_vpc_security_group_ingress_rule)"\s+"[^"]+"\s*\{',
            line,
        )
        if ingress_match:
            end = _terraform_block_end(lines, start)
            finding_line = _terraform_open_ingress_line(
                lines, start, end, variables
            )
            if finding_line is not None:
                _add_iac_finding(
                    line_issues,
                    finding_line,
                    "Terraform: unrestricted inbound security group traffic",
                )
        elif resource_match:
            end = _terraform_block_end(lines, start)
            body = lines[start:end + 1]
            is_ingress = resource_match.group(1) == (
                "aws_vpc_security_group_ingress_rule"
            ) or any(
                re.search(
                    r"""(?i)\btype\s*=\s*["']ingress["']""",
                    _terraform_without_comment(item),
                )
                for item in body
            )
            if is_ingress:
                finding_line = _terraform_open_ingress_line(
                    lines,
                    start,
                    end,
                    variables,
                )
                if finding_line is not None:
                    _add_iac_finding(
                        line_issues,
                        finding_line,
                        "Terraform: unrestricted inbound security group traffic",
                    )


def _terraform_assignment_value(
    lines: list[str],
    start: int,
    end: int,
    name: str,
) -> str | None:
    for index in range(start, end + 1):
        match = re.match(
            rf"^\s*{re.escape(name)}\s*=\s*(.*)$",
            _terraform_without_comment(lines[index]),
        )
        if not match:
            continue
        value = match.group(1).strip()
        depth = _terraform_brace_delta(value)
        cursor = index + 1
        while depth > 0 and cursor <= end:
            value += " " + _terraform_without_comment(lines[cursor]).strip()
            depth += _terraform_brace_delta(lines[cursor])
            cursor += 1
        return value
    return None


def _terraform_module_findings(
    sources: dict[Path, tuple[str, str]],
) -> list[dict]:
    """Scan local Terraform modules with their resolved variable bindings."""
    normalized = {
        path.resolve(): (relative, content)
        for path, (relative, content) in sources.items()
    }
    files_by_directory: dict[Path, list[Path]] = {}
    for path in normalized:
        files_by_directory.setdefault(path.parent, []).append(path)

    defaults_by_directory: dict[Path, dict[str, str]] = {}
    for directory, paths in files_by_directory.items():
        defaults = {}
        for path in paths:
            lines = normalized[path][1].splitlines()
            for start, line in enumerate(lines):
                block = re.match(
                    r'^\s*variable\s+"([^"]+)"\s*\{',
                    _terraform_without_comment(line),
                )
                if not block:
                    continue
                end = _terraform_block_end(lines, start)
                value = _terraform_assignment_value(
                    lines, start + 1, end, "default"
                )
                if value is None:
                    block_text = "\n".join(
                        _terraform_without_comment(item)
                        for item in lines[start:end + 1]
                    )
                    match = re.search(
                        r'''\bdefault\s*=\s*'''
                        r'''("(?:\\.|[^"])*"|'(?:\\.|[^'])*'|'''
                        r'''\[[\s\S]*?\]|[^\s}]+)''',
                        block_text,
                    )
                    value = match.group(1).strip() if match else None
                if value is not None:
                    defaults[block.group(1)] = value
        defaults_by_directory[directory] = defaults

    pending = [(path, {}) for path in normalized]
    visited: set[tuple[Path, tuple[tuple[str, str], ...]]] = set()
    findings = []
    while pending:
        path, passed_variables = pending.pop()
        directory = path.parent
        variables = {
            **defaults_by_directory.get(directory, {}),
            **passed_variables,
        }
        state = (path, tuple(sorted(variables.items())))
        if state in visited:
            continue
        visited.add(state)
        relative, content = normalized[path]
        lines = content.splitlines()
        line_issues: dict[int, str] = {}
        _scan_terraform_configuration(lines, line_issues, variables)
        for lineno, issue in line_issues.items():
            if issue != "Terraform: unrestricted inbound security group traffic":
                continue
            findings.append({
                "file": relative,
                "abs_path": str(path),
                "line": lineno,
                "is_binary": False,
                "issue": issue,
                "code": lines[lineno - 1].strip()[:500],
                "context": "\n".join(
                    lines[max(0, lineno - 7):min(len(lines), lineno + 6)]
                ),
                "encoding": "utf-8",
            })

        for start, line in enumerate(lines):
            module = re.match(
                r'^\s*module\s+"[^"]+"\s*\{',
                _terraform_without_comment(line),
            )
            if not module:
                continue
            end = _terraform_block_end(lines, start)
            source = _terraform_assignment_value(lines, start + 1, end, "source")
            if source is None or re.search(r"\bvar\.", source):
                continue
            source = source.strip().strip("\"'")
            if not source.startswith("."):
                continue
            child_directory = (directory / source).resolve()
            child_files = files_by_directory.get(child_directory, [])
            if not child_files:
                continue
            bindings = {}
            for index in range(start + 1, end):
                if sum(
                    _terraform_brace_delta(item)
                    for item in lines[start + 1:index]
                ) != 0:
                    continue
                assignment = re.match(
                    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$",
                    _terraform_without_comment(lines[index]),
                )
                if not assignment or assignment.group(1) == "source":
                    continue
                raw_value = assignment.group(2).strip()
                bindings[assignment.group(1)] = _terraform_resolve_variables(
                    raw_value, variables
                )
            for child_path in child_files:
                pending.append((child_path, bindings))

    # The same module can be reached through multiple callers; one finding per
    # file and line is sufficient even when multiple bindings are unsafe.
    unique = {}
    for finding in findings:
        unique[(finding["file"], finding["line"], finding["issue"])] = finding
    return list(unique.values())


_GITHUB_ACTIONS_UNTRUSTED_EXPRESSIONS = re.compile(
    r"\$\{\{\s*github\.(?:"
    r"event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body)|"
    r"comment\.body|discussion\.title)|head_ref"
    r")\s*\}\}",
    re.IGNORECASE,
)


def _scan_github_actions_workflow(lines: list[str], line_issues: dict[int, str]):
    steps_indent: int | None = None
    step_lines: list[tuple[int, str]] = []

    def inspect_step(step: list[tuple[int, str]]) -> None:
        for index, (lineno, line) in enumerate(step):
            run_match = re.match(r"^\s*(?:-\s+)?run\s*:\s*(.*)$", line)
            if not run_match:
                continue
            run_indent = line.index("run")
            run_value = run_match.group(1).strip()
            if run_value.startswith(("|", ">")):
                run_lines = []
                for body_lineno, body_line in step[index + 1:]:
                    if body_line.strip() and len(body_line) - len(body_line.lstrip()) <= run_indent:
                        break
                    run_lines.append((body_lineno, body_line))
            else:
                run_lines = [(lineno, run_value)]

            for body_lineno, body_line in run_lines:
                match = _GITHUB_ACTIONS_UNTRUSTED_EXPRESSIONS.search(body_line)
                if match:
                    issue = "GitHub Actions Workflow Injection"
                    line_issues[(body_lineno, match.start(), issue)] = issue

    for lineno, line in enumerate(lines, start=1):
        steps_match = re.match(r"^(\s*)steps\s*:", line)
        if steps_match:
            steps_indent = len(steps_match.group(1))
            step_lines = []
            continue
        if steps_indent is None:
            continue

        indent = len(line) - len(line.lstrip())
        if line.strip() and indent <= steps_indent:
            inspect_step(step_lines)
            steps_indent = None
            step_lines = []
            continue

        if re.match(r"^\s*-\s*", line) and indent > steps_indent:
            inspect_step(step_lines)
            step_lines = [(lineno, line)]
        elif step_lines:
            step_lines.append((lineno, line))

    inspect_step(step_lines)


def _scan_kubernetes_manifest(lines: list[str], line_issues: dict[int, str]):
    has_api_version = any(
        re.match(r"^\s*apiVersion\s*:", line) for line in lines
    )
    has_kind = any(re.match(r"^\s*kind\s*:", line) for line in lines)
    if not (has_api_version and has_kind):
        return

    insecure_setting = re.compile(
        r"^\s*(?:privileged|hostNetwork|hostPID|allowPrivilegeEscalation)"
        r"\s*:\s*true\s*(?:#.*)?$",
        re.IGNORECASE,
    )
    for lineno, line in enumerate(lines, start=1):
        match = insecure_setting.match(line)
        if match:
            issue = "Insecure Kubernetes Pod Security Context"
            line_issues[(lineno, match.start(), issue)] = issue


def _is_github_actions_workflow(file_path: Path) -> bool:
    parts = file_path.parts
    return file_path.suffix.lower() in {".yml", ".yaml"} and any(
        parts[index:index + 2] == (".github", "workflows")
        for index in range(len(parts) - 1)
    )


def _scan_dockerfile(lines: list[str], line_issues: dict[int, str]):
    user_seen = False
    logical_run = ""
    run_start = 0
    first_instruction_line = 0

    def inspect_run(command: str, lineno: int):
        if re.search(r"\b(?:curl|wget)\b[^|]*\|\s*(?:bash|sh)\b", command, re.IGNORECASE):
            _add_iac_finding(
                line_issues,
                lineno,
                "Dockerfile: curl/wget output is piped directly to a shell",
            )

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not first_instruction_line:
            first_instruction_line = lineno

        user_match = re.match(r"(?i)^USER\s+([^\s#]+)", stripped)
        if user_match:
            user_seen = True
            user = user_match.group(1).lower()
            if user.split(":", 1)[0] in {"root", "0"}:
                _add_iac_finding(line_issues, lineno, "Dockerfile: running as the root user")

        from_match = re.match(
            r"(?i)^FROM\s+(?:--platform=\S+\s+)?(\S+)",
            stripped,
        )
        if from_match:
            image = from_match.group(1)
            image_name = image.split("@", 1)[0].rsplit("/", 1)[-1]
            has_tag = ":" in image_name
            has_digest = "@" in image
            if image.lower().endswith(":latest") or (
                not has_tag and not has_digest and image.lower() != "scratch"
            ):
                _add_iac_finding(
                    line_issues,
                    lineno,
                    "Dockerfile: untagged or uncontrolled :latest base image",
                )

        copy_match = re.match(r"(?i)^(?:COPY|ADD)\s+(.+)$", stripped)
        if copy_match and re.search(
            r"(?i)(?:^|[\s\"'])\.env"
            r"(?:\.(?!example(?:$|[\s\"']))[\w.-]+)?(?=$|[\s\"'])|"
            r"(?:^|[\s\"'])[^\s\"']+\.pem(?=$|[\s\"'])|"
            r"(?:^|[\s\"'])id_rsa(?:\.[\w.-]+)?(?=$|[\s\"'])",
            copy_match.group(1),
        ):
            _add_iac_finding(
                line_issues,
                lineno,
                "Dockerfile: secret or environment file is copied into the image",
            )

        secret_directive = re.match(r"(?i)^(?:ENV|ARG)\s+(.+)$", stripped)
        if secret_directive and _docker_secret_assignments(secret_directive.group(1)):
            _add_iac_finding(
                line_issues,
                lineno,
                "Dockerfile: hardcoded secret in ENV/ARG",
            )

        if logical_run:
            logical_run += " " + stripped.rstrip("\\").strip()
        elif re.match(r"(?i)^RUN\b", stripped):
            run_start = lineno
            logical_run = stripped
        if logical_run and not stripped.endswith("\\"):
            inspect_run(logical_run, run_start)
            logical_run = ""

    if logical_run:
        inspect_run(logical_run, run_start)
    if not user_seen:
        _add_iac_finding(
            line_issues,
            first_instruction_line or 1,
            "Dockerfile: no USER directive; the default user is root",
        )


def _compose_secret_assignment(text: str) -> bool:
    sensitive_name = re.compile(
        r"(?i)(?:PASS(?:WORD|WD)?|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY)"
    )
    assignment = re.compile(
        r"""["']?(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)["']?\s*[:=]\s*"""
        r"""(?P<value>\$\{[^}]+\}|"[^"]*"|'[^']*'|[^,\s}\]]+)"""
    )
    return any(
        sensitive_name.search(match.group("name"))
        and _is_hardcoded_iac_value(match.group("value"))
        for match in assignment.finditer(text)
    )


def _is_sensitive_host_path(path: str) -> bool:
    path = path.strip().strip("\"'")
    return (
        path == "/"
        or path == "/etc"
        or path.startswith("/etc/")
        or path == "/var/run/docker.sock"
    )


def _scan_docker_compose(lines: list[str], line_issues: dict[int, str]):
    volumes_indent: int | None = None
    environment_indent: int | None = None
    ports_indent: int | None = None
    port_entry_indent: int | None = None
    port_entry_wildcard = False
    port_entry_database_port = False

    for lineno, line in enumerate(lines, start=1):
        raw = line.split("#", 1)[0].rstrip()
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip())
        content = raw.strip()
        item = content[2:].strip() if content.startswith("- ") else content
        key_match = re.match(r"(?i)^([A-Za-z0-9_.-]+)\s*:\s*(.*)$", item)

        if volumes_indent is not None and indent <= volumes_indent:
            volumes_indent = None
        if environment_indent is not None and indent <= environment_indent:
            environment_indent = None
        if ports_indent is not None and indent <= ports_indent:
            ports_indent = None
            port_entry_indent = None
            port_entry_wildcard = False
            port_entry_database_port = False
        if key_match and key_match.group(1).lower() == "ports":
            ports_indent = indent
            port_entry_indent = None
            port_entry_wildcard = False
            port_entry_database_port = False
        elif ports_indent is not None and indent > ports_indent:
            if content.startswith("- ") and (
                port_entry_indent is None or indent == port_entry_indent
            ):
                port_entry_indent = indent
                port_entry_wildcard = False
                port_entry_database_port = False
            if key_match and port_entry_indent is not None:
                port_key = key_match.group(1).lower()
                port_value = key_match.group(2).strip().strip("\"'")
                if port_key == "host_ip" and port_value == "0.0.0.0":
                    port_entry_wildcard = True
                elif port_key == "published" and port_value in {
                    "5432", "3306", "27017", "6379"
                }:
                    port_entry_database_port = True
                if port_entry_wildcard and port_entry_database_port:
                    _add_iac_finding(
                        line_issues,
                        lineno,
                        "Docker Compose: database/cache port is exposed on all interfaces",
                    )

        if re.match(r"(?i)^privileged\s*:\s*['\"]?true\b", item):
            _add_iac_finding(line_issues, lineno, "Docker Compose: privileged: true")
        if re.match(r"(?i)^network_mode\s*:\s*['\"]?host\b", item):
            _add_iac_finding(line_issues, lineno, "Docker Compose: network_mode: host")

        if re.search(
            r"""(?ix)(?:^|["'\s-])0\.0\.0\.0:(?:\d+:)?"""
            r"""(?:5432|3306|27017|6379)(?:/tcp)?(?:$|["'\s])""",
            item,
        ):
            _add_iac_finding(
                line_issues,
                lineno,
                "Docker Compose: database/cache port is exposed on all interfaces",
            )
        if key_match and key_match.group(1).lower() == "volumes":
            volumes_indent = indent
        elif key_match and key_match.group(1).lower() == "environment":
            environment_indent = indent
            if key_match.group(2) and _compose_secret_assignment(key_match.group(2)):
                _add_iac_finding(
                    line_issues,
                    lineno,
                    "Docker Compose: hardcoded secret in environment",
                )

        in_volumes = volumes_indent is not None and indent > volumes_indent
        if in_volumes:
            if key_match and key_match.group(1).lower() in {"source", "device"}:
                volume_source = key_match.group(2).strip().strip("\"'")
            elif item.strip("\"'").startswith("/"):
                volume_source = item.strip("\"'").split(":", 1)[0].strip().strip("\"'")
            else:
                volume_source = ""
            if _is_sensitive_host_path(volume_source):
                _add_iac_finding(
                    line_issues,
                    lineno,
                    "Docker Compose: sensitive host directory or Docker socket is mounted",
                )

        in_environment = environment_indent is not None and indent > environment_indent
        if in_environment and _compose_secret_assignment(item):
            _add_iac_finding(
                line_issues,
                lineno,
                "Docker Compose: hardcoded secret in environment",
            )
