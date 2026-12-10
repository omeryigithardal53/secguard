"""PHP and C cross-file taint analysis."""

import re
from pathlib import Path

from secguard.analyzers.js_taint import _tree_sitter_parser

C_EXTENSIONS = {".c", ".h", ".cpp", ".cc", ".hpp"}


def _cross_file_php_c_taint_findings(
    root: Path,
    sources: dict[Path, tuple[str, str]],
) -> list[dict]:
    """Track PHP include and C header-linked taint across project functions."""
    parsed = {}
    for path, (relative_path, content) in sources.items():
        ext = path.suffix.lower()
        if ext != ".php" and ext not in C_EXTENSIONS:
            continue
        parser = _tree_sitter_parser(ext)
        if parser is None:
            continue
        content_bytes = content.encode("utf-8", errors="ignore")
        parsed[path.resolve()] = {
            "path": path.resolve(),
            "relative": relative_path,
            "content": content,
            "bytes": content_bytes,
            "root": parser.parse(content_bytes).root_node,
            "ext": ext,
        }
    if len(parsed) < 2:
        return []

    def nodes(node):
        pending = [node]
        while pending:
            current = pending.pop()
            yield current
            pending.extend(reversed(current.children))

    def text(node, info):
        return info["bytes"][node.start_byte:node.end_byte].decode(
            "utf-8", errors="ignore"
        )

    def identifiers(node, info):
        return [
            text(candidate, info)
            for candidate in nodes(node)
            if candidate.type == "identifier"
        ]

    def c_decl_name(node, info):
        if node is None:
            return ""
        if node.type in {"identifier", "name"}:
            return text(node, info).lstrip("$")
        declarator = node.child_by_field_name("declarator")
        if declarator is not None:
            return c_decl_name(declarator, info)
        return next(iter(identifiers(node, info)), "")

    def variable_name(node, info):
        if node is None:
            return ""
        value = text(node, info).strip()
        match = re.search(r"\$?[A-Za-z_]\w*", value)
        return match.group(0).lstrip("$") if match else ""

    def function_parameters(function, info):
        if info["ext"] == ".php":
            parameter_node = function.child_by_field_name("parameters")
            return [
                variable_name(parameter.child_by_field_name("name"), info)
                for parameter in (parameter_node.named_children if parameter_node else [])
                if parameter.child_by_field_name("name") is not None
            ]
        declarator = function.child_by_field_name("declarator")
        parameter_node = next(
            (
                node for node in nodes(declarator)
                if node.type == "parameter_list"
            ),
            None,
        ) if declarator is not None else None
        return [
            c_decl_name(parameter.child_by_field_name("declarator"), info)
            for parameter in (
                parameter_node.named_children if parameter_node else []
            )
            if parameter.type == "parameter_declaration"
        ]

    def function_name(function, info):
        if info["ext"] == ".php":
            name_node = function.child_by_field_name("name")
            return text(name_node, info).strip() if name_node else ""
        return c_decl_name(function.child_by_field_name("declarator"), info)

    functions = {}
    function_locations = {}
    for path, info in parsed.items():
        file_functions = {}
        for candidate in nodes(info["root"]):
            expected_type = (
                "function_definition" if info["ext"] in C_EXTENSIONS
                else "function_definition"
            )
            if candidate.type != expected_type:
                continue
            name = function_name(candidate, info)
            body = candidate.child_by_field_name("body")
            if not name or body is None:
                continue
            function = {
                "name": name,
                "params": function_parameters(candidate, info),
                "body": body,
                "info": info,
                "line": candidate.start_point[0] + 1,
            }
            file_functions[name] = function
            function_locations[(path, name)] = function
        functions[path] = file_functions

    php_includes: dict[Path, set[Path]] = {}
    c_includes: dict[Path, set[Path]] = {}
    c_header_declarations: dict[Path, set[str]] = {}
    for path, info in parsed.items():
        included = set()
        include_pattern = (
            r"\b(?:include|include_once|require|require_once)\b[^;\n]*"
            if info["ext"] == ".php"
            else r"^\s*#\s*include\s*\"([^\"]+)\""
        )
        for match in re.finditer(include_pattern, info["content"], re.MULTILINE):
            include_name = (
                re.search(r"""['"]([^'"]+)['"]""", match.group(0)).group(1)
                if info["ext"] == ".php"
                and re.search(r"""['"]([^'"]+)['"]""", match.group(0))
                else match.group(1) if info["ext"] != ".php"
                else None
            )
            if not include_name:
                continue
            if info["ext"] == ".php" and "__DIR__" in match.group(0):
                include_name = include_name.lstrip("/")
            candidate = (path.parent / include_name).resolve()
            if candidate in parsed and candidate != path:
                included.add(candidate)
        if info["ext"] == ".php":
            php_includes[path] = included
        elif info["ext"] in C_EXTENSIONS:
            c_includes[path] = included
            if info["ext"] in {".h", ".hpp"}:
                for candidate in nodes(info["root"]):
                    if candidate.type == "declaration":
                        declarator = candidate.child_by_field_name("declarator")
                        for item in nodes(declarator) if declarator else ():
                            if item.type == "function_declarator":
                                name = c_decl_name(
                                    item.child_by_field_name("declarator"), info
                                )
                                if name:
                                    c_header_declarations.setdefault(path, set()).add(name)

    def visible_functions(caller_path: Path) -> dict[str, tuple[Path, dict]]:
        visible = {}
        if parsed[caller_path]["ext"] == ".php":
            pending = [caller_path]
            visited = set()
            while pending:
                current = pending.pop()
                if current in visited:
                    continue
                visited.add(current)
                for name, function in functions.get(current, {}).items():
                    visible[name] = (current, function)
                pending.extend(php_includes.get(current, ()))
            return visible

        headers = {
            target for target in c_includes.get(caller_path, ())
            if parsed[target]["ext"] in {".h", ".hpp"}
        }
        for name, function in functions.get(caller_path, {}).items():
            visible[name] = (caller_path, function)
        for header in headers:
            declared = c_header_declarations.get(header, set())
            for implementation, included_headers in c_includes.items():
                if header not in included_headers:
                    continue
                for name, function in functions.get(implementation, {}).items():
                    if name in declared:
                        visible[name] = (implementation, function)
        return visible

    source_patterns = {
        ".php": re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)\b", re.IGNORECASE),
        "c": re.compile(
            r"\bargv\s*\[\s*\d+\s*\]|\bgetenv\s*\(|"
            r"\b(?:fgets|gets|scanf|fscanf)\s*\("
        ),
    }

    def source_match(expression: str, ext: str):
        return source_patterns[".php" if ext == ".php" else "c"].search(expression)

    def refs(expression: str, name: str) -> bool:
        return bool(re.search(rf"(?<![\w$])\$?{re.escape(name)}(?![\w$])", expression))

    def sink_kind(callee: str, ext: str, arg_index: int) -> str | None:
        name = callee.strip().rsplit("->", 1)[-1].rsplit("::", 1)[-1]
        name = name.rsplit(".", 1)[-1].strip()
        if ext == ".php":
            if name in {"system", "exec", "shell_exec", "passthru", "popen", "proc_open", "pcntl_exec"}:
                return "command"
            if name in {"query", "mysqli_query", "mysql_query"}:
                return "sql"
            if name in {"include", "include_once", "require", "require_once"}:
                return "file"
        else:
            if name in {"system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execvpe"}:
                return "command"
            if name in {"printf", "vprintf", "fprintf", "vfprintf", "sprintf", "snprintf", "vsprintf", "vsnprintf"}:
                format_index = 0 if name in {"printf", "vprintf"} else 1
                if arg_index == format_index:
                    return "format"
            if name in {"strcpy", "strcat", "sprintf", "vsprintf"}:
                return "buffer"
        return None

    def sanitizer_applies(expression: str, kind: str, ext: str) -> bool:
        if ext == ".php":
            if kind == "command":
                return bool(re.search(r"\b(?:escapeshellarg|escapeshellcmd)\s*\(", expression))
            if kind == "sql":
                return bool(re.search(r"\b(?:intval|int|floatval)\s*\(", expression))
            if kind == "file":
                return bool(re.search(r"\b(?:basename|realpath)\s*\(", expression))
        if kind == "command":
            return bool(re.search(r"\b(?:strtol|strtoul|strtoull)\s*\(", expression))
        return False

    def guarded_by_allowlist(scope, call, expression: str, info) -> bool:
        if info["ext"] not in C_EXTENSIONS:
            return False
        prefix = info["bytes"][scope.start_byte:call.start_byte].decode(
            "utf-8", errors="ignore"
        )
        for variable in re.findall(r"\b[A-Za-z_]\w*\b", expression):
            guard = re.search(
                rf"\bif\s*\([^)]*\b(?:is_allowed|is_valid|is_safe|"
                rf"is_whitelisted|allowed_command|valid_command)\s*"
                rf"\([^)]*\b{re.escape(variable)}\b[^)]*\)[^)]*\)"
                rf"\s*(?:\{{\s*)?(?:return|exit|abort)\b",
                prefix,
                re.IGNORECASE | re.DOTALL,
            )
            if guard:
                return True
        return False

    def argument_nodes(call):
        arguments = call.child_by_field_name("arguments")
        return list(arguments.named_children) if arguments is not None else []

    def call_name(call, info):
        callee = call.child_by_field_name("function") or call.child_by_field_name("name")
        return text(callee, info).strip() if callee is not None else ""

    summaries = {}
    for key, function in function_locations.items():
        info = function["info"]
        body = function["body"]
        body_nodes = list(nodes(body))
        assignments = [
            node for node in body_nodes
            if node.type in {"assignment_expression", "init_declarator"}
        ]
        returns = [node for node in body_nodes if node.type == "return_statement"]
        summary = {"param_sinks": {}, "return_params": set(), "source_return": None}
        for param_index, parameter in enumerate(function["params"]):
            tainted = {parameter: ("param", param_index, function["line"])}
            for assignment in sorted(assignments, key=lambda node: node.start_byte):
                left = assignment.child_by_field_name("left") or assignment.child_by_field_name("declarator")
                right = assignment.child_by_field_name("right") or assignment.child_by_field_name("value")
                if left is None or right is None:
                    continue
                target = variable_name(left, info)
                expression = text(right, info)
                if not target:
                    continue
                if source_match(expression, info["ext"]) and not sanitizer_applies(expression, "command", info["ext"]):
                    tainted[target] = ("source", key[0], right.start_point[0] + 1)
                else:
                    origin = next((value for name, value in tainted.items() if refs(expression, name)), None)
                    if origin is not None and not re.search(r"\b(?:escapeshellarg|intval|strtol|strtoul)\s*\(", expression):
                        tainted[target] = origin
                    else:
                        tainted.pop(target, None)
            for returned in returns:
                expression = text(returned, info)
                if any(refs(expression, name) for name in tainted):
                    summary["return_params"].add(param_index)
            for call in body_nodes:
                if call.type not in {
                    "function_call_expression", "member_call_expression",
                    "call_expression",
                }:
                    continue
                callee = call_name(call, info)
                for index, argument in enumerate(argument_nodes(call)):
                    expression = text(argument, info)
                    if sanitizer_applies(expression, sink_kind(callee, info["ext"], index) or "", info["ext"]):
                        continue
                    origin = next((value for name, value in tainted.items() if refs(expression, name)), None)
                    if origin is None:
                        continue
                    kind = sink_kind(callee, info["ext"], index)
                    if kind:
                        summary["param_sinks"].setdefault(param_index, {
                            "kind": kind,
                            "line": call.start_point[0] + 1,
                            "code": text(call, info),
                        })
            if info["ext"] == ".php":
                for include in body_nodes:
                    if include.type not in {
                        "include_expression", "include_once_expression",
                        "require_expression", "require_once_expression",
                    }:
                        continue
                    expression = text(include, info)
                    if any(refs(expression, name) for name in tainted):
                        summary["param_sinks"].setdefault(param_index, {
                            "kind": "file",
                            "line": include.start_point[0] + 1,
                            "code": expression,
                        })
            for returned in returns:
                expression = text(returned, info)
                if source_match(expression, info["ext"]):
                    summary["source_return"] = returned.start_point[0] + 1
                    break
        # A helper can return a source without taking a tainted parameter.
        if summary["source_return"] is None:
            for returned in returns:
                expression = text(returned, info)
                if source_match(expression, info["ext"]):
                    summary["source_return"] = returned.start_point[0] + 1
                    break
        summaries[key] = summary

    results = []
    emitted = set()

    def add_finding(source_path, source_line, call_path, call_line, call_code, sink_path, sink):
        info = parsed[sink_path]
        source_rel = parsed[source_path]["relative"]
        sink_rel = info["relative"]
        issue_label = {
            "command": "Command Injection Risk",
            "sql": "SQL Injection Risk",
            "file": "Local File Inclusion Risk",
            "format": "Format String Vulnerability",
            "buffer": "C Buffer Overflow Risk",
        }[sink["kind"]]
        issue = (
            f"{issue_label} (Cross-File Data Flow: "
            f"{source_rel} -> {sink_rel})"
        )
        key = (sink_rel, sink["line"], issue)
        if key in emitted:
            return
        emitted.add(key)

        def step(path, line, message, code=None):
            file_info = parsed[path]
            lines = file_info["content"].splitlines()
            source_code = (
                lines[line - 1].strip()[:500]
                if code is None and 0 < line <= len(lines)
                else (code or "")[:500]
            )
            return {
                "file": file_info["relative"],
                "line": line,
                "message": message,
                "code": source_code,
            }

        flow = [
            step(source_path, source_line, "Untrusted data enters the program."),
            step(
                call_path,
                call_line,
                "Untrusted data is passed to a project function.",
                call_code,
            ),
            step(
                sink_path,
                sink["line"],
                "Untrusted data reaches a security-sensitive sink.",
                sink["code"],
            ),
        ]
        call_chain = " -> ".join((
            f"{source_rel}:{source_line}",
            f"{parsed[call_path]['relative']}:{call_line} ({call_code[:120]})",
            f"{sink_rel}:{sink['line']} ({sink['code'][:120]})",
        ))
        results.append({
            "file": sink_rel,
            "abs_path": str(info["path"]),
            "line": sink["line"],
            "is_binary": False,
            "issue": issue,
            "code": sink["code"][:500],
            "context": (
                f"Cross-file data flow:\nSource {source_rel}:{source_line}\n"
                f"Call {parsed[call_path]['relative']}:{call_line}: {call_code}\n"
                f"Sink {sink_rel}:{sink['line']}: {sink['code']}"
            ),
            "code_flow": flow,
            "call_chain": call_chain,
            "encoding": "utf-8",
        })

    for caller_path, caller_info in parsed.items():
        visible = visible_functions(caller_path)
        caller_scopes = [
            (function["body"], function)
            for function in functions.get(caller_path, {}).values()
        ]
        if caller_scopes:
            scopes = caller_scopes
        else:
            scopes = [(caller_info["root"], None)]
        for scope, caller_function in scopes:
            tainted = {}
            scope_nodes = list(nodes(scope))
            operations = [
                node for node in scope_nodes
                if node.type in {
                    "assignment_expression", "init_declarator",
                    "function_call_expression", "member_call_expression",
                    "call_expression",
                }
            ]
            for operation in sorted(operations, key=lambda node: node.start_byte):
                if operation.type in {"assignment_expression", "init_declarator"}:
                    left = operation.child_by_field_name("left") or operation.child_by_field_name("declarator")
                    right = operation.child_by_field_name("right") or operation.child_by_field_name("value")
                    if left is None or right is None:
                        continue
                    target = variable_name(left, caller_info)
                    expression = text(right, caller_info)
                    if not target:
                        continue
                    direct_source = source_match(expression, caller_info["ext"])
                    returned_helper = next(
                        (
                            (callee_path, summary, call)
                            for call in scope_nodes
                            if call.type in {
                                "function_call_expression",
                                "member_call_expression",
                                "call_expression",
                            }
                            and right.start_byte <= call.start_byte
                            and call.end_byte <= right.end_byte
                            for callee_path, summary in (
                                (
                                    visible[call_name(call, caller_info)][0],
                                    summaries[(visible[call_name(call, caller_info)][0], call_name(call, caller_info))],
                                )
                                if call_name(call, caller_info) in visible
                                and (visible[call_name(call, caller_info)][0], call_name(call, caller_info)) in summaries
                                else (None, None)
                            ,)
                            if summary and summary["source_return"] is not None
                        ),
                        None,
                    )
                    origin = None
                    if direct_source:
                        origin = (caller_path, right.start_point[0] + 1)
                    elif returned_helper:
                        callee_path, summary, returned_call = returned_helper
                        origin = (callee_path, summary["source_return"])
                        tainted[target] = {
                            "origin": origin,
                            "return": (
                                callee_path,
                                summary["source_return"],
                                returned_call.start_point[0] + 1,
                                text(returned_call, caller_info),
                                call_name(returned_call, caller_info),
                            ),
                        }
                        continue
                    if origin is None:
                        origin = next(
                            (
                                item["origin"] for name, item in tainted.items()
                                if refs(expression, name)
                            ),
                            None,
                        )
                    if origin is not None and not re.search(
                        r"\b(?:escapeshellarg|escapeshellcmd|intval|strtol|strtoul)\s*\(",
                        expression,
                    ):
                        tainted[target] = {"origin": origin}
                    else:
                        tainted.pop(target, None)
                    continue

                callee = call_name(operation, caller_info)
                arguments = argument_nodes(operation)
                # Input APIs that fill a C buffer make their destination tainted.
                if caller_info["ext"] in C_EXTENSIONS and callee in {"fgets", "gets", "scanf", "fscanf"}:
                    input_index = {
                        "fgets": 0, "gets": 0, "scanf": 1, "fscanf": 2,
                    }[callee]
                    target = (
                        variable_name(arguments[input_index], caller_info)
                        if input_index < len(arguments)
                        else ""
                    )
                    if target:
                        tainted[target] = {
                            "origin": (caller_path, operation.start_point[0] + 1)
                        }
                for index, argument in enumerate(arguments):
                    expression = text(argument, caller_info)
                    kind = sink_kind(callee, caller_info["ext"], index)
                    if (
                        kind
                        and source_match(expression, caller_info["ext"])
                        and not sanitizer_applies(expression, kind, caller_info["ext"])
                        and not guarded_by_allowlist(
                            scope, operation, expression, caller_info
                        )
                    ):
                        add_finding(
                            caller_path,
                            argument.start_point[0] + 1,
                            caller_path,
                            operation.start_point[0] + 1,
                            text(operation, caller_info),
                            caller_path,
                            {"kind": kind, "line": operation.start_point[0] + 1, "code": text(operation, caller_info)},
                        )
                    if kind:
                        continue
                    resolved = visible.get(callee)
                    if resolved is None:
                        continue
                    target_path, target_function = resolved
                    target_summary = summaries.get((target_path, callee))
                    if not target_summary:
                        continue
                    if target_path == caller_path:
                        continue
                    # Interprocedural parameter-to-sink and source-return summaries.
                    for parameter_index, sink in target_summary["param_sinks"].items():
                        if parameter_index >= len(arguments):
                            continue
                        argument = arguments[parameter_index]
                        argument_text = text(argument, caller_info)
                        if sanitizer_applies(argument_text, sink["kind"], caller_info["ext"]):
                            continue
                        if guarded_by_allowlist(
                            scope, operation, argument_text, caller_info
                        ):
                            continue
                        source = (
                            (caller_path, argument.start_point[0] + 1)
                            if source_match(argument_text, caller_info["ext"])
                            else next(
                                (
                                    item["origin"] for name, item in tainted.items()
                                    if refs(argument_text, name)
                                ),
                                None,
                            )
                        )
                        if source is not None:
                            add_finding(
                                source[0], source[1], caller_path,
                                operation.start_point[0] + 1,
                                text(operation, caller_info), target_path, sink,
                            )
                # A tainted value returned by an imported function reaches a direct sink.
                if sink_kind(callee, caller_info["ext"], 0) is not None:
                    kind = sink_kind(callee, caller_info["ext"], 0)
                    for argument in arguments:
                        expression = text(argument, caller_info)
                        if sanitizer_applies(expression, kind, caller_info["ext"]):
                            continue
                        returned = next(
                            (
                                item for item in tainted.values()
                                if item.get("return") and refs(expression, next(
                                    (name for name, value in tainted.items() if value is item), ""
                                ))
                            ),
                            None,
                        )
                        if returned:
                            source_path, source_line = returned["origin"]
                            callee_path, return_line, call_line, call_code, helper_name = returned["return"]
                            sink = {
                                "kind": kind,
                                "line": operation.start_point[0] + 1,
                                "code": text(operation, caller_info),
                            }
                            add_finding(
                                source_path, source_line, caller_path,
                                call_line, call_code, caller_path, sink,
                            )

            # Dynamic PHP include/require expressions are file-access sinks.
            if caller_info["ext"] == ".php":
                for include in scope_nodes:
                    if include.type not in {
                        "include_expression", "include_once_expression",
                        "require_expression", "require_once_expression",
                    }:
                        continue
                    expression = text(include, caller_info)
                    source = (
                        (caller_path, include.start_point[0] + 1)
                        if source_match(expression, caller_info["ext"])
                        else next(
                            (
                                item["origin"]
                                for name, item in tainted.items()
                                if refs(expression, name)
                            ),
                            None,
                        )
                    )
                    if source and not sanitizer_applies(expression, "file", ".php"):
                        sink = {
                            "kind": "file",
                            "line": include.start_point[0] + 1,
                            "code": expression,
                        }
                        add_finding(
                            source[0], source[1], caller_path,
                            include.start_point[0] + 1, expression,
                            caller_path, sink,
                        )
    return results

