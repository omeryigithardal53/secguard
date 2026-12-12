"""PHP and C cross-file taint analysis."""

import re
from pathlib import Path

from secguard.analyzers.js_taint import _tree_sitter_parser

C_EXTENSIONS = {".c", ".h", ".cpp", ".cc", ".hpp"}


def _is_safe_php_shell_expression(expression: str) -> bool:
    """Return whether an expression contains only string literals and shell escaping."""
    sanitizers = re.compile(
        r"(?<![\w$])\\?(?:escapeshellarg|escapeshellcmd)\s*\(",
        re.IGNORECASE,
    )
    index = 0
    has_sanitizer = False

    def quoted_end(start: int) -> int | None:
        quote = expression[start]
        cursor = start + 1
        while cursor < len(expression):
            char = expression[cursor]
            if char == "\\":
                cursor += 2
                continue
            if char == quote:
                return cursor + 1
            if quote == '"' and char == "$":
                return None
            cursor += 1
        return None

    def call_end(open_paren: int) -> int | None:
        depth = 1
        cursor = open_paren + 1
        quote = None
        while cursor < len(expression):
            char = expression[cursor]
            if quote:
                if char == "\\":
                    cursor += 2
                    continue
                if char == quote:
                    quote = None
            elif char in {"'", '"'}:
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    return cursor + 1
            cursor += 1
        return None

    while True:
        while index < len(expression) and expression[index].isspace():
            index += 1
        if index >= len(expression):
            return has_sanitizer
        if expression[index] in {"'", '"'}:
            end = quoted_end(index)
            if end is None:
                return False
            index = end
        else:
            match = sanitizers.match(expression, index)
            if not match:
                return False
            open_paren = expression.find("(", match.start(), match.end())
            end = call_end(open_paren)
            if end is None or not expression[open_paren + 1:end - 1].strip():
                return False
            has_sanitizer = True
            index = end
        while index < len(expression) and expression[index].isspace():
            index += 1
        if index == len(expression):
            return has_sanitizer
        if expression[index] != ".":
            return False
        index += 1


def _php_sanitized_command_lines(content: str) -> set[int]:
    parser = _tree_sitter_parser(".php")
    if parser is None:
        return set()
    data = content.encode("utf-8", errors="ignore")
    root = parser.parse(data).root_node

    def nodes(node):
        pending = [node]
        while pending:
            current = pending.pop()
            yield current
            pending.extend(reversed(current.children))

    def text(node):
        return data[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")

    scopes: dict[tuple[int, int], list] = {}
    for operation in nodes(root):
        if operation.type not in {
            "assignment_expression",
            "function_call_expression",
            "member_call_expression",
            "call_expression",
        }:
            continue
        scope_node = root
        ancestor = operation.parent
        while ancestor is not None:
            if ancestor.type in {"function_definition", "method_declaration"}:
                scope_node = ancestor.child_by_field_name("body") or ancestor
                break
            ancestor = ancestor.parent
        scopes.setdefault(
            (scope_node.start_byte, scope_node.end_byte), []
        ).append(operation)

    safe_lines = set()
    for operations in scopes.values():
        escaped = set()
        for operation in sorted(operations, key=lambda node: node.start_byte):
            if operation.type == "assignment_expression":
                left = operation.child_by_field_name("left")
                right = operation.child_by_field_name("right")
                if left is None or right is None:
                    continue
                target = re.fullmatch(r"\s*\$([A-Za-z_]\w*)\s*", text(left))
                if target is None:
                    continue
                name = target.group(1)
                if _is_safe_php_shell_expression(text(right)):
                    escaped.add(name)
                else:
                    escaped.discard(name)
                continue

            callee = (
                operation.child_by_field_name("function")
                or operation.child_by_field_name("name")
            )
            if callee is None:
                continue
            name = text(callee).strip().rsplit("->", 1)[-1].rsplit("::", 1)[-1]
            if name.lower() not in {"shell_exec", "exec", "system", "passthru"}:
                continue
            arguments = operation.child_by_field_name("arguments")
            args = list(arguments.named_children) if arguments else []
            if not args:
                continue
            command = re.fullmatch(
                r"\s*\$([A-Za-z_]\w*)\s*", text(args[0])
            )
            if command and command.group(1) in escaped:
                safe_lines.add(operation.start_point[0] + 1)
    return safe_lines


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
    if not parsed or (
        len(parsed) == 1
        and next(iter(parsed.values()))["ext"] != ".php"
    ):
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
            if info["ext"] == ".php" and re.search(
                r"\b(?:__DIR__|dirname\s*\(\s*__FILE__\s*\))",
                match.group(0),
            ):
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
            if name in {
                "readfile", "file_get_contents", "fopen", "unlink",
            } and arg_index == 0:
                return "path"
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
            if kind == "xss":
                return bool(re.search(
                    r"\b(?:htmlspecialchars|htmlentities|strip_tags|"
                    r"esc_html|esc_attr|json_encode)\s*\(",
                    expression,
                ))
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
                    if origin is not None and not re.search(
                        r"\b(?:escapeshellarg|escapeshellcmd|intval|floatval|"
                        r"strtol|strtoul)\s*\(",
                        expression,
                    ):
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
                for output in body_nodes:
                    if output.type not in {"echo_statement", "print_intrinsic"}:
                        continue
                    expression = text(output, info)
                    if (
                        refs(expression, parameter)
                        and not sanitizer_applies(expression, "xss", ".php")
                    ):
                        summary["param_sinks"].setdefault(param_index, {
                            "kind": "xss",
                            "line": output.start_point[0] + 1,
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
        if (
            info["ext"] == ".php"
            and sink["kind"] == "command"
            and source_path == sink_path
        ):
            return
        source_rel = parsed[source_path]["relative"]
        sink_rel = info["relative"]
        issue_label = {
            "command": "Command Injection Risk",
            "sql": "SQL Injection Risk",
            "file": "Local File Inclusion Risk",
            "path": "PHP Path Traversal Risk",
            "xss": "Cross-Site Scripting (XSS) Risk",
            "format": "Format String Vulnerability",
            "buffer": "C Buffer Overflow Risk",
        }[sink["kind"]]
        flow_label = (
            f"Cross-File Data Flow: {source_rel} -> {sink_rel}"
            if source_rel != sink_rel
            else "Data Flow"
        )
        issue = f"{issue_label} ({flow_label})"
        context_label = (
            "Cross-file data flow"
            if source_rel != sink_rel
            else "Data flow"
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
                f"{context_label}:\nSource {source_rel}:{source_line}\n"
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
                    "call_expression", "echo_statement", "print_intrinsic",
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
                            r"\b(?:escapeshellarg|escapeshellcmd|intval|floatval|"
                            r"strtol|strtoul)\s*\(",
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
                if caller_info["ext"] == ".php" and operation.type in {
                    "echo_statement", "print_intrinsic",
                }:
                    expression = text(operation, caller_info)
                    if not sanitizer_applies(expression, "xss", ".php"):
                        origin = (
                            (caller_path, operation.start_point[0] + 1)
                            if source_match(expression, ".php")
                            else next(
                                (
                                    item["origin"]
                                    for name, item in tainted.items()
                                    if refs(expression, name)
                                ),
                                None,
                            )
                        )
                        if origin is not None:
                            add_finding(
                                origin[0], origin[1], caller_path,
                                operation.start_point[0] + 1, expression,
                                caller_path,
                                {
                                    "kind": "xss",
                                    "line": operation.start_point[0] + 1,
                                    "code": expression,
                                },
                            )
                    continue
                for index, argument in enumerate(arguments):
                    expression = text(argument, caller_info)
                    kind = sink_kind(callee, caller_info["ext"], index)
                    source = None
                    if kind and not sanitizer_applies(
                        expression, kind, caller_info["ext"]
                    ):
                        if source_match(expression, caller_info["ext"]):
                            source = (
                                caller_path,
                                argument.start_point[0] + 1,
                            )
                        else:
                            source = next(
                                (
                                    item["origin"]
                                    for name, item in tainted.items()
                                    if refs(expression, name)
                                    and not item.get("return")
                                ),
                                None,
                            )
                    if (
                        source is not None
                        and not guarded_by_allowlist(
                            scope, operation, expression, caller_info
                        )
                    ):
                        add_finding(
                            source[0],
                            source[1],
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


def _php_sanitized_command_sink_lines(
    sources: dict[Path, tuple[str, str]],
) -> set[tuple[str, int]]:
    """Find command sinks whose function parameters receive escaped arguments."""
    parser = _tree_sitter_parser(".php")
    if parser is None:
        return set()
    parsed = {}
    for path, (relative, content) in sources.items():
        if path.suffix.lower() != ".php":
            continue
        data = content.encode("utf-8", errors="ignore")
        parsed[path.resolve()] = {
            "relative": relative,
            "content": content,
            "bytes": data,
            "root": parser.parse(data).root_node,
        }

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

    def call_name(call, info):
        callee = call.child_by_field_name("function") or call.child_by_field_name("name")
        return text(callee, info).strip().rsplit("->", 1)[-1].rsplit("::", 1)[-1] if callee else ""

    def arguments(call):
        argument_node = call.child_by_field_name("arguments")
        return list(argument_node.named_children) if argument_node else []

    functions: dict[str, list[dict]] = {}
    scopes = []
    for info in parsed.values():
        scopes.append((info["root"], info))
        for node in nodes(info["root"]):
            if node.type != "function_definition":
                continue
            name_node = node.child_by_field_name("name")
            params_node = node.child_by_field_name("parameters")
            body = node.child_by_field_name("body")
            if name_node is None or params_node is None or body is None:
                continue
            params = [
                text(parameter.child_by_field_name("name"), info).lstrip("$")
                for parameter in params_node.named_children
                if parameter.child_by_field_name("name") is not None
            ]
            function = {
                "params": params,
                "sinks": {},
                "info": info,
            }
            for call in nodes(body):
                if call.type not in {
                    "function_call_expression", "member_call_expression",
                    "call_expression",
                }:
                    continue
                if call_name(call, info) not in {
                    "shell_exec", "exec", "system", "passthru",
                }:
                    continue
                for index, argument in enumerate(arguments(call)):
                    expression = text(argument, info)
                    for parameter_index, parameter in enumerate(params):
                        if re.search(
                            rf"(?<![\w$])\$?{re.escape(parameter)}(?![\w$])",
                            expression,
                        ):
                            function["sinks"].setdefault(parameter_index, []).append(
                                call.start_point[0] + 1
                            )
            functions.setdefault(text(name_node, info), []).append(function)
            scopes.append((body, info))

    safe_lines = set()
    sanitizers = re.compile(r"\b(?:escapeshellarg|escapeshellcmd)\s*\(", re.I)
    for scope, info in scopes:
        escaped = set()
        scope_nodes = list(nodes(scope))
        for operation in sorted(scope_nodes, key=lambda node: node.start_byte):
            if operation.type in {"assignment_expression", "init_declarator"}:
                left = operation.child_by_field_name("left") or operation.child_by_field_name("declarator")
                right = operation.child_by_field_name("right") or operation.child_by_field_name("value")
                if left is None or right is None:
                    continue
                target_match = re.search(r"\$?([A-Za-z_]\w*)", text(left, info))
                if not target_match:
                    continue
                target = target_match.group(1)
                if _is_safe_php_shell_expression(text(right, info)):
                    escaped.add(target)
                else:
                    escaped.discard(target)
                continue

            if operation.type not in {
                "function_call_expression", "member_call_expression",
                "call_expression",
            }:
                continue
            callee = call_name(operation, info)
            args = arguments(operation)
            for function in functions.get(callee, ()):
                for parameter_index, sink_lines in function["sinks"].items():
                    if parameter_index >= len(args):
                        continue
                    expression = text(args[parameter_index], info)
                    refs = re.findall(r"\$([A-Za-z_]\w*)", expression)
                    safely_escaped = bool(sanitizers.search(expression)) or (
                        refs and all(name in escaped for name in refs)
                    )
                    if safely_escaped:
                        target_info = function["info"]
                        relative = target_info["relative"]
                        safe_lines.update(
                            (relative, lineno) for lineno in sink_lines
                        )
    return safe_lines

