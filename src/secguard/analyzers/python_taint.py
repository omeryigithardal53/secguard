"""Python AST taint and framework route analysis helpers."""

import ast
import math
import re
import string
from collections import Counter
from pathlib import Path

SQL_KEYWORDS = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\b", re.IGNORECASE)


SENSITIVE_LOG_NAME = re.compile(r"(?i)(?:pass(?:word|wd)?|pwd|secret|token|credential|api[_-]?key)")


_STATIC_UNKNOWN = object()


def _is_static_quoted_command_expression(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, ast.Call):
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
            and isinstance(node.func.value, ast.Constant)
            and isinstance(node.func.value.value, str)
            and all(_is_static_quoted_command_expression(arg) for arg in node.args)
            and all(
                keyword.arg is not None
                and _is_static_quoted_command_expression(keyword.value)
                for keyword in node.keywords
            )
        ):
            try:
                auto_index = 0
                for _, field_name, format_spec, conversion in string.Formatter().parse(
                    node.func.value.value
                ):
                    if field_name is None:
                        continue
                    if (
                        format_spec
                        or conversion is not None
                        or not (
                            field_name == ""
                            or re.fullmatch(r"\d+|[A-Za-z_]\w*", field_name)
                        )
                    ):
                        return False
                    if field_name.isdigit():
                        index = int(field_name)
                        if index >= len(node.args):
                            return False
                        value = node.args[index]
                    elif field_name:
                        value = next(
                            (
                                keyword.value
                                for keyword in node.keywords
                                if keyword.arg == field_name
                            ),
                            None,
                        )
                        if value is None:
                            return False
                    else:
                        if auto_index >= len(node.args):
                            return False
                        value = node.args[auto_index]
                        auto_index += 1
                    if not _is_static_quoted_command_expression(value):
                        return False
            except ValueError:
                return False
            return True
        if (
            _resolve_ast_name(node.func) == "shlex.quote"
            and len(node.args) == 1
            and not node.keywords
        ):
            return True
        return False
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return (
            _is_static_quoted_command_expression(node.left)
            and _is_static_quoted_command_expression(node.right)
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        if not (
            isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)
        ):
            return False
        values = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        if not all(_is_static_quoted_command_expression(value) for value in values):
            return False
        placeholders = 0
        index = 0
        template = node.left.value
        while index < len(template):
            if template[index] != "%":
                index += 1
                continue
            if index + 1 >= len(template) or template[index + 1] not in {"%", "s"}:
                return False
            if template[index + 1] == "s":
                placeholders += 1
            index += 2
        return placeholders == len(values)
    if isinstance(node, ast.JoinedStr):
        return all(
            isinstance(part, ast.Constant) and isinstance(part.value, str)
            or isinstance(part, ast.FormattedValue)
            and part.conversion == -1
            and part.format_spec is None
            and _is_static_quoted_command_expression(part.value)
            for part in node.values
        )
    return False


def _scope_written_names(
    scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef,
) -> Counter[str]:
    writes: Counter[str] = Counter()
    pending = list(scope.body)
    while pending:
        node = pending.pop()
        if isinstance(
            node,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda),
        ):
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            writes[node.id] += 1
        pending.extend(ast.iter_child_nodes(node))

    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        writes.update(
            argument.arg
            for argument in [
                *scope.args.posonlyargs,
                *scope.args.args,
                *scope.args.kwonlyargs,
            ]
        )
    return writes


def _immutable_string_names(
    scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef,
) -> set[str]:
    writes = _scope_written_names(scope)
    literal_assignments: set[str] = set()
    pending = list(scope.body)
    while pending:
        node = pending.pop()
        if isinstance(
            node,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda),
        ):
            continue
        if (
            isinstance(node, (ast.Assign, ast.AnnAssign))
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                literal_assignments.update(_ast_assigned_names(target))
        pending.extend(ast.iter_child_nodes(node))
    return {
        name for name in literal_assignments
        if writes[name] == 1
    }


def _resolve_ast_name(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except (AttributeError, ValueError):
        return ""


SECRET_NAME = (
    r"(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|jwt[_-]?secret|auth[_-]?token|"
    r"access[_-]?token|access[_-]?key|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|"
    r"aws[_-]?access[_-]?key[_-]?id|aws[_-]?key|db[_-]?pass(?:word)?|password|passwd|pwd|secret|token)"
)


SECRET_SUFFIX_IGNORE = {
    "name", "ref", "file", "path", "length", "len", "size", "type", "field", "policy",
    "enabled", "required", "prompt", "label", "hint", "placeholder", "id", "env", "var",
    "url", "min", "max", "expiry", "expires", "ttl", "header", "param", "file_path",
}


PLACEHOLDER_VALUE = re.compile(
    r"(?i)^(?:\$\{|\$\(|\{\{|<|%\(|%s|os\.environ|os\.getenv|getenv|process\.env|env\[|env\(|"
    r"config\[|settings\.|\*{3,}|x{4,}$|\.{3}|none$|null$|true$|false$|yes$|no$|required$|"
    r"string$|prompt$|ollama$|!vault|!secret)"
)
PLACEHOLDER_WORD = re.compile(r"[a-z0-9]+")


def _shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    for char in set(data):
        p_x = data.count(char) / length
        entropy -= p_x * math.log2(p_x)
    return entropy


def _is_placeholder(value: str) -> bool:
    cleaned = value.strip().strip("\"'`")
    if PLACEHOLDER_VALUE.match(cleaned):
        return True
    placeholder_words = {
        "changeme", "dummy", "example", "mock", "placeholder", "sample",
        "test", "your",
    }
    words = {match.group(0) for match in PLACEHOLDER_WORD.finditer(cleaned.casefold())}
    return bool(words & placeholder_words)


class PythonSecurityASTVisitor(ast.NodeVisitor):
    """Analyze Python source using symbol tables and the abstract syntax tree (AST)."""

    def __init__(
        self,
        vulnerable_params: dict[str, dict[str, set[str]]] | None = None,
        function_parameters: dict[str, list[str]] | None = None,
        collect_summaries: bool = False,
        has_jwt_decode: bool = False,
        relative_path: str = "",
        source_text: str = "",
        return_taint_summaries: dict[str, set[str]] | None = None,
        return_taint_sources: dict[str, tuple[int, str]] | None = None,
        return_taint_lines: dict[str, int] | None = None,
        custom_sanitizers: set[str] | None = None,
    ):
        self.ast_findings: list[tuple[int, str]] = []
        self.aliases: dict[str, str] = {}
        self.vulnerable_params = vulnerable_params if vulnerable_params is not None else {}
        self.function_parameters = function_parameters if function_parameters is not None else {}
        self.return_taint_summaries = (
            return_taint_summaries if return_taint_summaries is not None else {}
        )
        self.return_taint_sources = (
            return_taint_sources if return_taint_sources is not None else {}
        )
        self.return_taint_lines = (
            return_taint_lines if return_taint_lines is not None else {}
        )
        self.custom_sanitizers = custom_sanitizers or set()
        self.collect_summaries = collect_summaries
        self.current_function: str | None = None
        self.current_parameters: set[str] = set()
        self.sql_vars: set[str] = set()
        self.dynamic_sql_vars: set[str] = set()
        self.sql_var_lines: dict[str, int] = {}
        self.sql_reported_lines: set[int] = set()
        self.path_vars: set[str] = set()
        self.tainted_paths: dict[str, int] = {}
        self.validated_paths: set[str] = set()
        self.reported_path_lines: set[int] = set()
        self.tainted_vars: dict[str, tuple[int, str]] = {}
        self.tainted_origins: dict[str, set[tuple[int, str]]] = {}
        self.sanitized_vars: set[str] = set()
        self.sanitized_sinks: dict[str, set[str]] = {}
        self.dynamic_url_vars: set[str] = set()
        self.template_vars: set[str] = set()
        self.static_values: dict[str, object] = {}
        self.module_static_values: dict[str, object] = {}
        self.immutable_string_names: set[str] = set()
        self.module_immutable_string_names: set[str] = set()
        self.module_session_clients: dict[str, str] = {}
        self.dict_tainted_values: dict[str, dict[object, set[tuple[int, str]]]] = {}
        self.module_dict_tainted_values: dict[
            str, dict[object, set[tuple[int, str]]]
        ] = {}
        self.session_clients: dict[str, str] = {}
        self.request_parameter_names: set[str] = set()
        self.validated_url_vars: set[str] = set()
        self.template_env_vars: set[str] = set()
        self.compiled_vars: set[str] = set()
        self.jwt_token_vars: set[str] = set()
        self.base64_decoded_jwt_vars: set[str] = set()
        self.shell_command_vectors: set[str] = set()
        self.has_jwt_decode = has_jwt_decode
        self.relative_path = relative_path
        self.source_text = source_text
        self.source_lines = source_text.splitlines()
        self.taint_flow_origins: dict[
            str, dict[tuple[int, str], list[dict]]
        ] = {}
        self.code_flows: dict[tuple[int, str], list[dict]] = {}

    def _flow_step(
        self,
        lineno: int,
        message: str,
        code: str | None = None,
    ) -> dict:
        line_code = (
            self.source_lines[lineno - 1].strip()
            if code is None and 0 < lineno <= len(self.source_lines)
            else code or ""
        )
        return {
            "file": self.relative_path,
            "line": lineno,
            "message": message,
            "code": line_code,
        }

    def _source_flow(self, taint: tuple[int, str]) -> list[dict]:
        description = (
            "Untrusted data enters through a function parameter."
            if taint[1].startswith("parametre ")
            else "Untrusted data enters the program."
        )
        return [self._flow_step(taint[0], description)]

    def _record_taint_flow(
        self,
        node: ast.AST | None,
        sink: str,
        issue: str,
        sink_line: int,
        finding_line: int | None = None,
    ) -> None:
        if node is None:
            return
        names = {
            item.id for item in ast.walk(node) if isinstance(item, ast.Name)
        }
        for taint in self._taint_infos(node, sink):
            flow = next(
                (
                    self.taint_flow_origins[name][taint]
                    for name in names
                    if taint in self.taint_flow_origins.get(name, {})
                ),
                self._source_flow(taint),
            )
            step = self._flow_step(
                sink_line,
                "Untrusted data reaches a security-sensitive sink.",
            )
            if not flow or (
                flow[-1]["message"] != step["message"]
                or flow[-1]["file"] != step["file"]
                or flow[-1]["line"] != step["line"]
                or flow[-1]["code"] != step["code"]
            ):
                flow = [*flow, step]
            self.code_flows[(finding_line or sink_line, issue)] = flow

    def _record_vulnerable_param(self, taint: tuple[int, str] | None, sink: str):
        if not self.collect_summaries or not taint or not self.current_function:
            return
        source = taint[1]
        for parameter in self.current_parameters:
            if source == f"parametre {parameter}":
                self.vulnerable_params.setdefault(self.current_function, {}).setdefault(
                    parameter, set()
                ).add(sink)

    def _taint_infos(
        self,
        node: ast.AST | None,
        sink: str | None = None,
    ) -> set[tuple[int, str]]:
        if node is None or self._is_sanitizer(node, sink):
            return set()
        if self._is_source(node):
            taint = self._taint_info(node, sink)
            return {taint} if taint else set()
        if isinstance(node, ast.Call):
            returned_taints = self._taints_from_return_call(node, sink)
            if returned_taints:
                return returned_taints
        if isinstance(node, ast.Name):
            if sink and sink in self.sanitized_sinks.get(node.id, set()):
                return set()
            if node.id in self.tainted_origins and node.id not in self.sanitized_vars:
                return self.tainted_origins[node.id]
            taint = self._taint_info(node, sink)
            return {taint} if taint else set()
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name):
            name = node.value.id
            key = self._constant_value(node.slice)
            values = self.dict_tainted_values.get(name, {})
            if key is not _STATIC_UNKNOWN and key in values:
                return set(values[key])
            if values:
                return {taint for taints in values.values() for taint in taints}
        return {
            taint
            for child in ast.iter_child_nodes(node)
            for taint in self._taint_infos(child, sink)
        }

    def _return_summary_name(self, func_name: str) -> str:
        for candidate in (func_name, func_name.rsplit(".", 1)[-1]):
            if candidate in self.return_taint_summaries or candidate in self.return_taint_sources:
                return candidate
        return ""

    def _taints_from_return_call(
        self,
        node: ast.Call,
        sink: str | None = None,
    ) -> set[tuple[int, str]]:
        callee = self._return_summary_name(self._resolve_name(node.func))
        if not callee:
            return set()
        taints: set[tuple[int, str]] = set()
        source = self.return_taint_sources.get(callee)
        if source:
            taints.add(source)
        parameters = self.function_parameters.get(
            callee,
            self.function_parameters.get(callee.rsplit(".", 1)[-1], []),
        )
        for parameter in self.return_taint_summaries.get(callee, set()):
            argument = next(
                (keyword.value for keyword in node.keywords if keyword.arg == parameter),
                None,
            )
            if argument is None and parameter in parameters:
                argument_index = parameters.index(parameter)
                if (
                    isinstance(node.func, ast.Attribute)
                    and parameters
                    and parameters[0] in {"self", "cls"}
                ):
                    argument_index -= 1
                if 0 <= argument_index < len(node.args):
                    argument = node.args[argument_index]
            taints.update(self._taint_infos(argument, sink))
        return taints

    def _return_flow_for_call(
        self,
        node: ast.Call,
        taint: tuple[int, str],
    ) -> list[dict] | None:
        callee = self._return_summary_name(self._resolve_name(node.func))
        if not callee:
            return None
        parameters = self.function_parameters.get(
            callee,
            self.function_parameters.get(callee.rsplit(".", 1)[-1], []),
        )
        flow = None
        for parameter in self.return_taint_summaries.get(callee, set()):
            argument = next(
                (keyword.value for keyword in node.keywords if keyword.arg == parameter),
                None,
            )
            if argument is None and parameter in parameters:
                argument_index = parameters.index(parameter)
                if (
                    isinstance(node.func, ast.Attribute)
                    and parameters
                    and parameters[0] in {"self", "cls"}
                ):
                    argument_index -= 1
                if 0 <= argument_index < len(node.args):
                    argument = node.args[argument_index]
            argument_names = {
                item.id for item in ast.walk(argument) if isinstance(item, ast.Name)
            } if argument is not None else set()
            flow = next(
                (
                    self.taint_flow_origins[name][taint]
                    for name in argument_names
                    if taint in self.taint_flow_origins.get(name, {})
                ),
                flow,
            )
            if flow:
                break
            if argument is not None and taint in self._taint_infos(argument):
                flow = self._source_flow(taint)
                break
        source = self.return_taint_sources.get(callee)
        if flow is None and source == taint:
            flow = self._source_flow(taint)
        if flow is None:
            return None
        return_line = self.return_taint_lines.get(callee, node.lineno)
        return [
            *flow,
            self._flow_step(
                return_line,
                f"Untrusted data is returned by '{callee}'.",
            ),
        ]

    def _record_vulnerable_params(self, node: ast.AST | None, sink: str):
        for taint in self._taint_infos(node, sink):
            self._record_vulnerable_param(taint, sink)

    def _summary_for_call(self, func_name: str) -> tuple[str, dict[str, set[str]]]:
        for candidate in (func_name, func_name.rsplit(".", 1)[-1]):
            summary = self.vulnerable_params.get(candidate)
            if summary:
                return candidate, summary
        return "", {}

    def _visit_summarized_call(self, node: ast.Call, func_name: str):
        callee_name, summary = self._summary_for_call(func_name)
        if not summary:
            return
        positional_parameters = self.function_parameters.get(
            callee_name,
            self.function_parameters.get(callee_name.rsplit(".", 1)[-1], []),
        )
        bound_offset = (
            1
            if isinstance(node.func, ast.Attribute)
            and positional_parameters
            and positional_parameters[0] in {"self", "cls"}
            else 0
        )
        for parameter, sinks in summary.items():
            tainted_argument = next(
                (
                    argument
                    for keyword in node.keywords
                    if keyword.arg == parameter
                    for argument in [keyword.value]
                ),
                None,
            )
            if tainted_argument is None and parameter in positional_parameters:
                argument_index = positional_parameters.index(parameter) - bound_offset
                if 0 <= argument_index < len(node.args):
                    tainted_argument = node.args[argument_index]
            for sink in sinks:
                taints = self._taint_infos(tainted_argument, sink)
                if not taints:
                    continue
                if self.collect_summaries:
                    for taint in taints:
                        self._record_vulnerable_param(taint, sink)
                else:
                    self._report_interprocedural_sink(
                        node,
                        sink,
                        callee_name,
                        tainted_argument,
                    )

    def _report_interprocedural_sink(
        self,
        node: ast.Call,
        sink: str,
        callee: str,
        tainted_argument: ast.AST | None,
    ):
        messages = {
            "sql": f"SQL Injection Risk (Interprocedural Taint Flow: {callee})",
            "orm": f"ORM Injection Risk (Interprocedural Taint Flow: {callee})",
            "command": f"Command Injection Risk (Interprocedural Taint Flow: {callee})",
            "path": f"Potential Path Traversal (Interprocedural Taint Flow: {callee})",
            "ssrf": f"Potential SSRF (Interprocedural Taint Flow: {callee})",
        }
        message = messages[sink]
        sink_location = self._summarized_sink_location(callee, sink)
        sink_line, sink_code = sink_location or (node.lineno, None)
        self._record_taint_flow(
            tainted_argument,
            sink,
            message,
            sink_line,
            finding_line=node.lineno,
        )
        flow = self.code_flows.get((node.lineno, message))
        if flow and sink_location:
            transfer_code = (
                ast.get_source_segment(self.source_text, node)
                or ast.unparse(node)
            )
            transfer = self._flow_step(
                node.lineno,
                f"Untrusted data is passed to '{callee}'.",
                transfer_code,
            )
            self.code_flows[(node.lineno, message)] = [
                *flow[:-1],
                transfer,
                {
                    **flow[-1],
                    "code": sink_code or flow[-1]["code"],
                },
            ]
        if sink == "sql":
            self._add_sql_finding(node.lineno, message)
        elif sink == "path":
            self._add_path_finding(node.lineno, message)
        else:
            self.ast_findings.append((node.lineno, message))

    def _summarized_sink_location(
        self,
        callee: str,
        sink: str,
    ) -> tuple[int, str] | None:
        if not self.source_text:
            return None
        try:
            tree = ast.parse(self.source_text)
        except (SyntaxError, ValueError, RecursionError):
            return None
        for function in (
            node for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == callee
        ):
            parameters = set(_function_parameters(function))
            for call in (
                node for node in ast.walk(function)
                if isinstance(node, ast.Call)
            ):
                try:
                    name = ast.unparse(call.func)
                    code = ast.get_source_segment(self.source_text, call) or ast.unparse(call)
                except (AttributeError, ValueError):
                    continue
                call_sink, arguments = _sink_arguments(call, name)
                if call_sink == sink and any(
                    _expression_names(argument) & parameters
                    for argument in arguments
                ):
                    return call.lineno, code
        return None

    def _sanitizer_sinks(self, node: ast.AST | None) -> set[str]:
        if not isinstance(node, ast.Call):
            return set()
        name = self._resolve_name(node.func)
        if name == "shlex.quote":
            return {"command"}
        if name in {
            "bleach.clean",
            "html.escape",
            "markupsafe.escape",
            "markupsafe.Markup",
        }:
            return {"xss"}
        if name.startswith("defusedxml.") and name.rsplit(".", 1)[-1] in {
            "fromstring", "parse", "iterparse", "parseString", "XMLParser",
        }:
            return {"xml"}
        return set()

    def _is_sanitized_expression(self, node: ast.AST, sink: str) -> bool:
        if self._is_sanitizer(node, sink):
            return True
        if sink == "command" and self._is_safe_quoted_command(node):
            return True
        return (
            isinstance(node, ast.Name)
            and sink in self.sanitized_sinks.get(node.id, set())
        )

    def _is_safe_quoted_command(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return "command" in self.sanitized_sinks.get(node.id, set())
        return _is_static_quoted_command_expression(node)

    def _is_jinja_template_factory(self, node: ast.AST) -> bool:
        return self._resolve_name(node) in {
            "Template", "jinja2.Template", "jinja2.environment.Template",
        }

    def _is_sanitizer(self, node: ast.AST | None, sink: str | None = None) -> bool:
        if not isinstance(node, ast.Call):
            return False
        universal_sanitizers = {
            "os.path.basename", "posixpath.basename",
            "int", "builtins.int", "float", "builtins.float", "uuid.UUID",
        }
        name = self._resolve_name(node.func)
        return (
            name in universal_sanitizers
            or name in self.custom_sanitizers
            or name.rsplit(".", 1)[-1] in self.custom_sanitizers
            or bool(
            sink and sink in self._sanitizer_sinks(node)
            )
        )

    def _is_external_handler(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        if node.name in {"handler", "async_handler"} or node.name.endswith(
            ("_handler", "_endpoint", "_route")
        ):
            return True
        route_decorators = {
            "route", "api_route", "get", "post", "put", "patch", "delete",
            "options", "head", "websocket",
        }
        for decorator in node.decorator_list:
            target = decorator.func if isinstance(decorator, ast.Call) else decorator
            if self._resolve_name(target).rsplit(".", 1)[-1].lower() in route_decorators:
                return True
        return False

    def _check_missing_authorization(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        parameters: list[ast.arg],
    ) -> None:
        identity_params = {
            argument.arg
            for argument in parameters
            if argument.arg.lower() == "id" or argument.arg.lower().endswith("_id")
        }
        if not identity_params:
            return

        try:
            function_text = ast.unparse(node)
        except (AttributeError, ValueError):
            return
        access_control = re.compile(
            r"\b(?:current_user|session|owner|role|permission|login_required|Depends)\b",
            re.IGNORECASE,
        )
        if access_control.search(function_text):
            return

        operation_methods = {
            "delete", "delete_one", "delete_many", "remove", "update",
            "update_one", "update_many", "find_one_and_update", "get",
            "filter", "filter_by", "fetchone", "fetchall", "execute", "query",
            "select", "find", "find_one",
        }
        for call in (item for item in ast.walk(node) if isinstance(item, ast.Call)):
            method = (
                call.func.attr.lower()
                if isinstance(call.func, ast.Attribute)
                else call.func.id.lower()
                if isinstance(call.func, ast.Name)
                else ""
            )
            operation_named = bool(re.search(
                r"\b(?:delete|remove|update|fetch|select|find|query)\b",
                node.name,
                re.IGNORECASE,
            ))
            if method not in operation_methods and not operation_named:
                continue
            uses_id = any(
                isinstance(child, ast.Name) and child.id in identity_params
                for argument in [*call.args, *(keyword.value for keyword in call.keywords)]
                for child in ast.walk(argument)
            )
            if uses_id or operation_named and re.search(
                r"\b(?:delete|remove|update)\b",
                node.name,
                re.IGNORECASE,
            ):
                self.ast_findings.append((
                    call.lineno,
                    "Potential Missing Authorization / IDOR Check",
                ))
                return

    def _is_source(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Call):
            func_name = self._resolve_name(node.func)
            if func_name in {"input", "builtins.input"}:
                return True
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in {"json", "form", "body"}
                and self._is_request_object(node.func.value)
            ):
                return True
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "get_json"
                and self._is_request_object(node.func.value)
            ):
                return True
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "get"
                and self._resolve_name(node.func.value) in {"os.environ", "environ"}
            ):
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr == "get":
                receiver = node.func.value
                if isinstance(receiver, ast.Attribute) and self._is_request_source(receiver):
                    return True
        if isinstance(node, ast.Attribute):
            resolved = self._resolve_name(node)
            if resolved == "sys.argv":
                return True
            request_fields = {
                "args", "form", "json", "values", "headers", "cookies",
                "GET", "POST", "body", "COOKIES", "META", "FILES",
                "data", "query_params",
            }
            if node.attr in request_fields and self._is_request_object(node.value):
                return True
        if isinstance(node, ast.Subscript):
            if self._resolve_name(node.value) == "sys.argv":
                return True
            return self._is_source(node.value)
        return False

    def _is_request_object(self, node: ast.AST) -> bool:
        return (
            self._resolve_name(node) in {"request", "flask.request"}
            or isinstance(node, ast.Name)
            and node.id in self.request_parameter_names
        )

    def _is_fastapi_parameter(
        self,
        argument: ast.arg,
        default: ast.AST | None = None,
    ) -> bool:
        markers = {"Query", "Body", "Header", "Cookie", "Form"}
        return any(
            isinstance(child, (ast.Name, ast.Attribute))
            and self._resolve_name(child).rsplit(".", 1)[-1] in markers
            or isinstance(child, ast.Call)
            and (
                isinstance(child.func, (ast.Name, ast.Attribute))
                and self._resolve_name(child.func).rsplit(".", 1)[-1] in markers
            )
            for value in (argument.annotation, default)
            if value is not None
            for child in ast.walk(value)
        )

    def _is_framework_injected_parameter(
        self,
        argument: ast.arg,
        default: ast.AST | None = None,
    ) -> bool:
        return _is_framework_injected_parameter(argument, default)

    def _is_framework_request_parameter(self, argument: ast.arg) -> bool:
        if argument.arg in {"request", "req"} and argument.annotation is None:
            return True
        return argument.annotation is not None and any(
            isinstance(child, ast.Name) and child.id in {"Request", "HttpRequest"}
            or isinstance(child, ast.Attribute) and child.attr in {"Request", "HttpRequest"}
            for child in ast.walk(argument.annotation)
        )

    def _is_request_source(self, node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Attribute)
            and node.attr in {
                "args", "form", "json", "values", "headers", "cookies",
                "GET", "POST", "body", "COOKIES", "META", "FILES",
                "data", "query_params",
            }
            and self._is_request_object(node.value)
        )

    def _taint_info(
        self,
        node: ast.AST | None,
        sink: str | None = None,
    ) -> tuple[int, str] | None:
        if node is None or self._is_sanitizer(node, sink):
            return None
        if self._is_source(node):
            if isinstance(node, ast.Call):
                source_name = self._resolve_name(node.func)
                if source_name in {"input", "builtins.input"}:
                    return (node.lineno, "input()")
                if isinstance(node.func, ast.Attribute) and node.func.attr == "get":
                    if self._resolve_name(node.func.value) in {"os.environ", "environ"}:
                        return (node.lineno, "os.environ.get()")
                    return (node.lineno, self._resolve_name(node.func.value))
            return (getattr(node, "lineno", 1), self._resolve_name(node))
        if isinstance(node, ast.Name):
            if sink and sink in self.sanitized_sinks.get(node.id, set()):
                return None
            if node.id in self.tainted_vars and node.id not in self.sanitized_vars:
                return self.tainted_vars[node.id]
            return None
        if isinstance(node, ast.Call):
            taints = self._taints_from_return_call(node, sink)
            return next(iter(taints)) if taints else None
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name):
            key = self._constant_value(node.slice)
            values = self.dict_tainted_values.get(node.value.id, {})
            taints = (
                values.get(key, set())
                if key is not _STATIC_UNKNOWN
                else {taint for entries in values.values() for taint in entries}
            )
            if taints:
                return next(iter(taints))
        for child in ast.iter_child_nodes(node):
            taint = self._taint_info(child, sink)
            if taint:
                return taint
        return None

    def _target_names(self, target: ast.AST) -> list[str]:
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, (ast.Tuple, ast.List)):
            return [name for elt in target.elts for name in self._target_names(elt)]
        return []

    def _http_client_package(self, value: ast.AST) -> str | None:
        resolved = self._resolve_name(value.func) if isinstance(value, ast.Call) else ""
        if resolved in {
            "requests.Session", "httpx.Client", "httpx.AsyncClient",
            "aiohttp.ClientSession", "Client", "AsyncClient", "ClientSession",
        }:
            if resolved == "requests.Session":
                return "requests"
            if resolved in {"aiohttp.ClientSession", "ClientSession"}:
                return "aiohttp"
            return "httpx"
        return None

    def _track_session_client(self, name: str, value: ast.AST):
        package = self._http_client_package(value)
        if package is not None:
            self.session_clients[name] = package
        elif isinstance(value, ast.Name) and value.id in self.session_clients:
            self.session_clients[name] = self.session_clients[value.id]
        elif (
            isinstance(value, ast.Attribute)
            and self._resolve_name(value) in self.session_clients
        ):
            self.session_clients[name] = self.session_clients[self._resolve_name(value)]
        else:
            self.session_clients.pop(name, None)

        if not self.current_function:
            if name in self.session_clients:
                self.module_session_clients[name] = self.session_clients[name]
            else:
                self.module_session_clients.pop(name, None)

    def _visit_http_client_context(self, node: ast.With | ast.AsyncWith):
        for item in node.items:
            if isinstance(item.optional_vars, ast.Name):
                self._track_session_client(
                    item.optional_vars.id,
                    item.context_expr,
                )
        self.generic_visit(node)

    def visit_With(self, node: ast.With):
        self._visit_http_client_context(node)

    def visit_AsyncWith(self, node: ast.AsyncWith):
        self._visit_http_client_context(node)

    def _check_config_update_secrets(self, node: ast.Call):
        if not isinstance(node.func, ast.Attribute) or node.func.attr != "update":
            return
        receiver = self._resolve_name(node.func.value)
        if receiver in {"os.environ", "environ"}:
            return

        sensitive_keys = {"SECRET_KEY", "API_KEY", "TOKEN", "PASSWORD"}
        entries = self._static_dictionary(node.args[0]) if node.args else {}
        for key, value in (entries or {}).items():
            resolved_value = value if isinstance(value, str) else _STATIC_UNKNOWN
            if (
                isinstance(key, str)
                and key.upper() in sensitive_keys
                and isinstance(resolved_value, str)
                and resolved_value
                and not _is_placeholder(resolved_value)
            ):
                self.ast_findings.append((node.lineno, "Hardcoded Secret / API Key"))

        for keyword in node.keywords:
            resolved_value = self._constant_value(keyword.value)
            if (
                keyword.arg
                and keyword.arg.upper() in sensitive_keys
                and isinstance(resolved_value, str)
                and resolved_value
                and not _is_placeholder(resolved_value)
            ):
                self.ast_findings.append((node.lineno, "Hardcoded Secret / API Key"))

    def _update_taint(self, target: ast.AST, value: ast.AST):
        taint = self._taint_info(value)
        taints = self._taint_infos(value)
        value_names = {
            item.id for item in ast.walk(value) if isinstance(item, ast.Name)
        }
        source_paths = {}
        for origin in taints:
            path = (
                self._return_flow_for_call(value, origin)
                if isinstance(value, ast.Call)
                else None
            ) or next(
                (
                    self.taint_flow_origins[name][origin]
                    for name in value_names
                    if origin in self.taint_flow_origins.get(name, {})
                ),
                self._source_flow(origin),
            )
            source_paths[origin] = list(path)
        is_clean_value = (
            isinstance(value, ast.Constant)
            or self._is_sanitizer(value)
            or isinstance(value, ast.Name) and value.id in self.sanitized_vars
            or self._is_safe_quoted_command(value)
        )
        value_sanitizers = self._sanitizer_sinks(value)
        if self._is_safe_quoted_command(value):
            value_sanitizers.add("command")
        if isinstance(value, ast.Name):
            value_sanitizers.update(self.sanitized_sinks.get(value.id, set()))
        for name in self._target_names(target):
            self.sanitized_sinks.pop(name, None)
            if taints:
                if taint is None:
                    taint = next(iter(taints))
                self.tainted_vars[name] = taint
                self.tainted_origins[name] = taints
                self.taint_flow_origins[name] = {}
                for origin, flow in source_paths.items():
                    assignment = self._flow_step(
                        getattr(target, "lineno", origin[0]),
                        f"Untrusted data is assigned to '{name}'.",
                    )
                    if (
                        flow[-1]["file"] != assignment["file"]
                        or flow[-1]["line"] != assignment["line"]
                        or flow[-1]["code"] != assignment["code"]
                    ):
                        flow.append(assignment)
                    self.taint_flow_origins[name][origin] = flow
                self.sanitized_vars.discard(name)
                if value_sanitizers:
                    self.sanitized_sinks[name] = set(value_sanitizers)
            else:
                self.tainted_vars.pop(name, None)
                self.tainted_origins.pop(name, None)
                self.taint_flow_origins.pop(name, None)
                if is_clean_value:
                    self.sanitized_vars.add(name)
                else:
                    self.sanitized_vars.discard(name)
                if value_sanitizers:
                    self.sanitized_sinks[name] = set(value_sanitizers)

    def _is_dynamic_sql(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.dynamic_sql_vars
        if isinstance(node, ast.JoinedStr):
            return self._contains_sql(node) and any(
                isinstance(part, ast.FormattedValue) for part in node.values
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return (
                self._contains_sql(node)
                and not (isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant))
            )
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            return (
                node.func.attr == "format"
                and self._contains_sql(node.func.value)
                and bool(node.args or node.keywords)
            )
        return False

    def _is_dynamic_string(self, node: ast.AST | None) -> bool:
        if node is None or self._is_constant_string(node):
            return False
        if self._constant_value(node) is not _STATIC_UNKNOWN:
            return False
        if self._taint_infos(node):
            return True
        if isinstance(node, ast.Name):
            return True
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(value, ast.FormattedValue) for value in node.values)
        if isinstance(node, ast.BinOp):
            return isinstance(node.op, (ast.Add, ast.Mod)) and (
                self._is_dynamic_string(node.left)
                or self._is_dynamic_string(node.right)
            )
        if isinstance(node, ast.Call):
            return (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "format"
                and bool(node.args or node.keywords)
            ) or any(self._is_dynamic_string(arg) for arg in node.args)
        return any(
            self._is_dynamic_string(child)
            for child in ast.iter_child_nodes(node)
        )

    def _is_dynamic_url(self, node: ast.AST | None) -> bool:
        if node is None:
            return False
        if self._taint_info(node):
            return True
        if isinstance(node, ast.Name):
            return node.id in self.dynamic_url_vars
        if isinstance(node, ast.Call):
            return True
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(value, ast.FormattedValue) for value in node.values)
        if isinstance(node, ast.BinOp):
            return self._is_dynamic_url(node.left) or self._is_dynamic_url(node.right)
        return False

    def _url_validation_names(self, test: ast.AST) -> set[str]:
        safe_predicates = {
            "is_safe_url", "is_valid_url", "validate_url", "is_allowed_url",
        }
        calls = [
            child for child in ast.walk(test)
            if isinstance(child, ast.Call)
        ]
        safe_call = any(
            self._resolve_name(call.func).rsplit(".", 1)[-1].lower()
            in safe_predicates
            for call in calls
        )
        test_text = ast.unparse(test).lower()
        allowlisted_hostname = (
            "hostname" in test_text
            and any(
                marker in test_text
                for marker in (
                    "allowed_hosts", "trusted_hosts", "allowlist",
                    "whitelist", "allowed_urls",
                )
            )
        )
        if not safe_call and not allowlisted_hostname:
            return set()
        return {
            child.id for child in ast.walk(test)
            if isinstance(child, ast.Name)
        }

    def _is_url_validated(self, node: ast.AST | None) -> bool:
        return bool(
            node is not None
            and _expression_names(node) & self.validated_url_vars
        )

    def _visit_function_scope(self, node: ast.FunctionDef | ast.AsyncFunctionDef):
        for decorator in node.decorator_list:
            self.visit(decorator)
        for default in [*node.args.defaults, *(v for v in node.args.kw_defaults if v is not None)]:
            self.visit(default)

        old_tainted_vars = self.tainted_vars
        old_tainted_origins = self.tainted_origins
        old_taint_flow_origins = self.taint_flow_origins
        old_sanitized_vars = self.sanitized_vars
        old_sanitized_sinks = self.sanitized_sinks
        old_template_vars = self.template_vars
        old_dynamic_url_vars = self.dynamic_url_vars
        old_dynamic_sql_vars = self.dynamic_sql_vars
        old_sql_var_lines = self.sql_var_lines
        old_sql_vars = self.sql_vars
        old_path_vars = self.path_vars
        old_tainted_paths = self.tainted_paths
        old_validated_paths = self.validated_paths
        old_static_values = self.static_values
        old_immutable_string_names = self.immutable_string_names
        old_dict_tainted_values = self.dict_tainted_values
        old_session_clients = self.session_clients
        old_request_parameter_names = self.request_parameter_names
        old_validated_url_vars = self.validated_url_vars
        old_template_env_vars = self.template_env_vars
        old_compiled_vars = self.compiled_vars
        old_jwt_token_vars = self.jwt_token_vars
        old_base64_decoded_jwt_vars = self.base64_decoded_jwt_vars
        old_shell_command_vectors = self.shell_command_vectors
        old_current_function = self.current_function
        old_current_parameters = self.current_parameters
        self.tainted_vars = {}
        self.tainted_origins = {}
        self.taint_flow_origins = {}
        self.sanitized_vars = set()
        self.sanitized_sinks = {}
        self.template_vars = set()
        self.dynamic_url_vars = set()
        self.dynamic_sql_vars = set()
        self.sql_var_lines = {}
        self.sql_vars = set()
        self.path_vars = set()
        self.tainted_paths = {}
        self.validated_paths = set()
        self.static_values = {
            name: value.copy() if isinstance(value, dict) else value
            for name, value in self.module_static_values.items()
        }
        local_writes = _scope_written_names(node)
        self.immutable_string_names = (
            self.module_immutable_string_names - set(local_writes)
        ) | _immutable_string_names(node)
        self.dict_tainted_values = {
            name: {key: set(taints) for key, taints in values.items()}
            for name, values in self.module_dict_tainted_values.items()
        }
        self.session_clients = self.module_session_clients.copy()
        self.request_parameter_names = {
            argument.arg
            for argument in [
                *node.args.posonlyargs,
                *node.args.args,
                *node.args.kwonlyargs,
            ]
            if self._is_framework_request_parameter(argument)
        }
        self.validated_url_vars = set()
        self.template_env_vars = set()
        self.compiled_vars = set()
        self.jwt_token_vars = set()
        self.base64_decoded_jwt_vars = set()
        self.shell_command_vectors = set()

        parameters = [
            *node.args.posonlyargs,
            *node.args.args,
            *node.args.kwonlyargs,
        ]
        if node.args.vararg:
            parameters.append(node.args.vararg)
        if node.args.kwarg:
            parameters.append(node.args.kwarg)
        parameter_defaults: dict[str, ast.AST] = {}
        positional = [*node.args.posonlyargs, *node.args.args]
        if node.args.defaults:
            parameter_defaults.update(
                (argument.arg, default)
                for argument, default in zip(
                    positional[-len(node.args.defaults):],
                    node.args.defaults,
                )
            )
        parameter_defaults.update(
            (argument.arg, default)
            for argument, default in zip(
                node.args.kwonlyargs,
                node.args.kw_defaults,
            )
            if default is not None
        )
        self.current_function = node.name
        self.current_parameters = {argument.arg for argument in parameters}
        self._check_missing_authorization(node, parameters)
        route_parameters = _framework_route_parameters(node)
        has_route_decorator = _has_framework_route_decorator(node)
        is_external = self.collect_summaries or self._is_external_handler(node)
        external_parameters = []
        for argument in parameters:
            default = parameter_defaults.get(argument.arg)
            if self._is_framework_injected_parameter(argument, default):
                continue
            if (
                argument.arg in route_parameters
                or self._is_fastapi_parameter(argument, default)
                or (is_external and not has_route_decorator)
            ):
                external_parameters.append(argument)
        for argument in external_parameters:
            if argument.arg in {"self", "cls"}:
                continue
            self.tainted_vars[argument.arg] = (
                getattr(argument, "lineno", node.lineno),
                f"parametre {argument.arg}",
            )
            self.tainted_origins[argument.arg] = {self.tainted_vars[argument.arg]}
            self.taint_flow_origins[argument.arg] = {
                self.tainted_vars[argument.arg]: self._source_flow(
                    self.tainted_vars[argument.arg]
                )
            }

        try:
            self._find_swallowed_auth_failures(node)
            for statement in node.body:
                self.visit(statement)
        finally:
            for name, lineno in self.tainted_paths.items():
                if name not in self.validated_paths:
                    self._add_path_finding(lineno)
            self.tainted_vars = old_tainted_vars
            self.tainted_origins = old_tainted_origins
            self.taint_flow_origins = old_taint_flow_origins
            self.sanitized_vars = old_sanitized_vars
            self.sanitized_sinks = old_sanitized_sinks
            self.template_vars = old_template_vars
            self.dynamic_url_vars = old_dynamic_url_vars
            self.dynamic_sql_vars = old_dynamic_sql_vars
            self.sql_var_lines = old_sql_var_lines
            self.sql_vars = old_sql_vars
            self.path_vars = old_path_vars
            self.tainted_paths = old_tainted_paths
            self.validated_paths = old_validated_paths
            self.static_values = old_static_values
            self.immutable_string_names = old_immutable_string_names
            self.dict_tainted_values = old_dict_tainted_values
            self.session_clients = old_session_clients
            self.request_parameter_names = old_request_parameter_names
            self.validated_url_vars = old_validated_url_vars
            self.template_env_vars = old_template_env_vars
            self.compiled_vars = old_compiled_vars
            self.jwt_token_vars = old_jwt_token_vars
            self.base64_decoded_jwt_vars = old_base64_decoded_jwt_vars
            self.shell_command_vectors = old_shell_command_vectors
            self.current_function = old_current_function
            self.current_parameters = old_current_parameters

    def _find_swallowed_auth_failures(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> None:
        auth_context = re.compile(
            r"auth|authoriz|permission|access|admin|role|credential|owner|privilege",
            re.IGNORECASE,
        )
        for index, statement in enumerate(node.body[:-1]):
            if not isinstance(statement, ast.Try):
                continue
            if not any(
                not any(isinstance(child, ast.Raise) for child in ast.walk(handler))
                for handler in statement.handlers
            ):
                continue
            try_text = ast.unparse(statement)
            if not auth_context.search(f"{node.name} {try_text}"):
                continue

            assigned_true = {
                target.id
                for handler in statement.handlers
                for child in ast.walk(handler)
                if isinstance(child, ast.Assign)
                and isinstance(child.value, ast.Constant)
                and child.value.value is True
                for target in child.targets
                if isinstance(target, ast.Name)
            }
            for later_statement in node.body[index + 1:]:
                for child in ast.walk(later_statement):
                    if not isinstance(child, ast.Return):
                        continue
                    returns_true = (
                        isinstance(child.value, ast.Constant)
                        and child.value.value is True
                    ) or (
                        isinstance(child.value, ast.Name)
                        and child.value.id in assigned_true
                    )
                    if returns_true:
                        self.ast_findings.append((
                            child.lineno,
                            "Fail-Open Authorization (True returned after swallowing an exception)",
                        ))
                        return

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self._visit_function_scope(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self._visit_function_scope(node)

    def visit_Module(self, node: ast.Module):
        self.module_immutable_string_names = _immutable_string_names(node)
        self.immutable_string_names = set(self.module_immutable_string_names)
        self.generic_visit(node)

    def _add_sql_finding(self, lineno: int, msg: str):
        if lineno not in self.sql_reported_lines:
            self.sql_reported_lines.add(lineno)
            self.ast_findings.append((lineno, msg))

    def _add_path_finding(self, lineno: int, msg: str = "Potential Path Traversal (Unvalidated Path Join)"):
        if lineno not in self.reported_path_lines:
            self.reported_path_lines.add(lineno)
            self.ast_findings.append((lineno, msg))

    def _is_path_expr(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name) and node.id in self.path_vars:
            return True
        if isinstance(node, ast.Call):
            fn = self._resolve_name(node.func)
            if fn in {"Path", "pathlib.Path", "PurePath", "pathlib.PurePath", "PosixPath", "WindowsPath"}:
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"resolve", "expanduser", "absolute"}:
                return self._is_path_expr(node.func.value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self._is_path_expr(node.left)
        return False

    def _has_dynamic_path_join(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in {"resolve", "expanduser", "absolute"}:
                return self._has_dynamic_path_join(node.func.value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            if self._is_path_expr(node.left) and not isinstance(node.right, ast.Constant):
                return True
            return self._has_dynamic_path_join(node.left)
        return False

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            bound_name = alias.asname if alias.asname else alias.name
            self.aliases[bound_name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        module = node.module or ""
        for alias in node.names:
            bound_name = alias.asname if alias.asname else alias.name
            full_name = f"{module}.{alias.name}" if module else alias.name
            self.aliases[bound_name] = full_name
        self.generic_visit(node)

    def _resolve_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            parent = self._resolve_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""

    def _constant_value(self, node: ast.AST | None):
        if node is None:
            return _STATIC_UNKNOWN
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return self.static_values.get(node.id, _STATIC_UNKNOWN)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._constant_value(node.left)
            right = self._constant_value(node.right)
            if isinstance(left, (str, bytes, tuple, list)) and type(left) is type(right):
                try:
                    return left + right
                except (TypeError, ValueError):
                    return _STATIC_UNKNOWN
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            value = self._constant_value(node.operand)
            if isinstance(value, int):
                return -value if isinstance(node.op, ast.USub) else value
        if isinstance(node, ast.Subscript):
            value = self._constant_value(node.value)
            key = self._constant_value(node.slice)
            if value is not _STATIC_UNKNOWN and key is not _STATIC_UNKNOWN:
                try:
                    return value[key]
                except (KeyError, IndexError, TypeError):
                    return _STATIC_UNKNOWN
        if isinstance(node, ast.Slice):
            lower = self._constant_value(node.lower)
            upper = self._constant_value(node.upper)
            step = self._constant_value(node.step)
            if all(value is _STATIC_UNKNOWN or isinstance(value, int) for value in (lower, upper, step)):
                return slice(
                    None if lower is _STATIC_UNKNOWN else lower,
                    None if upper is _STATIC_UNKNOWN else upper,
                    None if step is _STATIC_UNKNOWN else step,
                )
        if isinstance(node, ast.Dict):
            result = {}
            for key_node, value_node in zip(node.keys, node.values):
                if key_node is None:
                    continue
                key = self._constant_value(key_node)
                value = self._constant_value(value_node)
                if key is _STATIC_UNKNOWN or value is _STATIC_UNKNOWN:
                    continue
                try:
                    result[key] = value
                except TypeError:
                    continue
            return result
        return _STATIC_UNKNOWN

    def _static_dictionary(self, node: ast.AST | None) -> dict | None:
        value = self._constant_value(node)
        return value if isinstance(value, dict) else None

    def _set_static_assignment(self, target: ast.AST, value: ast.AST):
        static_value = self._constant_value(value)
        for name in self._target_names(target):
            if static_value is _STATIC_UNKNOWN:
                self.static_values.pop(name, None)
            else:
                self.static_values[name] = (
                    static_value.copy() if isinstance(static_value, dict) else static_value
                )
            if not self.current_function:
                if static_value is _STATIC_UNKNOWN:
                    self.module_static_values.pop(name, None)
                else:
                    self.module_static_values[name] = (
                        static_value.copy() if isinstance(static_value, dict) else static_value
                    )
            if isinstance(value, ast.Dict):
                per_key = {}
                for key_node, value_node in zip(value.keys, value.values):
                    key = self._constant_value(key_node)
                    if key is _STATIC_UNKNOWN:
                        continue
                    taints = self._taint_infos(value_node)
                    if taints:
                        per_key[key] = set(taints)
                self.dict_tainted_values[name] = per_key
                if not self.current_function:
                    self.module_dict_tainted_values[name] = {
                        key: set(taints) for key, taints in per_key.items()
                    }

        if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            key = self._constant_value(target.slice)
            if key is not _STATIC_UNKNOWN:
                mapping = self.static_values.get(target.value.id)
                if not isinstance(mapping, dict):
                    mapping = {}
                    self.static_values[target.value.id] = mapping
                value_constant = self._constant_value(value)
                if value_constant is _STATIC_UNKNOWN:
                    mapping.pop(key, None)
                else:
                    mapping[key] = value_constant
                taints = self._taint_infos(value)
                per_key = self.dict_tainted_values.setdefault(target.value.id, {})
                if taints:
                    per_key[key] = set(taints)
                else:
                    per_key.pop(key, None)
                if not self.current_function:
                    self.module_static_values[target.value.id] = mapping.copy()
                    self.module_dict_tainted_values[target.value.id] = {
                        item_key: set(item_taints)
                        for item_key, item_taints in per_key.items()
                    }

    def _update_tainted_dictionary(self, node: ast.Call):
        if not isinstance(node.func, ast.Attribute) or node.func.attr != "update":
            return
        receiver = node.func.value
        if not isinstance(receiver, ast.Name):
            return
        values = node.args[0] if node.args else next(
            (keyword.value for keyword in node.keywords if keyword.arg == "other"),
            None,
        )
        mapping = self._static_dictionary(values)
        if mapping is None and not isinstance(values, ast.Dict):
            return
        current = self.static_values.get(receiver.id)
        if not isinstance(current, dict):
            current = {}
            self.static_values[receiver.id] = current
        per_key = self.dict_tainted_values.setdefault(receiver.id, {})
        if isinstance(values, ast.Dict):
            for key_node, value_node in zip(values.keys, values.values):
                key = self._constant_value(key_node)
                if key is _STATIC_UNKNOWN:
                    continue
                value = self._constant_value(value_node)
                if value is _STATIC_UNKNOWN:
                    current.pop(key, None)
                else:
                    current[key] = value
                taints = self._taint_infos(value_node)
                if taints:
                    per_key[key] = set(taints)
                else:
                    per_key.pop(key, None)
        elif mapping is not None:
            source_taints = (
                self.dict_tainted_values.get(values.id, {})
                if isinstance(values, ast.Name)
                else {}
            )
            for key, value in mapping.items():
                current[key] = value
                per_key.pop(key, None)
            for key, taints in source_taints.items():
                per_key[key] = set(taints)
        if not self.current_function:
            self.module_static_values[receiver.id] = current.copy()
            self.module_dict_tainted_values[receiver.id] = {
                key: set(taints) for key, taints in per_key.items()
            }

    def _expanded_keywords(self, node: ast.Call) -> dict[str, object]:
        values = {}
        for keyword in node.keywords:
            if keyword.arg is not None:
                values[keyword.arg] = self._constant_value(keyword.value)
                continue
            mapping = self._static_dictionary(keyword.value)
            if mapping:
                values.update(mapping)
        return values

    def _references_authorization_token(self, node: ast.AST | None) -> bool:
        try:
            expression = ast.unparse(node) if node is not None else ""
        except (AttributeError, ValueError):
            expression = ""
        if re.search(r"authorization|bearer", expression, re.IGNORECASE):
            return True
        return any(
            isinstance(child, ast.Name) and child.id in self.jwt_token_vars
            for child in ast.walk(node)
        ) if node is not None else False

    def _is_manual_jwt_payload(self, node: ast.AST | None) -> bool:
        if node is None or self.has_jwt_decode:
            return False
        decoders = {
            "base64.b64decode",
            "base64.urlsafe_b64decode",
        }
        for child in ast.walk(node):
            if (
                isinstance(child, ast.Call)
                and self._resolve_name(child.func) in decoders
                and child.args
                and self._references_authorization_token(child.args[0])
            ):
                return True
            if isinstance(child, ast.Name) and child.id in self.base64_decoded_jwt_vars:
                return True
        return False

    def _contains_compiled_code(self, node: ast.AST | None) -> bool:
        if node is None:
            return False
        return any(
            isinstance(child, ast.Name) and child.id in self.compiled_vars
            or isinstance(child, ast.Call)
            and self._resolve_name(child.func) in {"compile", "builtins.compile"}
            for child in ast.walk(node)
        )

    def _is_constant_string(self, node: ast.AST | None) -> bool:
        if isinstance(node, ast.Constant):
            return isinstance(node.value, str)
        if isinstance(node, ast.Name):
            return (
                node.id in self.immutable_string_names
                and isinstance(self.static_values.get(node.id), str)
            )
        return (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.Add)
            and self._is_constant_string(node.left)
            and self._is_constant_string(node.right)
        )

    def _contains_sql(self, node: ast.AST) -> bool:
        folded = self._constant_value(node)
        if isinstance(folded, str) and SQL_KEYWORDS.search(folded):
            return True
        for child in ast.walk(node):
            folded_child = self._constant_value(child)
            if isinstance(folded_child, str) and SQL_KEYWORDS.search(folded_child):
                return True
            if isinstance(child, ast.Constant) and isinstance(child.value, str):
                if SQL_KEYWORDS.search(child.value):
                    return True
            if isinstance(child, ast.Name) and child.id in self.sql_vars:
                return True
        return False

    def visit_Assign(self, node: ast.Assign):
        for target_node in node.targets:
            self._set_static_assignment(target_node, node.value)
        is_dynamic_sql = self._is_dynamic_sql(node.value)
        contains_sql = self._contains_sql(node.value)
        is_dynamic_url = self._is_dynamic_url(node.value)
        for target_node in node.targets:
            if (
                isinstance(target_node, ast.Attribute)
                and isinstance(target_node.value, ast.Name)
                and target_node.value.id == "self"
            ):
                attr_key = f"self.{target_node.attr}"
                if self._http_client_package(node.value) is not None:
                    self.session_clients[attr_key] = self._http_client_package(node.value) or "httpx"
                    self.module_session_clients[attr_key] = self.session_clients[attr_key]
            for name in self._target_names(target_node):
                if contains_sql:
                    self.sql_vars.add(name)
                else:
                    self.sql_vars.discard(name)
                if is_dynamic_url:
                    self.dynamic_url_vars.add(name)
                else:
                    self.dynamic_url_vars.discard(name)
                self._track_session_client(name, node.value)

                is_environment = (
                    isinstance(node.value, ast.Call)
                    and self._resolve_name(node.value.func)
                    in {"Environment", "jinja2.Environment"}
                )
                if is_environment:
                    self.template_env_vars.add(name)
                elif isinstance(node.value, ast.Name) and node.value.id in self.template_env_vars:
                    self.template_env_vars.add(name)
                else:
                    self.template_env_vars.discard(name)

                is_compiled = (
                    isinstance(node.value, ast.Call)
                    and self._resolve_name(node.value.func) in {"compile", "builtins.compile"}
                )
                if is_compiled:
                    self.compiled_vars.add(name)
                elif isinstance(node.value, ast.Name) and node.value.id in self.compiled_vars:
                    self.compiled_vars.add(name)
                else:
                    self.compiled_vars.discard(name)

                is_shell_vector = False
                if isinstance(node.value, (ast.List, ast.Tuple)) and len(node.value.elts) >= 3:
                    shell_name = self._constant_value(node.value.elts[0])
                    shell_flag = self._constant_value(node.value.elts[1])
                    is_shell_vector = (
                        isinstance(shell_name, str)
                        and shell_name in {"sh", "bash", "/bin/sh", "/bin/bash", "cmd"}
                        and isinstance(shell_flag, str)
                        and shell_flag in {"-c", "/c"}
                    )
                if is_shell_vector:
                    self.shell_command_vectors.add(name)
                elif isinstance(node.value, ast.Name) and node.value.id in self.shell_command_vectors:
                    self.shell_command_vectors.add(name)
                else:
                    self.shell_command_vectors.discard(name)

                is_jwt_token = self._references_authorization_token(node.value)
                if is_jwt_token:
                    self.jwt_token_vars.add(name)
                elif isinstance(node.value, ast.Name) and node.value.id in self.jwt_token_vars:
                    self.jwt_token_vars.add(name)
                else:
                    self.jwt_token_vars.discard(name)

                is_jwt_base64 = (
                    isinstance(node.value, ast.Call)
                    and self._resolve_name(node.value.func) in {
                        "base64.b64decode",
                        "base64.urlsafe_b64decode",
                    }
                    and bool(node.value.args)
                    and self._references_authorization_token(node.value.args[0])
                ) or self._is_manual_jwt_payload(node.value)
                if is_jwt_base64:
                    self.base64_decoded_jwt_vars.add(name)
                elif isinstance(node.value, ast.Name) and node.value.id in self.base64_decoded_jwt_vars:
                    self.base64_decoded_jwt_vars.add(name)
                else:
                    self.base64_decoded_jwt_vars.discard(name)
        for target_node in node.targets:
            self._update_taint(target_node, node.value)
            for name in self._target_names(target_node):
                if is_dynamic_sql:
                    self.dynamic_sql_vars.add(name)
                    self.sql_var_lines[name] = node.lineno
                else:
                    self.dynamic_sql_vars.discard(name)
                    self.sql_var_lines.pop(name, None)

                is_dynamic_template = (
                    isinstance(node.value, ast.Call)
                    and self._is_jinja_template_factory(node.value.func)
                    and any(self._is_dynamic_string(arg) for arg in node.value.args)
                )
                if is_dynamic_template:
                    self.template_vars.add(name)
                else:
                    self.template_vars.discard(name)

        if self._has_dynamic_path_join(node.value) and self._taint_info(node.value):
            for target_node in node.targets:
                if isinstance(target_node, ast.Name):
                    self.path_vars.add(target_node.id)
                    self.tainted_paths[target_node.id] = node.lineno
        elif self._is_path_expr(node.value):
            for target_node in node.targets:
                if isinstance(target_node, ast.Name):
                    self.path_vars.add(target_node.id)

        if isinstance(node.value, ast.Dict):
            for key_node, value_node in zip(node.value.keys, node.value.values):
                if (
                    isinstance(key_node, ast.Constant)
                    and key_node.value == "Location"
                    and self._taint_infos(value_node, "ssrf")
                ):
                    self.ast_findings.append((
                        node.lineno,
                        "Potential Open Redirect (Dynamic Location header)",
                    ))
                    break
        for target_node in node.targets:
            if (
                isinstance(target_node, ast.Subscript)
                and isinstance(target_node.value, ast.Attribute)
                and target_node.value.attr == "headers"
                and isinstance(target_node.slice, ast.Constant)
                and target_node.slice.value == "Location"
                and self._taint_infos(node.value, "ssrf")
            ):
                self.ast_findings.append((
                    node.lineno,
                    "Potential Open Redirect (Dynamic Location header)",
                ))
                break

        if isinstance(node.value, ast.Constant) and node.value.value is True:
            for target_node in node.targets:
                if self._resolve_name(target_node).endswith(".debug"):
                    self.ast_findings.append((node.lineno, "Unsafe Server Configuration (debug=True)"))

        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value
            target_names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            is_pattern_assignment = any(
                re.search(r"(?i)(?:pattern|regex|rule)", name)
                for name in target_names
            )
            is_sensitive_var = any(
                re.search(r"(?i)" + SECRET_NAME, name)
                and not any(name.lower().endswith("_" + suf) for suf in SECRET_SUFFIX_IGNORE)
                for name in target_names
            ) and not is_pattern_assignment
            if is_sensitive_var and len(val.strip()) >= 8 and not _is_placeholder(val):
                self.ast_findings.append((node.lineno, "Hardcoded Secret / API Key"))
            elif (
                not any("model" in name.lower() for name in target_names)
                and not is_pattern_assignment
                and len(val) >= 16
                and " " not in val
                and "/" not in val
                and not val.startswith("http")
            ):
                if _shannon_entropy(val) >= 3.6 and not _is_placeholder(val):
                    self.ast_findings.append((node.lineno, "High-Entropy Secret Key / Token"))

        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value is not None:
            self._set_static_assignment(node.target, node.value)
            self._update_taint(node.target, node.value)
            resolved_value = (
                self._resolve_name(node.value.func)
                if isinstance(node.value, ast.Call)
                else ""
            )
            for name in self._target_names(node.target):
                self._track_session_client(name, node.value)
                if resolved_value in {"Environment", "jinja2.Environment"}:
                    self.template_env_vars.add(name)
                if resolved_value in {"compile", "builtins.compile"}:
                    self.compiled_vars.add(name)
                if self._references_authorization_token(node.value):
                    self.jwt_token_vars.add(name)
                if self._is_manual_jwt_payload(node.value):
                    self.base64_decoded_jwt_vars.add(name)
                is_dynamic_template = (
                    isinstance(node.value, ast.Call)
                    and self._is_jinja_template_factory(node.value.func)
                    and any(self._is_dynamic_string(arg) for arg in node.value.args)
                )
                if is_dynamic_template:
                    self.template_vars.add(name)
                else:
                    self.template_vars.discard(name)
            is_dynamic_url = self._is_dynamic_url(node.value)
            for name in self._target_names(node.target):
                if is_dynamic_url:
                    self.dynamic_url_vars.add(name)
                else:
                    self.dynamic_url_vars.discard(name)
            is_dynamic_sql = self._is_dynamic_sql(node.value)
            for name in self._target_names(node.target):
                if is_dynamic_sql:
                    self.dynamic_sql_vars.add(name)
                    self.sql_var_lines[name] = node.lineno
                else:
                    self.dynamic_sql_vars.discard(name)
                    self.sql_var_lines.pop(name, None)
            contains_sql = self._contains_sql(node.value)
            for name in self._target_names(node.target):
                if contains_sql:
                    self.sql_vars.add(name)
                else:
                    self.sql_vars.discard(name)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign):
        if isinstance(node.target, ast.Name) and self._is_dynamic_url(node.value):
            self.dynamic_url_vars.add(node.target.id)
        if isinstance(node.target, ast.Name):
            taints = self._taint_infos(node.target) | self._taint_infos(node.value)
            if taints:
                taint = self._taint_info(node.target) or self._taint_info(node.value)
                if taint is None:
                    taint = next(iter(taints))
                self.tainted_vars[node.target.id] = taint
                self.tainted_origins[node.target.id] = taints
                self.sanitized_vars.discard(node.target.id)
        self.generic_visit(node)

    def visit_For(self, node: ast.For):
        member_names = set(self._target_names(node.target))
        if member_names:
            body_nodes = [child for statement in node.body for child in ast.walk(statement)]

            def refers_to_member_name(candidate: ast.AST) -> bool:
                return any(
                    isinstance(item, ast.Attribute)
                    and item.attr == "name"
                    and isinstance(item.value, ast.Name)
                    and item.value.id in member_names
                    for item in ast.walk(candidate)
                )

            path_names = set()
            has_member_path = any(
                (
                    isinstance(child, ast.BinOp)
                    and isinstance(child.op, ast.Div)
                    or isinstance(child, ast.Call)
                    and isinstance(child.func, ast.Attribute)
                    and child.func.attr == "joinpath"
                )
                and refers_to_member_name(child)
                for child in body_nodes
            )
            for child in body_nodes:
                if isinstance(child, (ast.Assign, ast.AnnAssign)):
                    value = child.value
                    if value is not None and refers_to_member_name(value):
                        targets = child.targets if isinstance(child, ast.Assign) else [child.target]
                        path_names.update(
                            name
                            for target in targets
                            for name in self._target_names(target)
                        )

            writes_member_path = False
            for child in body_nodes:
                if not isinstance(child, ast.Call):
                    continue
                if isinstance(child.func, ast.Name) and child.func.id in {"open", "io.open"}:
                    file_arg = child.args[0] if child.args else None
                    mode = self._constant_value(child.args[1]) if len(child.args) > 1 else "r"
                    if (
                        file_arg is not None
                        and (refers_to_member_name(file_arg) or any(
                            isinstance(item, ast.Name) and item.id in path_names
                            for item in ast.walk(file_arg)
                        ))
                        and isinstance(mode, str)
                        and any(flag in mode for flag in "wax")
                    ):
                        writes_member_path = True
                elif isinstance(child.func, ast.Attribute) and child.func.attr in {
                    "write", "write_text", "write_bytes",
                }:
                    writes_member_path = True

            validated = any(
                isinstance(child, ast.Call)
                and isinstance(child.func, ast.Attribute)
                and child.func.attr == "is_relative_to"
                for child in body_nodes
            ) and any(
                isinstance(child, ast.Call)
                and isinstance(child.func, ast.Attribute)
                and child.func.attr == "resolve"
                for child in body_nodes
            )
            if has_member_path and writes_member_path and not validated:
                self.ast_findings.append((
                    node.lineno,
                    "Potential Tar Slip (tar member.name is written to the target directory without validation)",
                ))
        self.generic_visit(node)

    def visit_Return(self, node: ast.Return):
        returned = node.value
        if self.collect_summaries and self.current_function:
            taints = self._taint_infos(returned)
            if taints:
                self.return_taint_lines.setdefault(
                    self.current_function,
                    node.lineno,
                )
                for taint in taints:
                    if taint[1].startswith("parametre "):
                        parameter = taint[1][len("parametre "):]
                        self.return_taint_summaries.setdefault(
                            self.current_function,
                            set(),
                        ).add(parameter)
                    else:
                        self.return_taint_sources.setdefault(
                            self.current_function,
                            taint,
                        )
        if (
            isinstance(returned, ast.Tuple)
            and len(returned.elts) == 3
            and isinstance(returned.elts[2], ast.Dict)
        ):
            headers = returned.elts[2]
            for key, value in zip(headers.keys, headers.values):
                if (
                    isinstance(key, ast.Constant)
                    and key.value == "Location"
                    and self._taint_infos(value, "ssrf")
                ):
                    self.ast_findings.append((
                        node.lineno,
                        "Potential Open Redirect (Dynamic Flask tuple Location header)",
                    ))
                    break
        self.generic_visit(node)

    def visit_If(self, node: ast.If):
        self.visit(node.test)
        names = self._url_validation_names(node.test)
        has_raise = any(
            isinstance(child, ast.Raise)
            for statement in node.body
            for child in ast.walk(statement)
        )
        negated_guard = (
            isinstance(node.test, ast.UnaryOp)
            and isinstance(node.test.op, ast.Not)
        ) or (
            isinstance(node.test, ast.Compare)
            and any(
                isinstance(operator, (ast.Eq, ast.Is))
                and isinstance(comparator, ast.Constant)
                and comparator.value is False
                for operator, comparator in zip(
                    node.test.ops,
                    node.test.comparators,
                )
            )
        )
        prior_validated = self.validated_url_vars.copy()
        if names and not negated_guard:
            self.validated_url_vars.update(names)
        for statement in node.body:
            self.visit(statement)
        self.validated_url_vars = prior_validated
        if names and has_raise and negated_guard:
            self.validated_url_vars.update(names)
        for statement in node.orelse:
            self.visit(statement)

    def visit_Compare(self, node: ast.Compare):
        for comp in node.comparators:
            if isinstance(comp, ast.Attribute) and comp.attr == "parents":
                if isinstance(comp.value, ast.Name):
                    self.validated_paths.add(comp.value.id)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute):
        name = self._resolve_name(node)
        if name.endswith(".MODE_ECB"):
            self.ast_findings.append((node.lineno, "Weak Encryption Mode (ECB)"))
        elif name.endswith(".CERT_NONE"):
            self.ast_findings.append((node.lineno, "SSL/TLS Certificate Verification Disabled (CERT_NONE)"))
        self.generic_visit(node)

    def visit_Try(self, node: ast.Try):
        if self.current_function:
            auth_context = re.compile(
                r"auth|authoriz|permission|access|admin|role|credential|owner|privilege",
                re.IGNORECASE,
            )
            if auth_context.search(f"{self.current_function} {ast.unparse(node)}"):
                for handler in node.handlers:
                    for child in ast.walk(handler):
                        if (
                            isinstance(child, ast.Return)
                            and isinstance(child.value, ast.Constant)
                            and child.value.value is True
                        ):
                            self.ast_findings.append((
                                child.lineno,
                                "Fail-Open Authorization (True returned on exception)",
                            ))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        func_name = self._resolve_name(node.func)
        self._update_tainted_dictionary(node)
        self._check_config_update_secrets(node)
        self._visit_summarized_call(node, func_name)

        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"execute", "executemany"}
        ):
            sql_arg = node.args[0] if node.args else next(
                (kw.value for kw in node.keywords if kw.arg in {"sql", "query"}),
                None,
            )
            sql_taints = self._taint_infos(sql_arg, "sql")
            if sql_arg is not None and (sql_taints or self._is_dynamic_sql(sql_arg)):
                self._record_vulnerable_params(sql_arg, "sql")
                if sql_taints or self._contains_sql(sql_arg):
                    finding_line = (
                        self.sql_var_lines.get(sql_arg.id, node.lineno)
                        if isinstance(sql_arg, ast.Name)
                        else node.lineno
                    )
                    issue = "SQL Injection Risk (Dynamic or User-Controlled Query)"
                    self._record_taint_flow(
                        sql_arg,
                        "sql",
                        issue,
                        node.lineno,
                        finding_line,
                    )
                    self._add_sql_finding(
                        finding_line,
                        issue,
                    )

        if isinstance(node.func, ast.Attribute) and node.func.attr in {"is_relative_to", "relative_to", "startswith"}:
            if isinstance(node.func.value, ast.Name):
                self.validated_paths.add(node.func.value.id)
        if func_name in {"os.path.commonpath", "os.path.commonprefix"}:
            for arg in node.args:
                if isinstance(arg, (ast.List, ast.Tuple)):
                    for elt in arg.elts:
                        if isinstance(elt, ast.Name):
                            self.validated_paths.add(elt.id)

        if isinstance(node.func, ast.Attribute) and node.func.attr in {
            "read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink", "rmdir"
        }:
            recv = node.func.value
            if isinstance(recv, ast.Name) and recv.id in self.tainted_paths and recv.id not in self.validated_paths:
                self._add_path_finding(self.tainted_paths[recv.id])
            elif self._has_dynamic_path_join(recv) and self._taint_info(recv):
                self._add_path_finding(node.lineno)

        log_methods = {"debug", "info", "warning", "error", "exception", "critical", "log"}
        if isinstance(node.func, ast.Attribute) and node.func.attr in log_methods:
            log_values = list(node.args) + [keyword.value for keyword in node.keywords]
            sensitive_keyword = any(
                keyword.arg and SENSITIVE_LOG_NAME.search(keyword.arg)
                for keyword in node.keywords
            )
            if sensitive_keyword or any(
                isinstance(part, ast.Name) and SENSITIVE_LOG_NAME.search(part.id)
                or isinstance(part, ast.Attribute) and SENSITIVE_LOG_NAME.search(part.attr)
                for value in log_values
                for part in ast.walk(value)
            ):
                self.ast_findings.append((node.lineno, "Sensitive Data Written to Log"))

        dangerous_funcs = {
            "eval", "exec", "__import__", "os.system", "os.popen",
            "pickle.loads", "pickle.load", "marshal.loads", "marshal.load",
            "yaml.unsafe_load", "dill.loads", "dill.load", "shelve.open", "cPickle.loads",
        }
        command_arg = node.args[0] if node.args else None
        unsafe_deserializers = {
            "pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load",
            "marshal.loads", "marshal.load",
        }
        if func_name in unsafe_deserializers:
            self.ast_findings.append((
                node.lineno,
                f"Unsafe Deserialization ({func_name})",
            ))
        elif func_name in dangerous_funcs and not self._is_constant_string(command_arg):
            command_sink = func_name in {"os.system", "os.popen"}
            command_taint = self._taint_info(command_arg, "command") if command_sink else None
            if command_sink:
                self._record_vulnerable_params(command_arg, "command")
            is_command_sanitized = (
                command_sink
                and command_arg is not None
                and self._is_sanitized_expression(command_arg, "command")
            )
            if is_command_sanitized:
                pass
            elif (
                func_name in {"exec", "eval", "builtins.exec", "builtins.eval"}
                and self._contains_compiled_code(command_arg)
            ):
                pass
            elif command_taint:
                issue = (
                    f"Command Injection Risk ({func_name}; "
                    f"source line {command_taint[0]})"
                )
                self._record_taint_flow(command_arg, "command", issue, node.lineno)
                self.ast_findings.append((node.lineno, issue))
            else:
                self.ast_findings.append((node.lineno, f"Dangerous Function Call ({func_name})"))

        if func_name in {"hashlib.md5", "hashlib.sha1"}:
            self.ast_findings.append((node.lineno, f"Weak Cryptographic Hash ({func_name})"))
        elif func_name == "hashlib.new" and node.args:
            algorithm = self._constant_value(node.args[0])
            if isinstance(algorithm, str) and algorithm.lower() in {"md5", "sha1"}:
                self.ast_findings.append((node.lineno, f"Weak Cryptographic Hash (hashlib.new '{algorithm}')"))

        if func_name in {"render_template_string", "flask.render_template_string"} and node.args:
            if self._is_dynamic_string(node.args[0]):
                self.ast_findings.append((node.lineno, "Potential SSTI / XSS (dynamic render_template_string)"))

        if func_name in {"mark_safe", "django.utils.safestring.mark_safe"} and node.args:
            if (
                not isinstance(node.args[0], ast.Constant)
                and not self._is_sanitized_expression(node.args[0], "xss")
            ):
                self.ast_findings.append((node.lineno, "Potential XSS (dynamic mark_safe)"))

        if isinstance(node.func, ast.Attribute) and node.func.attr == "render":
            template_source = node.func.value
            dynamic_template = (
                isinstance(template_source, ast.Call)
                and self._is_jinja_template_factory(template_source.func)
                and any(self._is_dynamic_string(arg) for arg in template_source.args)
            ) or (
                isinstance(template_source, ast.Name)
                and template_source.id in self.template_vars
            )
            if dynamic_template:
                self.ast_findings.append((
                    node.lineno,
                    "Potential SSTI (dynamic jinja2.Template(...).render(...))",
                ))

        if isinstance(node.func, ast.Attribute) and node.func.attr == "from_string":
            receiver = node.func.value
            dynamic_template = (
                isinstance(receiver, ast.Name)
                and receiver.id in self.template_env_vars
                or isinstance(receiver, ast.Call)
                and self._resolve_name(receiver.func) in {"Environment", "jinja2.Environment"}
            )
            if node.args and dynamic_template and self._is_dynamic_string(node.args[0]):
                self.ast_findings.append((
                    node.lineno,
                    "Potential SSTI (dynamic jinja2.Environment.from_string)",
                ))

        orm_query_args: list[ast.AST] = []
        is_orm_raw = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"raw", "extra"}
        )
        is_django_raw_sql = func_name.rsplit(".", 1)[-1] == "RawSQL"
        is_sqlalchemy_text = func_name in {
            "text", "sqlalchemy.text", "sqlalchemy.sql.text",
            "sqlalchemy.sql.expression.text",
        } or (
            func_name.startswith("sqlalchemy.")
            and func_name.endswith(".text")
        )
        is_django_query_expansion = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"filter", "exclude"}
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr == "objects"
            and any(keyword.arg is None for keyword in node.keywords)
        )
        if is_django_raw_sql:
            orm_query_args = node.args[:1]
        elif is_orm_raw and isinstance(node.func, ast.Attribute):
            if node.func.attr == "raw":
                orm_query_args = node.args[:1]
            else:
                orm_query_args = [
                    *node.args[:2],
                    *(
                        keyword.value for keyword in node.keywords
                        if keyword.arg in {"where", "select", "tables"}
                    ),
                ]
        elif is_sqlalchemy_text and node.args:
            orm_query_args = [node.args[0]]
        elif is_django_query_expansion:
            orm_query_args = [
                keyword.value for keyword in node.keywords
                if keyword.arg is None
            ]
        if is_sqlalchemy_text:
            text_arg = node.args[0] if node.args else next(
                (keyword.value for keyword in node.keywords if keyword.arg in {"text", "statement"}),
                None,
            )
            if text_arg is not None and (
                self._taint_infos(text_arg, "sql")
                or self._is_dynamic_string(text_arg)
                or self._is_dynamic_sql(text_arg)
            ):
                issue = (
                    "SQL Injection Risk (ORM Injection in dynamic SQLAlchemy text)"
                )
                self._record_vulnerable_params(text_arg, "sql")
                self._record_taint_flow(text_arg, "sql", issue, node.lineno)
                self._add_sql_finding(node.lineno, issue)
        else:
            for query_arg in orm_query_args:
                if self._taint_infos(query_arg, "orm") or (
                    (is_orm_raw or is_django_raw_sql)
                    and self._is_dynamic_string(query_arg)
                ):
                    issue = "ORM Injection Risk (Dynamic Query)"
                    self._record_vulnerable_params(query_arg, "orm")
                    self._record_taint_flow(query_arg, "orm", issue, node.lineno)
                    self.ast_findings.append((node.lineno, issue))
                    break

        xml_parsers = {
            "xml.etree.ElementTree.fromstring",
            "xml.etree.cElementTree.fromstring",
            "lxml.etree.fromstring",
        }
        xml_arg = node.args[0] if node.args else None
        if func_name in xml_parsers and not (
            xml_arg is not None
            and self._is_sanitized_expression(xml_arg, "xml")
        ):
            self.ast_findings.append((
                node.lineno,
                "XXE Risk (Unsafe Standard XML Parser)",
            ))

        if func_name in {
            "send_file", "flask.send_file",
            "send_from_directory", "flask.send_from_directory",
        } and (node.args or node.keywords):
            is_send_from_directory = func_name.endswith("send_from_directory")
            path_arg = node.args[0] if node.args else next(
                (kw.value for kw in node.keywords if kw.arg in {
                    "path_or_file", "filename", "path",
                }),
                None,
            )
            if is_send_from_directory:
                path_arg = (
                    node.args[1]
                    if len(node.args) > 1
                    else next(
                        (kw.value for kw in node.keywords if kw.arg in {"path", "filename"}),
                        None,
                    )
                )
            path_taint = self._taint_info(path_arg, "path")
            if path_taint:
                self._record_vulnerable_params(path_arg, "path")
                issue = (
                    f"Potential Path Traversal ({func_name}; "
                    f"source line {path_taint[0]})"
                )
                self._record_taint_flow(
                    path_arg,
                    "path",
                    issue,
                    node.lineno,
                    path_taint[0],
                )
                self._add_path_finding(
                    path_taint[0],
                    issue,
                )
        elif func_name in {"open", "io.open"} and (node.args or node.keywords):
            arg0 = node.args[0] if node.args else next(
                (kw.value for kw in node.keywords if kw.arg == "file"),
                None,
            )
            path_taint = self._taint_info(arg0, "path")
            if path_taint:
                self._record_vulnerable_params(arg0, "path")
                issue = (
                    f"Potential Path Traversal (open; "
                    f"source line {path_taint[0]})"
                )
                self._record_taint_flow(
                    arg0,
                    "path",
                    issue,
                    node.lineno,
                    path_taint[0],
                )
                self._add_path_finding(
                    path_taint[0],
                    issue,
                )
            elif isinstance(arg0, ast.Name) and arg0.id in self.tainted_paths and arg0.id not in self.validated_paths:
                self._add_path_finding(self.tainted_paths[arg0.id])

        http_methods = {"get", "post", "put", "delete", "patch", "head", "request", "options"}
        session_package = None
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                session_package = self.session_clients.get(node.func.value.id)
            elif isinstance(node.func.value, ast.Attribute):
                session_package = self.session_clients.get(self._resolve_name(node.func.value))
            elif isinstance(node.func.value, ast.Call):
                session_package = self._http_client_package(node.func.value)
        is_http_call = (
            func_name in {"urllib.request.urlopen"}
            or (
                func_name.startswith(("requests.", "httpx.", "aiohttp."))
                and func_name.split(".")[-1] in http_methods
            )
            or session_package is not None and node.func.attr in http_methods
        )
        if is_http_call:
            verify_disabled = any(
                kw.arg in {"verify", "ssl"} and isinstance(kw.value, ast.Constant) and kw.value.value is False
                for kw in node.keywords
            )
            url_arg = next((kw.value for kw in node.keywords if kw.arg == "url"), None)
            if url_arg is None:
                method = node.func.attr if session_package else func_name.split(".")[-1]
                url_index = 1 if method == "request" and len(node.args) > 1 else 0
                url_arg = node.args[url_index] if len(node.args) > url_index else None
            dynamic_url = self._is_dynamic_url(url_arg)
            self._record_vulnerable_params(url_arg, "ssrf")
            if self._is_url_validated(url_arg):
                dynamic_url = False

            if verify_disabled and dynamic_url:
                issue = "Potential SSRF and SSL Verification Disabled (verify=False)"
                if self._taint_infos(url_arg, "ssrf"):
                    self._record_taint_flow(url_arg, "ssrf", issue, node.lineno)
                self.ast_findings.append((node.lineno, issue))
            elif verify_disabled:
                self.ast_findings.append((node.lineno, "SSL/TLS Certificate Verification Disabled (verify=False)"))
            elif dynamic_url:
                issue = "Potential SSRF (Unvalidated Target URL)"
                if self._taint_infos(url_arg, "ssrf"):
                    self._record_taint_flow(url_arg, "ssrf", issue, node.lineno)
                self.ast_findings.append((node.lineno, issue))

        if func_name == "ssl._create_unverified_context":
            self.ast_findings.append((node.lineno, "SSL/TLS Certificate Verification Disabled (_create_unverified_context)"))

        if func_name in {"jwt.decode", "pyjwt.decode"} or func_name.endswith(".jwt.decode"):
            for kw in node.keywords:
                if (
                    kw.arg in {"verify", "verify_signature"}
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                ):
                    self.ast_findings.append((
                        node.lineno,
                        "Insecure JWT Verification (verify_signature=False)",
                    ))
                if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                    for k, v in zip(kw.value.keys, kw.value.values):
                        if (isinstance(k, ast.Constant) and k.value in {"verify_signature", "verify"}
                                and isinstance(v, ast.Constant) and v.value is False):
                            self.ast_findings.append((node.lineno, "Insecure JWT Verification (verify_signature=False)"))

        if func_name in {"redirect", "flask.redirect"} and node.args:
            arg0 = node.args[0]
            is_safe_url_for = isinstance(arg0, ast.Call) and self._resolve_name(arg0.func) in {"url_for", "flask.url_for"}
            if not isinstance(arg0, ast.Constant) and not is_safe_url_for:
                self.ast_findings.append((node.lineno, "Potential Open Redirect (Unvalidated Redirect)"))

        if func_name == "run" or func_name.endswith(".run"):
            expanded = self._expanded_keywords(node)
            has_debug = any(
                kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            ) or expanded.get("debug") is True
            has_all_ifaces = any(
                kw.arg == "host" and isinstance(kw.value, ast.Constant) and kw.value.value == "0.0.0.0"
                for kw in node.keywords
            ) or expanded.get("host") == "0.0.0.0"
            if has_debug and has_all_ifaces:
                self.ast_findings.append((node.lineno, "Unsafe Server Configuration (debug=True and host=0.0.0.0)"))
            elif has_debug:
                self.ast_findings.append((node.lineno, "Unsafe Server Configuration (debug=True; production risk)"))
            elif has_all_ifaces:
                self.ast_findings.append((node.lineno, "Server Listening on All Network Interfaces (host=0.0.0.0)"))

        if func_name in {"yaml.load", "yaml.load_all"}:
            safe_loaders = {"yaml.SafeLoader", "yaml.CSafeLoader", "SafeLoader", "CSafeLoader"}
            has_safe_loader = any(
                kw.arg == "Loader"
                and (
                    self._resolve_name(kw.value) in safe_loaders
                    or self._resolve_name(kw.value).rsplit(".", 1)[-1]
                    in {"SafeLoader", "CSafeLoader"}
                )
                for kw in node.keywords
            )
            if not has_safe_loader:
                self.ast_findings.append((node.lineno, f"Unsafe YAML Deserialization ({func_name})"))

        if func_name in {"numpy.load", "np.load"} and any(
            keyword.arg == "allow_pickle"
            and isinstance(self._constant_value(keyword.value), bool)
            and self._constant_value(keyword.value) is True
            for keyword in node.keywords
        ):
            self.ast_findings.append((
                node.lineno,
                "Unsafe Deserialization (numpy.load allow_pickle=True)",
            ))

        if func_name in {"json.loads", "ujson.loads", "orjson.loads"} and node.args:
            if self._is_manual_jwt_payload(node.args[0]):
                self.ast_findings.append((
                    node.lineno,
                    "Unverified JWT (Authorization token is base64-decoded and used as JSON)",
                ))

        if func_name in {"types.FunctionType", "FunctionType"} and node.args:
            if self._contains_compiled_code(node.args[0]):
                self.ast_findings.append((
                    node.lineno,
                    "Dynamic Code Execution (compile output is executed with FunctionType)",
                ))
        if func_name in {"exec", "builtins.exec", "eval", "builtins.eval"} and node.args:
            if self._contains_compiled_code(node.args[0]):
                self.ast_findings.append((
                    node.lineno,
                    "Dynamic Code Execution (compile output is executed)",
                ))

        if func_name in {"random.randint", "random.choice", "random.random", "random.randrange", "random.getrandbits"}:
            self.ast_findings.append((node.lineno, f"Weak Randomness ({func_name} - risky for security purposes)"))

        if func_name == "tempfile.mktemp":
            self.ast_findings.append((node.lineno, "Insecure Temporary File (tempfile.mktemp)"))

        if func_name in {"ftplib.FTP", "telnetlib.Telnet"}:
            self.ast_findings.append((node.lineno, f"Unencrypted Protocol Usage ({func_name})"))

        if func_name == "os.chmod" and len(node.args) >= 2:
            mode = node.args[1]
            if isinstance(mode, ast.Constant) and isinstance(mode.value, int) and mode.value & 0o002:
                self.ast_findings.append((node.lineno, "Dangerous File Permissions (world-writable)"))

        if isinstance(node.func, ast.Attribute) and node.func.attr == "extractall":
            if not any(kw.arg == "filter" for kw in node.keywords):
                self.ast_findings.append((node.lineno, "Potential Zip/Tar Slip (extractall without validation)"))

        if func_name == "getattr" and len(node.args) >= 2:
            if not isinstance(node.args[1], ast.Constant):
                self.ast_findings.append((node.lineno, "Obfuscated Dynamic Call (obfuscated getattr)"))

        if func_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    command_arg = node.args[0] if node.args else next(
                        (arg.value for arg in node.keywords if arg.arg in {"args", "cmd", "command"}),
                        None,
                    )
                    if not self._is_constant_string(command_arg):
                        command_taint = self._taint_info(command_arg, "command")
                        self._record_vulnerable_params(command_arg, "command")
                        if command_arg is not None and self._is_sanitized_expression(
                            command_arg, "command"
                        ):
                            continue
                        source_suffix = f"; source line {command_taint[0]}" if command_taint else ""
                        issue = (
                            f"Command Injection Risk ({func_name} "
                            f"shell=True{source_suffix})"
                        )
                        if command_taint:
                            self._record_taint_flow(
                                command_arg,
                                "command",
                                issue,
                                node.lineno,
                            )
                        self.ast_findings.append((node.lineno, issue))

        subprocess_commands = {
            "subprocess.run", "subprocess.Popen", "subprocess.call",
            "subprocess.check_output", "subprocess.check_call",
        }
        if func_name in subprocess_commands:
            argv = node.args[0] if node.args else next(
                (keyword.value for keyword in node.keywords if keyword.arg in {"args", "cmd"}),
                None,
            )
            is_shell_vector = (
                isinstance(argv, (ast.List, ast.Tuple))
                and len(argv.elts) >= 3
                or isinstance(argv, ast.Name)
                and argv.id in self.shell_command_vectors
            )
            if is_shell_vector and isinstance(argv, (ast.List, ast.Tuple)):
                shell_name = self._constant_value(argv.elts[0])
                shell_flag = self._constant_value(argv.elts[1])
                valid_shells = {"sh", "bash", "/bin/sh", "/bin/bash", "cmd"}
                valid_flags = {"-c", "/c"}
                if isinstance(shell_name, str) and shell_name in valid_shells and isinstance(
                    shell_flag, str
                ) and shell_flag in valid_flags:
                    command_values = argv.elts[2:]
                    command_taints = {
                        taint
                        for item in command_values
                        for taint in self._taint_infos(item, "command")
                    }
                    if command_taints:
                        self._record_vulnerable_params(argv, "command")
                        source_line = min(taint[0] for taint in command_taints)
                        issue = (
                            f"Command Injection Risk ({func_name} shell vector; "
                            f"source line {source_line})"
                        )
                        self._record_taint_flow(argv, "command", issue, node.lineno)
                        self.ast_findings.append((node.lineno, issue))
            elif is_shell_vector and argv is not None:
                command_taints = self._taint_infos(argv, "command")
                if command_taints:
                    self._record_vulnerable_params(argv, "command")
                    source_line = min(taint[0] for taint in command_taints)
                    issue = (
                        f"Command Injection Risk ({func_name} shell vector; "
                        f"source line {source_line})"
                    )
                    self._record_taint_flow(argv, "command", issue, node.lineno)
                    self.ast_findings.append((node.lineno, issue))

        self.generic_visit(node)

    def visit_JoinedStr(self, node: ast.JoinedStr):
        self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp):
        self.generic_visit(node)


def _function_parameter_map(tree: ast.AST) -> dict[str, list[str]]:
    parameters = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            parameters[node.name] = [
                argument.arg for argument in [*node.args.posonlyargs, *node.args.args]
            ]
    return parameters


def _tree_has_jwt_decode(tree: ast.AST) -> bool:
    jwt_modules = {"jwt"}
    decode_functions = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "jwt":
                    jwt_modules.add(alias.asname or "jwt")
        elif isinstance(node, ast.ImportFrom) and node.module == "jwt":
            for alias in node.names:
                if alias.name == "decode":
                    decode_functions.add(alias.asname or alias.name)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name) and node.func.id in decode_functions:
            return True
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "decode"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in jwt_modules
        ):
            return True
    return False


def _summary_snapshot(summaries: dict[str, dict[str, set[str]]]) -> tuple:
    return tuple(
        (function, parameter, tuple(sorted(sinks)))
        for function, params in sorted(summaries.items())
        for parameter, sinks in sorted(params.items())
    )


def _collect_vulnerable_param_summaries(
    tree: ast.AST,
    function_parameters: dict[str, list[str]],
    return_taint_summaries: dict[str, set[str]] | None = None,
    return_taint_sources: dict[str, tuple[int, str]] | None = None,
    return_taint_lines: dict[str, int] | None = None,
) -> dict[str, dict[str, set[str]]]:
    summaries: dict[str, dict[str, set[str]]] = {}
    return_taint_summaries = (
        return_taint_summaries if return_taint_summaries is not None else {}
    )
    return_taint_sources = (
        return_taint_sources if return_taint_sources is not None else {}
    )
    return_taint_lines = (
        return_taint_lines if return_taint_lines is not None else {}
    )
    for _ in range(len(function_parameters) + 1):
        before = _summary_snapshot(summaries)
        return_before = (
            tuple(
                (name, tuple(sorted(parameters)))
                for name, parameters in sorted(return_taint_summaries.items())
            ),
            tuple(sorted(return_taint_sources.items())),
            tuple(sorted(return_taint_lines.items())),
        )
        collector = PythonSecurityASTVisitor(
            vulnerable_params=summaries,
            function_parameters=function_parameters,
            collect_summaries=True,
            return_taint_summaries=return_taint_summaries,
            return_taint_sources=return_taint_sources,
            return_taint_lines=return_taint_lines,
        )
        collector.visit(tree)
        return_after = (
            tuple(
                (name, tuple(sorted(parameters)))
                for name, parameters in sorted(return_taint_summaries.items())
            ),
            tuple(sorted(return_taint_sources.items())),
            tuple(sorted(return_taint_lines.items())),
        )
        if _summary_snapshot(summaries) == before and return_after == return_before:
            break
    return summaries


def _parse_python(
    content: str,
    code_flows: dict[tuple[int, str], list[dict]] | None = None,
    relative_path: str = "",
    custom_sanitizers: set[str] | None = None,
) -> tuple[list[tuple[int, str]], bool]:
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return [], False
    function_parameters = _function_parameter_map(tree)
    has_jwt_decode = _tree_has_jwt_decode(tree)
    return_taint_summaries: dict[str, set[str]] = {}
    return_taint_sources: dict[str, tuple[int, str]] = {}
    return_taint_lines: dict[str, int] = {}
    summaries = _collect_vulnerable_param_summaries(
        tree,
        function_parameters,
        return_taint_summaries,
        return_taint_sources,
        return_taint_lines,
    )
    visitor = PythonSecurityASTVisitor(
        vulnerable_params=summaries,
        function_parameters=function_parameters,
        has_jwt_decode=has_jwt_decode,
        relative_path=relative_path,
        source_text=content,
        return_taint_summaries=return_taint_summaries,
        return_taint_sources=return_taint_sources,
        return_taint_lines=return_taint_lines,
        custom_sanitizers=custom_sanitizers,
    )
    visitor.visit(tree)
    for var_name, lineno in visitor.tainted_paths.items():
        if var_name not in visitor.validated_paths:
            visitor._add_path_finding(lineno)
    if code_flows is not None:
        code_flows.update(visitor.code_flows)
    return _deduplicate_ast_findings(visitor.ast_findings), True


def _finding_category(issue: str) -> str:
    for category in ("SQL Injection", "Command Injection", "Path Traversal", "SSRF"):
        if category.casefold() in issue.casefold():
            return category
    return issue


def _deduplicate_ast_findings(
    findings: list[tuple[int, str]],
) -> list[tuple[int, str]]:
    unique = []
    seen = set()
    for lineno, issue in findings:
        key = (lineno, _finding_category(issue))
        if key not in seen:
            seen.add(key)
            unique.append((lineno, issue))
    return unique


def _deduplicate_findings(findings: list[dict]) -> list[dict]:
    ordered = sorted(
        findings,
        key=lambda f: (
            0
            if "Tree-sitter Taint Flow" in str(f.get("issue", ""))
            else (1 if bool(f.get("code_flow")) else 2)
        ),
    )
    unique = []
    seen = set()
    for finding in ordered:
        key = (
            finding.get("file"),
            finding.get("abs_path"),
            finding.get("line"),
            finding.get("is_binary"),
            _finding_category(str(finding.get("issue", ""))),
        )
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    unique.sort(
        key=lambda f: (
            f.get("file", ""),
            f.get("line", 0),
            f.get("issue", ""),
            f.get("code", ""),
        )
    )
    return unique


def _scan_python_ast(content: str) -> list[tuple[int, str]]:
    return _parse_python(content)[0]


def _python_module_name(root: Path, file_path: Path) -> str:
    relative = file_path.relative_to(root).with_suffix("")
    parts = list(relative.parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _python_import_target(
    module: str,
    level: int,
    current_module: str,
) -> str:
    if not level:
        return module
    package_parts = current_module.split(".")[:-1]
    keep = max(0, len(package_parts) - level + 1)
    prefix = package_parts[:keep]
    if module:
        prefix.extend(module.split("."))
    return ".".join(prefix)


def _ast_assigned_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        return [name for item in target.elts for name in _ast_assigned_names(item)]
    return []


def _expression_names(node: ast.AST | None) -> set[str]:
    if node is None:
        return set()
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}


def _expression_attributes(node: ast.AST | None) -> set[str]:
    if node is None:
        return set()
    return {
        f"self.{item.attr}"
        for item in ast.walk(node)
        if isinstance(item, ast.Attribute)
        and isinstance(item.value, ast.Name)
        and item.value.id == "self"
    }


def _project_sanitizer_sinks(node: ast.AST | None) -> set[str]:
    if isinstance(node, ast.AST) and _is_static_quoted_command_expression(node):
        return {"command"}
    if not isinstance(node, ast.Call):
        return set()
    try:
        name = ast.unparse(node.func)
    except (AttributeError, ValueError):
        return set()
    if name == "shlex.quote":
        return {"command"}
    if name in {
        "bleach.clean", "html.escape", "markupsafe.escape", "markupsafe.Markup",
    }:
        return {"xss"}
    if name.startswith("defusedxml."):
        return {"xml"}
    return set()


def _function_has_path_boundary_check(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    has_resolve = False
    has_startswith = False
    for node in ast.walk(function):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        has_resolve |= node.func.attr == "resolve"
        has_startswith |= node.func.attr == "startswith"
    return has_resolve and has_startswith


def _project_sanitized_for_sink(node: ast.AST | None, sink: str) -> bool:
    return sink in _project_sanitizer_sinks(node)


def _has_framework_route_decorator(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    route_names = {
        "route", "api_route", "get", "post", "put", "patch", "delete",
        "options", "head", "websocket",
    }
    for decorator in function.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        try:
            name = ast.unparse(target).rsplit(".", 1)[-1].lower()
        except (AttributeError, ValueError):
            continue
        if name in route_names:
            return True
    return False


def _framework_route_parameters(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> set[str]:
    path_values = []
    for decorator in function.decorator_list:
        if not isinstance(decorator, ast.Call):
            continue
        target = decorator.func
        try:
            name = ast.unparse(target).rsplit(".", 1)[-1].lower()
        except (AttributeError, ValueError):
            continue
        if name not in {
            "route", "api_route", "get", "post", "put", "patch", "delete",
            "options", "head", "websocket",
        }:
            continue
        values = list(decorator.args)
        values.extend(
            keyword.value for keyword in decorator.keywords
            if keyword.arg in {"path", "rule"}
        )
        path_values.extend(
            value.value
            for value in values
            if isinstance(value, ast.Constant) and isinstance(value.value, str)
        )

    names = set()
    for path in path_values:
        names.update(
            re.findall(r"<(?:[^<>:]+:)?([A-Za-z_]\w*)>", path)
        )
        names.update(
            re.findall(r"\{([A-Za-z_]\w*)(?::[^{}]+)?\}", path)
        )
    if any(isinstance(p, str) and p.startswith("/") for p in path_values):
        for argument in [
            *function.args.posonlyargs,
            *function.args.args,
            *function.args.kwonlyargs,
        ]:
            if not _is_framework_injected_parameter(argument):
                names.add(argument.arg)
    return names


def _is_framework_injected_parameter(
    argument: ast.arg,
    default: ast.AST | None = None,
) -> bool:
    if argument.annotation is not None:
        for child in ast.walk(argument.annotation):
            if isinstance(child, (ast.Name, ast.Attribute)) and (
                ast.unparse(child).rsplit(".", 1)[-1] in {"Request", "Response"}
            ):
                return True
            if isinstance(child, ast.Constant) and isinstance(child.value, str):
                if child.value.rsplit(".", 1)[-1] in {"Request", "Response"}:
                    return True
    return any(
        isinstance(child, ast.Call)
        and isinstance(child.func, (ast.Name, ast.Attribute))
        and ast.unparse(child.func).rsplit(".", 1)[-1] == "Depends"
        for value in (argument.annotation, default)
        if value is not None
        for child in ast.walk(value)
    )


def _is_external_input(node: ast.AST | None) -> bool:
    if node is None:
        return False
    for item in ast.walk(node):
        if isinstance(item, ast.Call):
            name = (
                item.func.id
                if isinstance(item.func, ast.Name)
                else ""
            )
            if name in {"input"}:
                return True
        if isinstance(item, ast.Attribute):
            resolved = ast.unparse(item)
            if resolved == "sys.argv" or re.match(
                r"(?:flask\.)?(?:request|req)\.[A-Za-z_]\w*",
                resolved,
            ):
                return True
        if isinstance(item, ast.Subscript):
            value = ast.unparse(item.value)
            if value == "sys.argv" or re.match(
                r"(?:flask\.)?(?:request|req)\.[A-Za-z_]\w*",
                value,
            ):
                return True
    return False


def _sink_arguments(call: ast.Call, resolved_name: str) -> tuple[str, list[ast.AST]]:
    lowered = resolved_name.lower()
    if lowered.endswith((".execute", ".executemany")):
        sink = "sql"
        indexes = [0]
    elif lowered.endswith((".raw", ".extra")):
        sink = "orm"
        indexes = [0]
        if lowered.endswith(".extra"):
            return sink, [
                *call.args[:2],
                *(
                    keyword.value for keyword in call.keywords
                    if keyword.arg in {"where", "select", "tables"}
                ),
            ]
    elif lowered.rsplit(".", 1)[-1] == "rawsql":
        sink = "orm"
        indexes = [0]
    elif lowered in {
        "text", "sqlalchemy.text", "sqlalchemy.sql.text",
        "sqlalchemy.sql.expression.text",
    } or lowered.startswith("sqlalchemy.") and lowered.endswith(".text"):
        sink = "sql"
        indexes = [0]
    elif (
        lowered.endswith((".filter", ".exclude"))
        and ".objects." in lowered
        and any(keyword.arg is None for keyword in call.keywords)
    ):
        sink = "orm"
        indexes = []
    elif lowered == "os.system" or lowered.endswith(".system"):
        sink = "command"
        indexes = [0]
    elif lowered.startswith("subprocess."):
        sink = "command"
        indexes = [0]
    elif lowered in {"open", "io.open", "os.open"}:
        sink = "path"
        indexes = [0]
    elif lowered.endswith(".open"):
        sink = "path"
        indexes = []
    elif lowered.endswith((
        ".read_text", ".read_bytes", ".write_text", ".write_bytes",
        ".read", ".write", ".read_text_async",
    )):
        sink = "path"
        indexes = []
    elif lowered in {
        "send_file",
        "flask.send_file",
        "werkzeug.utils.send_file",
        "fileresponse",
        "starlette.responses.fileresponse",
        "fastapi.responses.fileresponse",
    } or lowered.endswith(".fileresponse"):
        sink = "path"
        indexes = [0]
    elif lowered.startswith(("requests.", "httpx.", "aiohttp.")):
        sink = "ssrf"
        indexes = [1 if lowered.endswith(".request") else 0]
    elif lowered == "urllib.request.urlopen":
        sink = "ssrf"
        indexes = [0]
    elif lowered in {"eval", "exec", "builtins.eval", "builtins.exec"}:
        sink = "code"
        indexes = [0]
    elif lowered in {"redirect", "flask.redirect"} or lowered.endswith(".redirect"):
        sink = "redirect"
        indexes = [0]
    elif lowered in {"render_template_string", "flask.render_template_string"}:
        sink = "ssti"
        indexes = [0]
    elif lowered in {
        "pickle.loads", "pickle.load", "cpickle.loads", "cpickle.load",
        "marshal.loads", "marshal.load",
    }:
        sink = "deserialize"
        indexes = [0]
    elif lowered in {
        "xml.etree.elementtree.fromstring",
        "xml.etree.celementtree.fromstring",
        "lxml.etree.fromstring",
    }:
        sink = "xml"
        indexes = [0]
    else:
        return "", []

    arguments = [call.args[index] for index in indexes if index < len(call.args)]
    if sink == "path" and isinstance(call.func, ast.Attribute):
        if not indexes:
            arguments.insert(0, call.func.value)
    if not arguments:
        if sink == "orm" and lowered.endswith((".filter", ".exclude")):
            return sink, [
                keyword.value for keyword in call.keywords
                if keyword.arg is None
            ]
        keyword_names = {
            "sql": {"sql", "query"},
            "command": {"args", "cmd", "command"},
            "path": {"file", "file_path", "filename", "path", "path_or_file"},
            "ssrf": {"url"},
            "code": {"source", "expression"},
            "redirect": {"location"},
            "ssti": {"source", "template"},
            "deserialize": {"data", "file"},
            "xml": {"text", "source"},
            "orm": {"raw", "where", "select", "query"},
        }[sink]
        arguments = [keyword.value for keyword in call.keywords if keyword.arg in keyword_names]
    return sink, arguments


def _function_parameters(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    parameters = [
        argument.arg
        for argument in [
            *node.args.posonlyargs,
            *node.args.args,
            *node.args.kwonlyargs,
        ]
    ]
    if node.args.vararg:
        parameters.append(node.args.vararg.arg)
    if node.args.kwarg:
        parameters.append(node.args.kwarg.arg)
    return parameters


def _function_parameter_origins(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> dict[str, set[str]]:
    parameters = _function_parameters(function)
    origins = {parameter: {parameter} for parameter in parameters}
    for _ in range(len(function.body) + 1):
        changed = False
        for statement in ast.walk(function):
            if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
                continue
            value = statement.value
            propagated = set().union(*(
                origins.get(name, set())
                for name in _expression_names(value)
            ))
            if not propagated:
                continue
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            for target in targets:
                for name in _ast_assigned_names(target):
                    if not propagated.issubset(origins.get(name, set())):
                        origins.setdefault(name, set()).update(propagated)
                        changed = True
        if not changed:
            break
    return origins


def _function_sanitized_values(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> dict[str, set[str]]:
    sanitized: dict[str, set[str]] = {}
    for _ in range(len(function.body) + 1):
        changed = False
        for statement in ast.walk(function):
            if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
                continue
            value = statement.value
            sinks = _project_sanitizer_sinks(value)
            if isinstance(value, ast.Name):
                sinks = sanitized.get(value.id, set())
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            for target in targets:
                for name in _ast_assigned_names(target):
                    if sinks:
                        if sanitized.get(name) != sinks:
                            sanitized[name] = set(sinks)
                            changed = True
                    elif name in sanitized:
                        del sanitized[name]
                        changed = True
        if not changed:
            break
    return sanitized


def _call_argument_for_parameter(
    call: ast.Call,
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    parameter: str,
) -> ast.AST | None:
    for keyword in call.keywords:
        if keyword.arg == parameter:
            return keyword.value
    parameters = _function_parameters(function)
    if parameter not in parameters:
        return None
    bound_offset = (
        1
        if isinstance(call.func, ast.Attribute)
        and parameters
        and parameters[0] in {"self", "cls"}
        else 0
    )
    index = parameters.index(parameter) - bound_offset
    return call.args[index] if 0 <= index < len(call.args) else None


def _project_calls_reaching_expression(
    path: Path,
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    expression: ast.AST | None,
    resolve_project_call,
) -> list[ast.Call]:
    needed_names = _expression_names(expression)
    if not needed_names:
        return []

    assignments = [
        node for node in ast.walk(function)
        if isinstance(node, (ast.Assign, ast.AnnAssign))
    ]
    traced_calls = []
    visited_assignments: set[int] = set()
    changed = True
    while changed:
        changed = False
        for statement in reversed(assignments):
            if id(statement) in visited_assignments:
                continue
            targets = (
                statement.targets
                if isinstance(statement, ast.Assign)
                else [statement.target]
            )
            target_names = set().union(*(
                set(_ast_assigned_names(target)) for target in targets
            ))
            if not target_names.intersection(needed_names):
                continue

            visited_assignments.add(id(statement))
            value = statement.value
            if value is None:
                continue
            needed_names.update(_expression_names(value))
            traced_calls.extend(
                node
                for node in ast.walk(value)
                if isinstance(node, ast.Call)
                and resolve_project_call(path, node) is not None
            )
            changed = True

    return sorted(
        set(traced_calls),
        key=lambda call: (call.lineno, call.col_offset),
    )


def _cross_file_python_findings(
    root: Path,
    sources: dict[Path, tuple[str, str]],
    max_depth: int = 5,
) -> list[dict]:
    max_depth = max(1, max_depth)
    parsed: dict[Path, tuple[ast.Module, str]] = {}
    module_paths: dict[str, Path] = {}
    for path, (relative_path, content) in sources.items():
        try:
            tree = ast.parse(content)
        except (SyntaxError, ValueError, RecursionError):
            continue
        parsed[path] = (tree, relative_path)
        module_paths[_python_module_name(root, path)] = path

    if not parsed:
        return []
    if len(parsed) < 2:
        return _class_attribute_taint_findings(sources, parsed)

    def resolve_imported_module(path: Path, module: str) -> Path | None:
        if not module:
            return None
        directory = path.parent
        module_path = Path(*module.split("."))
        while directory == root or root in directory.parents:
            for candidate in (
                directory / module_path.with_suffix(".py"),
                directory / module_path / "__init__.py",
            ):
                if candidate in parsed:
                    return candidate
            if directory == root:
                break
            directory = directory.parent
        return module_paths.get(module)

    function_nodes: dict[tuple[Path, str], ast.FunctionDef | ast.AsyncFunctionDef] = {}
    function_enclosing_class: dict[tuple[Path, str], str | None] = {}
    class_nodes: dict[tuple[Path, str], ast.ClassDef] = {}
    class_methods: dict[tuple[Path, str], dict[str, tuple[Path, str]]] = {}

    for path, (tree, _) in parsed.items():
        def _index_body(body: list[ast.stmt], class_name: str | None = None) -> None:
            for node in body:
                if isinstance(node, ast.ClassDef):
                    class_nodes[(path, node.name)] = node
                    class_methods.setdefault((path, node.name), {})
                    _index_body(node.body, node.name)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qualname = f"{class_name}.{node.name}" if class_name else node.name
                    key = (path, qualname)
                    function_nodes[key] = node
                    function_enclosing_class[key] = class_name
                    if class_name:
                        class_methods.setdefault((path, class_name), {})[node.name] = key

        _index_body(tree.body)

    import_maps: dict[Path, tuple[dict[str, str], dict[str, tuple[str, str]]]] = {}
    for path, (tree, _) in parsed.items():
        current_module = _python_module_name(root, path)
        if path.name == "__init__.py":
            current_module = f"{current_module}.__init__"
        module_aliases: dict[str, str] = {}
        function_aliases: dict[str, tuple[str, str]] = {}
        for imported in (
            item for item in ast.walk(tree)
            if isinstance(item, (ast.Import, ast.ImportFrom))
        ):
            if isinstance(imported, ast.Import):
                for alias in imported.names:
                    module_aliases[alias.asname or alias.name.split(".")[0]] = (
                        alias.name if alias.asname else alias.name.split(".")[0]
                    )
            else:
                imported_module = _python_import_target(
                    imported.module or "",
                    imported.level,
                    current_module,
                )
                for alias in imported.names:
                    if alias.name == "*":
                        continue
                    function_aliases[alias.asname or alias.name] = (
                        imported_module,
                        alias.name,
                    )
                    module_aliases[alias.asname or alias.name] = (
                        f"{imported_module}.{alias.name}"
                    )
        import_maps[path] = module_aliases, function_aliases

    def resolve_class_ref(path: Path, node: ast.AST | None) -> tuple[Path, str] | None:
        if node is None:
            return None
        module_aliases, symbol_aliases = import_maps[path]
        if isinstance(node, ast.Name):
            name = node.id
            if (path, name) in class_nodes:
                return path, name
            if name in symbol_aliases:
                module, symbol = symbol_aliases[name]
                target_path = resolve_imported_module(path, module)
                if target_path and (target_path, symbol) in class_nodes:
                    return target_path, symbol
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            module = module_aliases.get(node.value.id)
            target_path = resolve_imported_module(path, module or "")
            if target_path and (target_path, node.attr) in class_nodes:
                return target_path, node.attr
        elif isinstance(node, ast.Subscript):
            return resolve_class_ref(path, node.value)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return resolve_class_ref(path, node.left) or resolve_class_ref(path, node.right)
        return None

    def infer_expr_class(
        path: Path,
        expr: ast.AST | None,
        var_types: dict[str, tuple[Path, str]],
        enclosing_class: str | None = None,
    ) -> tuple[Path, str] | None:
        if expr is None:
            return None
        if isinstance(expr, ast.Call):
            return resolve_class_ref(path, expr.func)
        if isinstance(expr, ast.Name):
            return var_types.get(expr.id)
        if isinstance(expr, ast.BoolOp):
            for val in expr.values:
                inferred = infer_expr_class(path, val, var_types, enclosing_class)
                if inferred is not None:
                    return inferred
        if (
            isinstance(expr, ast.Attribute)
            and isinstance(expr.value, ast.Name)
            and expr.value.id == "self"
            and enclosing_class
        ):
            return class_attr_types.get((path, enclosing_class), {}).get(expr.attr)
        return None

    # Infer module-level variable types and class attribute types (self.repo = ..., constructor DI).
    module_var_types: dict[Path, dict[str, tuple[Path, str]]] = {}
    class_attr_types: dict[tuple[Path, str], dict[str, tuple[Path, str]]] = {}
    for path, (tree, _) in parsed.items():
        mod_types: dict[str, tuple[Path, str]] = {}
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign):
                cls_ref = infer_expr_class(path, stmt.value, mod_types)
                if cls_ref:
                    for target in stmt.targets:
                        for name in _ast_assigned_names(target):
                            mod_types[name] = cls_ref
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                cls_ref = (
                    infer_expr_class(path, stmt.value, mod_types)
                    or resolve_class_ref(path, stmt.annotation)
                )
                if cls_ref:
                    mod_types[stmt.target.id] = cls_ref
        module_var_types[path] = mod_types

    for (path, cls_name), cls_node in class_nodes.items():
        attrs = class_attr_types.setdefault((path, cls_name), {})
        for stmt in cls_node.body:
            if isinstance(stmt, ast.Assign):
                cls_ref = infer_expr_class(path, stmt.value, module_var_types.get(path, {}), cls_name)
                if cls_ref:
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            attrs[target.id] = cls_ref
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                cls_ref = (
                    infer_expr_class(path, stmt.value, module_var_types.get(path, {}), cls_name)
                    or resolve_class_ref(path, stmt.annotation)
                )
                if cls_ref:
                    attrs[stmt.target.id] = cls_ref
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                param_types: dict[str, tuple[Path, str]] = dict(module_var_types.get(path, {}))
                for arg in [*stmt.args.posonlyargs, *stmt.args.args, *stmt.args.kwonlyargs]:
                    cls_ref = resolve_class_ref(path, arg.annotation)
                    if cls_ref:
                        param_types[arg.arg] = cls_ref
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Assign):
                        cls_ref = infer_expr_class(path, sub.value, param_types, cls_name)
                        if cls_ref:
                            for target in sub.targets:
                                if (
                                    isinstance(target, ast.Attribute)
                                    and isinstance(target.value, ast.Name)
                                    and target.value.id == "self"
                                ):
                                    attrs[target.attr] = cls_ref
                                elif isinstance(target, ast.Name):
                                    param_types[target.id] = cls_ref
                    elif isinstance(sub, ast.AnnAssign):
                        cls_ref = (
                            infer_expr_class(path, sub.value, param_types, cls_name)
                            or resolve_class_ref(path, sub.annotation)
                        )
                        if cls_ref:
                            if (
                                isinstance(sub.target, ast.Attribute)
                                and isinstance(sub.target.value, ast.Name)
                                and sub.target.value.id == "self"
                            ):
                                attrs[sub.target.attr] = cls_ref
                            elif isinstance(sub.target, ast.Name):
                                param_types[sub.target.id] = cls_ref

    function_var_types: dict[tuple[Path, str], dict[str, tuple[Path, str]]] = {}
    for key, function in function_nodes.items():
        path, _ = key
        enclosing_class = function_enclosing_class.get(key)
        local_types: dict[str, tuple[Path, str]] = dict(module_var_types.get(path, {}))
        for arg in [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]:
            cls_ref = resolve_class_ref(path, arg.annotation)
            if cls_ref:
                local_types[arg.arg] = cls_ref
        for stmt in ast.walk(function):
            if isinstance(stmt, ast.Assign):
                cls_ref = infer_expr_class(path, stmt.value, local_types, enclosing_class)
                if cls_ref:
                    for target in stmt.targets:
                        for name in _ast_assigned_names(target):
                            local_types[name] = cls_ref
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                cls_ref = (
                    infer_expr_class(path, stmt.value, local_types, enclosing_class)
                    or resolve_class_ref(path, stmt.annotation)
                )
                if cls_ref:
                    local_types[stmt.target.id] = cls_ref
        function_var_types[key] = local_types

    def resolve_receiver_class(
        path: Path,
        expr: ast.AST,
        enclosing_class: str | None = None,
        local_types: dict[str, tuple[Path, str]] | None = None,
    ) -> tuple[Path, str] | None:
        vtypes = local_types if local_types is not None else module_var_types.get(path, {})
        if isinstance(expr, ast.Name):
            if expr.id == "self" and enclosing_class:
                return path, enclosing_class
            if expr.id in vtypes:
                return vtypes[expr.id]
            return resolve_class_ref(path, expr)
        if isinstance(expr, ast.Call):
            return resolve_class_ref(path, expr.func)
        if isinstance(expr, ast.Attribute):
            owner_cls = resolve_receiver_class(path, expr.value, enclosing_class, vtypes)
            if owner_cls is not None:
                return class_attr_types.get(owner_cls, {}).get(expr.attr)
        return None

    def resolve_project_call(
        path: Path,
        call: ast.Call,
        enclosing_class: str | None = None,
        local_types: dict[str, tuple[Path, str]] | None = None,
    ) -> tuple[Path, str] | None:
        module_aliases, function_aliases = import_maps[path]
        if isinstance(call.func, ast.Name):
            name = call.func.id
            if name in function_aliases:
                module, function_name = function_aliases[name]
                target_path = resolve_imported_module(path, module)
                if target_path and (target_path, function_name) in function_nodes:
                    return target_path, function_name
                return (target_path, function_name) if target_path else None
            if (path, name) in function_nodes:
                return path, name
        if isinstance(call.func, ast.Attribute):
            owner_cls = resolve_receiver_class(
                path, call.func.value, enclosing_class, local_types
            )
            if owner_cls is not None:
                method_key = class_methods.get(owner_cls, {}).get(call.func.attr)
                if method_key is not None:
                    return method_key
            if isinstance(call.func.value, ast.Name):
                module = module_aliases.get(call.func.value.id)
                target_path = resolve_imported_module(path, module or "")
                if target_path:
                    return target_path, call.func.attr
            try:
                call_name = ast.unparse(call.func)
            except (AttributeError, ValueError):
                return None
            if call_name.count(".") >= 1:
                module, function_name = call_name.rsplit(".", 1)
                target_path = resolve_imported_module(path, module)
                if target_path:
                    return target_path, function_name
        return None

    def _local_http_clients(
        path: Path,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> set[str]:
        clients: set[str] = set()
        http_ctors = {
            "requests.Session", "httpx.Client", "httpx.AsyncClient",
            "aiohttp.ClientSession", "Client", "AsyncClient", "ClientSession",
        }

        def is_http_ctor(expr: ast.AST | None) -> bool:
            if not isinstance(expr, ast.Call):
                return False
            try:
                return ast.unparse(expr.func) in http_ctors
            except (AttributeError, ValueError):
                return False

        for node in ast.walk(function):
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if isinstance(item.optional_vars, ast.Name) and is_http_ctor(item.context_expr):
                        clients.add(item.optional_vars.id)
            elif isinstance(node, ast.Assign) and is_http_ctor(node.value):
                for target in node.targets:
                    for name in _ast_assigned_names(target):
                        clients.add(name)
                    if (
                        isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and target.value.id == "self"
                    ):
                        clients.add(f"self.{target.attr}")
            elif isinstance(node, ast.AnnAssign) and is_http_ctor(node.value):
                for name in _ast_assigned_names(node.target):
                    clients.add(name)
        return clients

    def _sink_for_call(
        call: ast.Call,
        resolved_name: str,
        http_clients: set[str],
    ) -> tuple[str, list[ast.AST]]:
        sink, args = _sink_arguments(call, resolved_name)
        if sink:
            return sink, args
        if isinstance(call.func, ast.Attribute):
            http_methods = {"get", "post", "put", "delete", "patch", "head", "request", "options"}
            if call.func.attr.lower() in http_methods:
                try:
                    receiver_name = ast.unparse(call.func.value)
                except (AttributeError, ValueError):
                    receiver_name = ""
                is_chained_ctor = (
                    isinstance(call.func.value, ast.Call)
                    and _resolve_ast_name(call.func.value.func)
                    in {
                        "requests.Session", "httpx.Client", "httpx.AsyncClient",
                        "aiohttp.ClientSession", "Client", "AsyncClient", "ClientSession",
                    }
                )
                if receiver_name in http_clients or is_chained_ctor:
                    idx = 1 if call.func.attr.lower() == "request" else 0
                    url_args = [call.args[idx]] if idx < len(call.args) else []
                    if not url_args:
                        url_args = [kw.value for kw in call.keywords if kw.arg == "url"]
                    return "ssrf", url_args
        return "", []

    # Step 1: Collect direct return-value summaries (parameter -> return and external source -> return).
    # return_param_summaries[key] = dict[param_name, tuple[return_line, return_code, chain_tuple]]
    return_param_summaries: dict[
        tuple[Path, str],
        dict[str, tuple[int, str, tuple[tuple[Path, str], ...]]],
    ] = {}
    return_source_summaries: dict[
        tuple[Path, str],
        tuple[Path, int, int, str, tuple[tuple[Path, str], ...]],
    ] = {}

    for key, function in function_nodes.items():
        path, _ = key
        parameter_origins = _function_parameter_origins(function)
        parameter_sanitizers = _function_sanitized_values(function)
        for stmt in ast.walk(function):
            if not isinstance(stmt, ast.Return) or stmt.value is None:
                continue
            try:
                ret_code = (
                    ast.get_source_segment(sources[path][1], stmt)
                    or ast.unparse(stmt)
                )
            except (AttributeError, ValueError):
                ret_code = ""
            if _project_sanitizer_sinks(stmt.value):
                continue
            if _is_external_input(stmt.value) and key not in return_source_summaries:
                return_source_summaries[key] = (
                    path,
                    getattr(stmt.value, "lineno", stmt.lineno),
                    stmt.lineno,
                    ret_code,
                    (key,),
                )
            for name in _expression_names(stmt.value):
                if parameter_sanitizers.get(name):
                    continue
                for param in parameter_origins.get(name, set()):
                    return_param_summaries.setdefault(key, {}).setdefault(
                        param,
                        (stmt.lineno, ret_code, (key,)),
                    )

    # Propagate return-value summaries across multi-hop calls (max_depth, cycle-safe).
    for _ in range(max_depth):
        ret_changed = False
        for caller_key, function in function_nodes.items():
            path, _ = caller_key
            enclosing_class = function_enclosing_class.get(caller_key)
            local_types = function_var_types.get(caller_key, {})
            parameter_origins = _function_parameter_origins(function)
            parameter_sanitizers = _function_sanitized_values(function)

            # Propagate return-taint through local assignments inside caller_key.
            for _inner in range(len(function.body) + 1):
                inner_changed = False
                for stmt in ast.walk(function):
                    if not isinstance(stmt, (ast.Assign, ast.AnnAssign)) or stmt.value is None:
                        continue
                    targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                    for call in (c for c in ast.walk(stmt.value) if isinstance(c, ast.Call)):
                        callee_key = resolve_project_call(path, call, enclosing_class, local_types)
                        if callee_key is None or callee_key not in function_nodes:
                            continue
                        callee_fn = function_nodes[callee_key]
                        for param, (_rl, _rc, chain) in return_param_summaries.get(callee_key, {}).items():
                            if caller_key in chain or len(chain) >= max_depth:
                                continue
                            arg = _call_argument_for_parameter(call, callee_fn, param)
                            if arg is None or _project_sanitizer_sinks(arg):
                                continue
                            arg_origins = set().union(*(
                                parameter_origins.get(n, set())
                                for n in _expression_names(arg)
                                if not parameter_sanitizers.get(n)
                            ))
                            if arg_origins:
                                for target in targets:
                                    for name in _ast_assigned_names(target):
                                        if not arg_origins.issubset(parameter_origins.get(name, set())):
                                            parameter_origins.setdefault(name, set()).update(arg_origins)
                                            inner_changed = True
                if not inner_changed:
                    break

            for stmt in ast.walk(function):
                if not isinstance(stmt, ast.Return) or stmt.value is None:
                    continue
                if _project_sanitizer_sinks(stmt.value):
                    continue
                try:
                    ret_code = (
                        ast.get_source_segment(sources[path][1], stmt)
                        or ast.unparse(stmt)
                    )
                except (AttributeError, ValueError):
                    ret_code = ""
                for call in (c for c in ast.walk(stmt.value) if isinstance(c, ast.Call)):
                    callee_key = resolve_project_call(path, call, enclosing_class, local_types)
                    if callee_key is None or callee_key not in function_nodes:
                        continue
                    callee_fn = function_nodes[callee_key]
                    if callee_key in return_source_summaries and caller_key not in return_source_summaries:
                        src_path, src_line, _crl, _crc, chain = return_source_summaries[callee_key]
                        if caller_key not in chain and len(chain) < max_depth:
                            return_source_summaries[caller_key] = (
                                src_path, src_line, stmt.lineno, ret_code, (caller_key, *chain),
                            )
                            ret_changed = True
                    for param, (_rl, _rc, chain) in return_param_summaries.get(callee_key, {}).items():
                        if caller_key in chain or len(chain) >= max_depth:
                            continue
                        arg = _call_argument_for_parameter(call, callee_fn, param)
                        if arg is None or _project_sanitizer_sinks(arg):
                            continue
                        for n in _expression_names(arg):
                            if parameter_sanitizers.get(n):
                                continue
                            for src_param in parameter_origins.get(n, set()):
                                if src_param not in return_param_summaries.get(caller_key, {}):
                                    return_param_summaries.setdefault(caller_key, {})[src_param] = (
                                        stmt.lineno, ret_code, (caller_key, *chain),
                                    )
                                    ret_changed = True
                for name in _expression_names(stmt.value):
                    if parameter_sanitizers.get(name):
                        continue
                    for src_param in parameter_origins.get(name, set()):
                        if src_param not in return_param_summaries.get(caller_key, {}):
                            return_param_summaries.setdefault(caller_key, {})[src_param] = (
                                stmt.lineno, ret_code, (caller_key,),
                            )
                            ret_changed = True
        if not ret_changed:
            break

    def _enriched_parameter_origins(
        key: tuple[Path, str],
        function: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> dict[str, set[str]]:
        path, _ = key
        enclosing_class = function_enclosing_class.get(key)
        local_types = function_var_types.get(key, {})
        origins = _function_parameter_origins(function)
        sanitized = _function_sanitized_values(function)
        for _ in range(len(function.body) + 1):
            changed = False
            for stmt in ast.walk(function):
                if not isinstance(stmt, (ast.Assign, ast.AnnAssign)) or stmt.value is None:
                    continue
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                propagated: set[str] = set()
                for n in _expression_names(stmt.value):
                    propagated.update(origins.get(n, set()))
                for call in (c for c in ast.walk(stmt.value) if isinstance(c, ast.Call)):
                    callee_key = resolve_project_call(path, call, enclosing_class, local_types)
                    if callee_key is None or callee_key not in function_nodes:
                        continue
                    callee_fn = function_nodes[callee_key]
                    for param in return_param_summaries.get(callee_key, {}):
                        arg = _call_argument_for_parameter(call, callee_fn, param)
                        if arg is None or _project_sanitizer_sinks(arg):
                            continue
                        for n in _expression_names(arg):
                            if not sanitized.get(n):
                                propagated.update(origins.get(n, set()))
                if propagated:
                    for target in targets:
                        for name in _ast_assigned_names(target):
                            if not propagated.issubset(origins.get(name, set())):
                                origins.setdefault(name, set()).update(propagated)
                                changed = True
            if not changed:
                break
        return origins

    # Step 2: Collect direct sink summaries for every function/method.
    summaries: dict[
        tuple[Path, str],
        list[tuple[str, str, Path, int, str, tuple[tuple[Path, str], ...]]],
    ] = {}
    for key, function in function_nodes.items():
        path, _ = key
        parameter_origins = _enriched_parameter_origins(key, function)
        parameter_sanitizers = _function_sanitized_values(function)
        http_clients = _local_http_clients(path, function)
        sink_summaries = []
        for call in (item for item in ast.walk(function) if isinstance(item, ast.Call)):
            try:
                name = ast.unparse(call.func)
                call_code = ast.get_source_segment(sources[path][1], call) or ast.unparse(call)
            except (AttributeError, ValueError):
                continue
            sink, args = _sink_for_call(call, name, http_clients)
            if not sink:
                continue
            if sink == "path" and _function_has_path_boundary_check(function):
                continue
            args = [
                argument
                for argument in args
                if not _project_sanitized_for_sink(argument, sink)
            ]
            used_names = set().union(*(_expression_names(arg) for arg in args))
            used_params = set().union(*(
                parameter_origins.get(name, set())
                for name in used_names
                if sink not in parameter_sanitizers.get(name, set())
            ))
            # Also check direct return-transparent calls nested inside sink args.
            enclosing_class = function_enclosing_class.get(key)
            local_types = function_var_types.get(key, {})
            for arg in args:
                for inner_call in (c for c in ast.walk(arg) if isinstance(c, ast.Call)):
                    callee_key = resolve_project_call(path, inner_call, enclosing_class, local_types)
                    if callee_key is None or callee_key not in function_nodes:
                        continue
                    callee_fn = function_nodes[callee_key]
                    for param in return_param_summaries.get(callee_key, {}):
                        inner_arg = _call_argument_for_parameter(inner_call, callee_fn, param)
                        if inner_arg is None or _project_sanitized_for_sink(inner_arg, sink):
                            continue
                        for n in _expression_names(inner_arg):
                            if sink not in parameter_sanitizers.get(n, set()):
                                used_params.update(parameter_origins.get(n, set()))
            for parameter in used_params:
                sink_summaries.append((
                    parameter,
                    sink,
                    path,
                    call.lineno,
                    call_code,
                    (key,),
                ))
        if sink_summaries:
            summaries[key] = sink_summaries

    # Step 3: Multi-hop fixed-point sink summary propagation (max_depth, cycle-safe).
    for _ in range(max_depth):
        additions: dict[
            tuple[Path, str],
            list[tuple[str, str, Path, int, str, tuple[tuple[Path, str], ...]]],
        ] = {}
        for caller_key, function in function_nodes.items():
            path, _ = caller_key
            enclosing_class = function_enclosing_class.get(caller_key)
            local_types = function_var_types.get(caller_key, {})
            parameter_origins = _enriched_parameter_origins(caller_key, function)
            parameter_sanitizers = _function_sanitized_values(function)
            for call in (item for item in ast.walk(function) if isinstance(item, ast.Call)):
                callee_key = resolve_project_call(path, call, enclosing_class, local_types)
                if callee_key is None:
                    continue
                callee_function = function_nodes.get(callee_key)
                if callee_function is None:
                    continue
                for callee_summary in summaries.get(callee_key, []):
                    parameter, sink, sink_path, sink_line, sink_code, chain = callee_summary
                    if caller_key in chain or len(chain) >= max_depth:
                        continue
                    if sink == "path" and _function_has_path_boundary_check(function):
                        continue
                    argument = _call_argument_for_parameter(
                        call,
                        callee_function,
                        parameter,
                    )
                    if argument is None:
                        continue
                    if _project_sanitized_for_sink(argument, sink) or any(
                        sink in parameter_sanitizers.get(name, set())
                        for name in _expression_names(argument)
                    ):
                        continue
                    source_params = set().union(*(
                        parameter_origins.get(name, set())
                        for name in _expression_names(argument)
                    ))
                    for inner_call in (c for c in ast.walk(argument) if isinstance(c, ast.Call)):
                        inner_key = resolve_project_call(path, inner_call, enclosing_class, local_types)
                        if inner_key is None or inner_key not in function_nodes:
                            continue
                        inner_fn = function_nodes[inner_key]
                        for ret_param in return_param_summaries.get(inner_key, {}):
                            inner_arg = _call_argument_for_parameter(inner_call, inner_fn, ret_param)
                            if inner_arg is None or _project_sanitized_for_sink(inner_arg, sink):
                                continue
                            for n in _expression_names(inner_arg):
                                if sink not in parameter_sanitizers.get(n, set()):
                                    source_params.update(parameter_origins.get(n, set()))
                    for source_parameter in source_params:
                        propagated = (
                            source_parameter,
                            sink,
                            sink_path,
                            sink_line,
                            sink_code,
                            (caller_key, *chain),
                        )
                        if propagated not in summaries.get(caller_key, []) and propagated not in additions.get(caller_key, []):
                            additions.setdefault(caller_key, []).append(propagated)
        if not additions:
            break
        for key, items in additions.items():
            summaries.setdefault(key, []).extend(items)

    # Step 4: Match sources in caller functions against multi-hop summaries.
    results = []
    for caller_key, function in function_nodes.items():
        caller_path, caller_qualname = caller_key
        _tree, caller_relative = parsed[caller_path]
        enclosing_class = function_enclosing_class.get(caller_key)
        local_types = function_var_types.get(caller_key, {})

        def _resolve_in_caller(p: Path, c: ast.Call) -> tuple[Path, str] | None:
            return resolve_project_call(p, c, enclosing_class, local_types)

        tainted_sources: dict[str, tuple[int, str]] = {}
        source_sanitizers: dict[str, set[str]] = {}
        route_parameters = _framework_route_parameters(function)
        for argument in [
            *function.args.posonlyargs,
            *function.args.args,
            *function.args.kwonlyargs,
        ]:
            if (
                argument.arg in route_parameters
                and not _is_framework_injected_parameter(argument)
            ):
                tainted_sources[argument.arg] = (
                    argument.lineno,
                    f"route parameter {argument.arg}",
                )
        for _ in range(len(function.body) + 1):
            changed = False
            for statement in ast.walk(function):
                if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
                    continue
                value = statement.value
                source = next(
                    (
                        tainted_sources[name]
                        for name in _expression_names(value)
                        if name in tainted_sources
                    ),
                    None,
                )
                if source is None and _is_external_input(value):
                    source = (
                        getattr(value, "lineno", statement.lineno),
                        ast.get_source_segment(sources[caller_path][1], value)
                        or ast.unparse(value),
                    )
                if source is None and value is not None:
                    for inner_call in (c for c in ast.walk(value) if isinstance(c, ast.Call)):
                        inner_key = _resolve_in_caller(caller_path, inner_call)
                        if inner_key in return_source_summaries:
                            src_path, src_line, _rl, _rc, _rchain = return_source_summaries[inner_key]
                            source = (
                                inner_call.lineno,
                                ast.get_source_segment(sources[caller_path][1], inner_call)
                                or ast.unparse(inner_call),
                            )
                            break
                if source is None:
                    continue
                sanitized_sinks = _project_sanitizer_sinks(value)
                if isinstance(value, ast.Name):
                    sanitized_sinks = source_sanitizers.get(value.id, set())
                targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                for target in targets:
                    for name in _ast_assigned_names(target):
                        if tainted_sources.get(name) != source:
                            tainted_sources[name] = source
                            changed = True
                        if sanitized_sinks:
                            if source_sanitizers.get(name) != sanitized_sinks:
                                source_sanitizers[name] = set(sanitized_sinks)
                                changed = True
                        elif name in source_sanitizers:
                            del source_sanitizers[name]
                            changed = True
            if not changed:
                break

        for call in (item for item in ast.walk(function) if isinstance(item, ast.Call)):
            target_key = _resolve_in_caller(caller_path, call)
            if target_key is None:
                continue
            target_path, target_function = target_key
            target_sinks = summaries.get(target_key, [])
            if not target_sinks:
                continue
            target_node = function_nodes[target_key]
            try:
                call_code = ast.get_source_segment(sources[caller_path][1], call) or ast.unparse(call)
            except (AttributeError, ValueError):
                call_code = ast.unparse(call)
            for parameter, sink, sink_path, sink_line, sink_code, sink_chain in target_sinks:
                if len(sink_chain) > max_depth:
                    continue
                if sink == "path" and _function_has_path_boundary_check(function):
                    continue
                argument = _call_argument_for_parameter(call, target_node, parameter)
                if argument is None:
                    continue
                if _project_sanitized_for_sink(argument, sink) or (
                    isinstance(argument, ast.Name)
                    and sink in source_sanitizers.get(argument.id, set())
                ):
                    continue
                source = next(
                    (
                        tainted_sources[name]
                        for name in _expression_names(argument)
                        if name in tainted_sources
                    ),
                    None,
                )
                if source is None and _is_external_input(argument):
                    source = (
                        getattr(argument, "lineno", call.lineno),
                        ast.get_source_segment(sources[caller_path][1], argument)
                        or ast.unparse(argument),
                    )
                if source is None or caller_path == sink_path:
                    continue

                sink_relative = parsed[sink_path][1]
                issue_names = {
                    "sql": "SQL Injection Risk",
                    "orm": "ORM Injection Risk",
                    "command": "Command Injection Risk",
                    "path": "Potential Path Traversal",
                    "ssrf": "Potential SSRF",
                    "ssti": "Potential SSTI",
                    "xxe": "XXE Risk",
                    "deserialization": "Insecure Deserialization Risk",
                    "code": "Dangerous Code Execution Risk",
                    "redirect": "Potential Open Redirect",
                }
                source_line, source_code = source
                function_chain = [
                    (caller_path, caller_qualname),
                    *sink_chain,
                ]
                chain_files: list[str] = []
                for fpath, _function_name in function_chain:
                    rel = parsed[fpath][1]
                    if not chain_files or chain_files[-1] != rel:
                        chain_files.append(rel)
                if not chain_files or chain_files[-1] != sink_relative:
                    chain_files.append(sink_relative)
                caller_source_lines = sources[caller_path][1].splitlines()
                source_flow_code = (
                    caller_source_lines[source_line - 1].strip()
                    if 0 < source_line <= len(caller_source_lines)
                    else source_code
                )
                sink_source_lines = sources[sink_path][1].splitlines()
                sink_flow_code = (
                    sink_source_lines[sink_line - 1].strip()
                    if 0 < sink_line <= len(sink_source_lines)
                    else sink_code
                )
                call_flow_code = (
                    caller_source_lines[call.lineno - 1].strip()
                    if 0 < call.lineno <= len(caller_source_lines)
                    else call_code
                )
                caller_helper_calls = _project_calls_reaching_expression(
                    caller_path,
                    function,
                    argument,
                    _resolve_in_caller,
                )
                caller_helper_steps = []
                caller_helper_targets = [
                    (helper_call, target)
                    for helper_call in caller_helper_calls
                    if (
                        target := _resolve_in_caller(
                            caller_path, helper_call
                        )
                    ) is not None
                ]
                for helper_call, helper_target in caller_helper_targets:
                    helper_path, helper_name = helper_target
                    helper_lines = sources[caller_path][1].splitlines()
                    helper_code = (
                        helper_lines[helper_call.lineno - 1].strip()
                        if 0 < helper_call.lineno <= len(helper_lines)
                        else ast.unparse(helper_call)
                    )
                    caller_helper_steps.append({
                        "file": caller_relative,
                        "line": helper_call.lineno,
                        "message": (
                            f"Untrusted data is passed to helper "
                            f"'{helper_name}' that builds the sink value."
                        ),
                        "code": helper_code,
                    })
                intermediate_flow_steps = []
                for from_key, to_key in zip(sink_chain, sink_chain[1:]):
                    from_function = function_nodes.get(from_key)
                    if from_function is None:
                        continue
                    from_cls = function_enclosing_class.get(from_key)
                    from_vtypes = function_var_types.get(from_key, {})
                    transfer_call = next(
                        (
                            item
                            for item in ast.walk(from_function)
                            if isinstance(item, ast.Call)
                            and resolve_project_call(
                                from_key[0], item, from_cls, from_vtypes
                            ) == to_key
                        ),
                        None,
                    )
                    if transfer_call is None:
                        continue
                    transfer_lines = sources[from_key[0]][1].splitlines()
                    transfer_code = (
                        transfer_lines[transfer_call.lineno - 1].strip()
                        if 0 < transfer_call.lineno <= len(transfer_lines)
                        else ast.unparse(transfer_call)
                    )
                    intermediate_flow_steps.append({
                        "file": parsed[from_key[0]][1],
                        "line": transfer_call.lineno,
                        "message": (
                            f"Untrusted data is passed from '{from_key[1]}' "
                            f"to '{to_key[1]}'."
                        ),
                        "code": transfer_code,
                    })
                chain_steps = [
                    f"{parsed[fpath][1]}:{function_name}"
                    for fpath, function_name in function_chain
                ]
                if caller_helper_calls:
                    chain_steps[1:1] = [
                        f"{parsed[helper_path][1]}:{helper_name}"
                        for _helper_call, (helper_path, helper_name)
                        in caller_helper_targets
                    ]
                chain_steps.append(f"{sink_relative}:{sink_line} ({sink_code})")
                chain = " -> ".join(chain_steps)
                try:
                    function_context = ast.get_source_segment(
                        sources[caller_path][1], function
                    ) or ast.unparse(function)
                except (AttributeError, ValueError):
                    function_context = ast.unparse(function)
                results.append({
                    "file": sink_relative,
                    "abs_path": str(sink_path),
                    "line": sink_line,
                    "is_binary": False,
                    "issue": (
                        f"{issue_names.get(sink, f'Potential {sink.upper()} Risk')} (Cross-File Data Flow: "
                        f"{' -> '.join(chain_files)})"
                    ),
                    "code": sink_flow_code[:500],
                    "context": (
                        "Cross-file data flow:\n"
                        f"Source {caller_relative}:{source_line}: {source_code}\n"
                        f"Call {caller_relative}:{call.lineno}: {call_code}\n"
                        f"Function chain: {' -> '.join(chain_steps)}"
                        f"\nTarget sink {sink_relative}:{sink_line}: {sink_code}"
                    ),
                    "code_flow": [
                        {
                            "file": caller_relative,
                            "line": source_line,
                            "message": "Untrusted data enters the program.",
                            "code": source_flow_code,
                        },
                        *caller_helper_steps,
                        {
                            "file": caller_relative,
                            "line": call.lineno,
                            "message": (
                                "Untrusted data is passed to a function "
                                "that propagates it."
                            ),
                            "code": call_flow_code,
                        },
                        *intermediate_flow_steps,
                        {
                            "file": sink_relative,
                            "line": sink_line,
                            "message": (
                                "Untrusted data reaches a security-sensitive sink."
                            ),
                            "code": sink_flow_code,
                        },
                    ],
                    "function_context": function_context[:1500],
                    "call_chain": chain,
                    "encoding": "utf-8",
                })
    results.extend(_class_attribute_taint_findings(sources, parsed))
    return results


def _class_attribute_taint_findings(
    sources: dict[Path, tuple[str, str]],
    parsed: dict[Path, tuple[ast.Module, str]],
) -> list[dict]:
    findings = []
    issue_names = {
        "sql": "SQL Injection Risk",
        "orm": "ORM Injection Risk",
        "command": "Command Injection Risk",
        "path": "Potential Path Traversal",
        "ssrf": "Potential SSRF",
        "code": "Dangerous Code Execution Risk",
        "redirect": "Potential Open Redirect",
        "ssti": "Potential SSTI",
        "deserialize": "Unsafe Deserialization",
        "xml": "XXE Risk",
    }

    for path, (tree, relative_path) in parsed.items():
        source_text = sources[path][1]
        for class_node in (
            node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)
        ):
            methods = [
                node for node in class_node.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            attribute_sources: dict[
                str,
                list[tuple[str, int, str, int, str, set[str]]],
            ] = {}
            for method in methods:
                local_sources: dict[str, tuple[int, str]] = {}
                local_sanitizers: dict[str, set[str]] = {}
                handler = (
                    method.name in {"handler", "async_handler"}
                    or method.name.endswith(("_handler", "_endpoint", "_route"))
                    or any(
                        re.search(
                            r"\b(?:route|api_route|get|post|put|patch|delete)\b",
                            ast.unparse(decorator),
                            re.IGNORECASE,
                        )
                        for decorator in method.decorator_list
                    )
                )
                for argument in _function_parameters(method):
                    if argument in {"self", "cls"}:
                        continue
                    if handler or re.search(
                        r"(?:user_input|request_data|payload|input_value)",
                        argument,
                        re.IGNORECASE,
                    ):
                        argument_node = next(
                            (
                                item for item in [
                                    *method.args.posonlyargs,
                                    *method.args.args,
                                    *method.args.kwonlyargs,
                                ]
                                if item.arg == argument
                            ),
                            None,
                        )
                        local_sources[argument] = (
                            getattr(argument_node, "lineno", method.lineno),
                            f"parametre {argument}",
                        )

                for _ in range(len(method.body) + 1):
                    changed = False
                    for statement in ast.walk(method):
                        if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
                            continue
                        value = statement.value
                        source = next(
                            (
                                local_sources[name]
                                for name in _expression_names(value)
                                if name in local_sources
                            ),
                            None,
                        )
                        if source is None and _is_external_input(value):
                            source = (
                                getattr(value, "lineno", statement.lineno),
                                ast.get_source_segment(source_text, value)
                                or ast.unparse(value),
                            )
                        if source is None:
                            continue
                        sanitized_sinks = _project_sanitizer_sinks(value)
                        if isinstance(value, ast.Name):
                            sanitized_sinks = local_sanitizers.get(value.id, set())
                        targets = (
                            statement.targets
                            if isinstance(statement, ast.Assign)
                            else [statement.target]
                        )
                        for target in targets:
                            if (
                                isinstance(target, ast.Attribute)
                                and isinstance(target.value, ast.Name)
                                and target.value.id == "self"
                            ):
                                attr = f"self.{target.attr}"
                                item = (
                                    method.name,
                                    source[0],
                                    source[1],
                                    getattr(target, "lineno", statement.lineno),
                                    ast.get_source_segment(
                                        source_text, target
                                    ) or ast.unparse(target),
                                    set(sanitized_sinks),
                                )
                                values = attribute_sources.setdefault(attr, [])
                                if item not in values:
                                    values.append(item)
                                    changed = True
                            for name in _ast_assigned_names(target):
                                if local_sources.get(name) != source:
                                    local_sources[name] = source
                                    changed = True
                                if sanitized_sinks:
                                    if local_sanitizers.get(name) != sanitized_sinks:
                                        local_sanitizers[name] = set(sanitized_sinks)
                                        changed = True
                                elif name in local_sanitizers:
                                    del local_sanitizers[name]
                                    changed = True
                    if not changed:
                        break

            if not attribute_sources:
                continue
            for method in methods:
                for call in (item for item in ast.walk(method) if isinstance(item, ast.Call)):
                    try:
                        resolved_name = ast.unparse(call.func)
                    except (AttributeError, ValueError):
                        continue
                    sink, arguments = _sink_arguments(call, resolved_name)
                    if not sink:
                        continue
                    for argument in arguments:
                        if _project_sanitized_for_sink(argument, sink):
                            continue
                        for attribute in _expression_attributes(argument):
                            for (
                                setter_name,
                                source_line,
                                source_code,
                                attribute_line,
                                attribute_code,
                                sanitized_sinks,
                            ) in attribute_sources.get(
                                attribute,
                                [],
                            ):
                                if sink in sanitized_sinks:
                                    continue
                                call_code = (
                                    ast.get_source_segment(source_text, call)
                                    or ast.unparse(call)
                                )
                                source_lines = source_text.splitlines()
                                source_flow_code = (
                                    source_lines[source_line - 1].strip()
                                    if 0 < source_line <= len(source_lines)
                                    else source_code
                                )
                                attribute_flow_code = (
                                    source_lines[attribute_line - 1].strip()
                                    if 0 < attribute_line <= len(source_lines)
                                    else attribute_code
                                )
                                sink_flow_code = (
                                    source_lines[call.lineno - 1].strip()
                                    if 0 < call.lineno <= len(source_lines)
                                    else call_code
                                )
                                try:
                                    function_context = (
                                        ast.get_source_segment(source_text, method)
                                        or ast.unparse(method)
                                    )
                                except (AttributeError, ValueError):
                                    function_context = ast.unparse(method)
                                findings.append({
                                    "file": relative_path,
                                    "abs_path": str(path),
                                    "line": call.lineno,
                                    "is_binary": False,
                                    "issue": (
                                        f"{issue_names[sink]} (Intra-Class Data Flow: "
                                        f"{class_node.name}.{setter_name} -> "
                                        f"{class_node.name}.{method.name})"
                                    ),
                                    "code": call_code[:500],
                                    "context": (
                                        "Intra-class taint flow:\n"
                                        f"Source {relative_path}:{source_line}: {source_code}\n"
                                        f"Target sink {relative_path}:{call.lineno}: {call_code}"
                                    ),
                                    "code_flow": [
                                        {
                                            "file": relative_path,
                                            "line": source_line,
                                            "message": (
                                                "Untrusted data enters the program."
                                            ),
                                            "code": source_flow_code,
                                        },
                                        {
                                            "file": relative_path,
                                            "line": attribute_line,
                                            "message": (
                                                "Untrusted data is stored in a "
                                                "class attribute."
                                            ),
                                            "code": attribute_flow_code,
                                        },
                                        {
                                            "file": relative_path,
                                            "line": call.lineno,
                                            "message": (
                                                "Untrusted data reaches a "
                                                "security-sensitive sink."
                                            ),
                                            "code": sink_flow_code,
                                        },
                                    ],
                                    "function_context": function_context[:1500],
                                    "call_chain": (
                                        f"{relative_path}:{class_node.name}.{setter_name} -> "
                                        f"{relative_path}:{class_node.name}.{method.name} -> "
                                        f"{relative_path}:{call.lineno} ({call_code})"
                                    ),
                                    "encoding": "utf-8",
                                })
    return findings
