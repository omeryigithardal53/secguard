"""Tree-sitter taint analysis and JavaScript/TypeScript cross-file helpers."""

from concurrent.futures import Future
from copy import deepcopy
import re
from pathlib import Path
from threading import Lock

try:
    from tree_sitter import Language, Parser
except ImportError:
    Language = Parser = None

try:
    import tree_sitter_c
except ImportError:
    tree_sitter_c = None

try:
    import tree_sitter_javascript
except ImportError:
    tree_sitter_javascript = None

try:
    import tree_sitter_php
except ImportError:
    tree_sitter_php = None

try:
    import tree_sitter_typescript
except ImportError:
    tree_sitter_typescript = None

_JS_EXTENSIONS = {
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
}
_TS_EXTENSIONS = {".ts", ".tsx", ".mts", ".cts"}
_C_EXTENSIONS = {".c", ".h", ".cpp", ".cc", ".hpp"}

_TREE_SITTER_SOURCES = re.compile(
    r"""(?:\b(?:req|request)\s*\.\s*(?:query|params|body|file|GET|POST)|"""
    r"""\bfile\s*\.\s*(?:buffer|path)\b|"""
    r"""\bprocess\s*\.\s*argv\b|\bsys\s*\.\s*argv\b|\binput\s*\(|"""
    r"""\$_(?:GET|POST|REQUEST|COOKIE)\b|\bargv\s*\[|"""
    r"""\bgetenv\s*\()""",
    re.IGNORECASE,
)
_TREE_SITTER_SANITIZERS = re.compile(
    r"""(?:DOMPurify\s*\.\s*sanitize|escapeHtml|escapeshellarg|"""
    r"""html\s*\.\s*escape|bleach\s*\.\s*clean|markupsafe\s*\.\s*escape|"""
    r"""shlex\s*\.\s*quote|defusedxml(?:\.[A-Za-z_]\w*)*)\s*\(""",
    re.IGNORECASE,
)
_JS_TAINT_FAST_REJECT = re.compile(
    r"\b(?:req|request)\s*\.|\b(?:params|query|body|headers|cookies)\b|"
    r"\b(?:location|document|window)\b|\bprocess\s*\.\s*(?:argv|env)\b|"
    r"\b(?:pug\s*\.\s*compile|ejs\s*\.\s*render|"
    r"handlebars\s*\.\s*compile|nunjucks\s*\.\s*renderString)\b|"
    r"\bimport\s+|\brequire\s*\(",
    re.IGNORECASE,
)
_CROSS_FILE_JS_CANDIDATE = re.compile(
    r"\b(?:req|request)\s*\.|\b(?:params|query|body|headers|cookies)\b|"
    r"\b(?:parseXml(?:String)?|XML_PARSE_NOENT|noent)\b|"
    r"\b(?:location|document|window)\b|\bprocess\s*\.\s*(?:argv|env)\b|"
    r"\bimport\s+|\brequire\s*\(|"
    r"\b(?:eval|Function|exec|execSync|spawn|spawnSync|execFile|"
    r"pug\s*\.\s*compile|ejs\s*\.\s*render|"
    r"handlebars\s*\.\s*compile|nunjucks\s*\.\s*renderString|"
    r"readFile|readFileSync|createReadStream|sendFile|insertAdjacentHTML|"
    r"dangerouslySetInnerHTML|innerHTML|query|execute|executemany|rawQuery)\b",
    re.IGNORECASE,
)
_JS_SSRF_SINKS = frozenset({
    "fetch",
    "axios",
    "axios.get",
    "axios.post",
    "axios.put",
    "axios.delete",
    "axios.request",
    "request",
    "request.get",
    "request.post",
    "request.put",
    "request.delete",
    "request.request",
    "http.get",
    "https.get",
    "got",
    "superagent",
    "superagent.get",
    "superagent.post",
    "superagent.put",
    "superagent.delete",
})
_JS_TEMPLATE_SINKS = frozenset({
    "pug.compile",
    "ejs.render",
    "handlebars.compile",
    "nunjucks.renderString",
})
_JS_VM_SINKS = frozenset({
    "vm.runInNewContext",
    "vm.runInThisContext",
    "runInNewContext",
    "runInThisContext",
})
_JS_REDIRECT_SINKS = frozenset({"res.redirect", "response.redirect"})
_MAX_TAINT_DEPTH = 3
_MAX_CROSS_FILE_AST_NODES = 4000
_JS_TAINT_CACHE_LOCK = Lock()
_JS_PARSE_CACHE: dict[tuple[str, int, int], Future] = {}
_JS_FILE_FINDINGS_CACHE: dict[tuple, Future] = {}
_JS_RETURN_FLOW_CACHE: dict[tuple, tuple[str, int] | None] = {}
_JS_PROJECT_RESULT_CACHE: dict[tuple, Future] = {}
_PROMISIFIED_EXEC_EXPRESSION = re.compile(
    r"\s*(?:(?:[\w$]+)\s*\.\s*)?promisify\s*\(\s*"
    r"(?:(?:[\w$]+)\s*\.\s*)*exec\s*\)\s*"
)


def _promisified_exec_aliases(content: str) -> set[str]:
    return {
        match.group(1)
        for match in re.finditer(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
            r"(?:(?:[\w$]+)\s*\.\s*)?promisify\s*\(\s*"
            r"(?:(?:[\w$]+)\s*\.\s*)*exec\s*\)",
            content,
        )
    }


def _file_cache_key(file_path: Path | None) -> tuple[str, int, int] | None:
    if file_path is None:
        return None
    try:
        resolved_path = file_path.resolve()
        file_stat = resolved_path.stat()
    except OSError:
        return None
    return str(resolved_path), file_stat.st_mtime_ns, file_stat.st_size


def _cached_tree_parse(content: str, ext: str, file_path: Path | None):
    content_bytes = content.encode("utf-8", errors="ignore")
    cache_key = _file_cache_key(file_path)
    if cache_key is None:
        parser = _tree_sitter_parser(ext)
        return content_bytes, parser.parse(content_bytes) if parser else None, None

    with _JS_TAINT_CACHE_LOCK:
        future = _JS_PARSE_CACHE.get(cache_key)
        is_owner = future is None
        if future is None:
            future = Future()
            _JS_PARSE_CACHE[cache_key] = future
            for old_key, old_future in list(_JS_PARSE_CACHE.items()):
                if (
                    old_key[0] == cache_key[0]
                    and old_key != cache_key
                    and old_future.done()
                ):
                    _JS_PARSE_CACHE.pop(old_key, None)
            for old_key, old_future in list(_JS_FILE_FINDINGS_CACHE.items()):
                if (
                    old_key[0][0] == cache_key[0]
                    and old_key[0] != cache_key
                    and old_future.done()
                ):
                    _JS_FILE_FINDINGS_CACHE.pop(old_key, None)
            for old_key in list(_JS_RETURN_FLOW_CACHE):
                if old_key[0][0] == cache_key[0] and old_key[0] != cache_key:
                    _JS_RETURN_FLOW_CACHE.pop(old_key, None)

    if is_owner:
        try:
            parser = _tree_sitter_parser(ext)
            future.set_result(
                (
                    content_bytes,
                    parser.parse(content_bytes) if parser is not None else None,
                )
            )
        except Exception as error:
            future.set_exception(error)
            with _JS_TAINT_CACHE_LOCK:
                _JS_PARSE_CACHE.pop(cache_key, None)
            raise

    cached_bytes, tree = future.result()
    return cached_bytes, tree, cache_key


def _tree_sitter_parser(ext: str):
    if Parser is None:
        return None
    grammars = {
        **{suffix: tree_sitter_javascript for suffix in _JS_EXTENSIONS},
        ".php": tree_sitter_php,
        **{suffix: tree_sitter_c for suffix in _C_EXTENSIONS},
    }
    grammar = grammars.get(ext)
    if grammar is None:
        return None
    try:
        language_factory = getattr(grammar, "language", None)
        if ext in _TS_EXTENSIONS and tree_sitter_typescript is not None:
            grammar = tree_sitter_typescript
            language_factory = (
                grammar.language_tsx
                if ext == ".tsx"
                else grammar.language_typescript
            )
        if language_factory is None and ext == ".php":
            language_factory = grammar.language_php
        language = Language(language_factory())
        try:
            return Parser(language)
        except TypeError:
            parser = Parser()
            parser.language = language
            return parser
    except (AttributeError, TypeError, ValueError):
        return None


def _tree_sitter_taint_findings(
    content: str,
    ext: str,
    code_flows: dict[tuple[int, str], list[dict]] | None = None,
    relative_path: str = "",
    file_path: Path | None = None,
) -> dict[tuple[int, int, str], str]:
    if ext not in _JS_EXTENSIONS:
        return _tree_sitter_taint_findings_uncached(
            content, ext, code_flows, relative_path, file_path
        )
    if not _JS_TAINT_FAST_REJECT.search(content):
        return {}
    file_key = _file_cache_key(file_path)
    if file_key is None:
        return _tree_sitter_taint_findings_uncached(
            content, ext, code_flows, relative_path, file_path
        )

    cache_key = (file_key, ext, relative_path, code_flows is not None)
    with _JS_TAINT_CACHE_LOCK:
        future = _JS_FILE_FINDINGS_CACHE.get(cache_key)
        is_owner = future is None
        if future is None:
            future = Future()
            _JS_FILE_FINDINGS_CACHE[cache_key] = future
            for old_key, old_future in list(_JS_FILE_FINDINGS_CACHE.items()):
                if (
                    old_key[0][0] == file_key[0]
                    and old_key != cache_key
                    and old_future.done()
                ):
                    _JS_FILE_FINDINGS_CACHE.pop(old_key, None)

    if is_owner:
        try:
            cached_flows = {}
            findings = _tree_sitter_taint_findings_uncached(
                content,
                ext,
                cached_flows if code_flows is not None else None,
                relative_path,
                file_path,
            )
            future.set_result((findings, cached_flows))
        except Exception as error:
            future.set_exception(error)
            with _JS_TAINT_CACHE_LOCK:
                _JS_FILE_FINDINGS_CACHE.pop(cache_key, None)
            raise

    findings, cached_flows = deepcopy(future.result())
    if code_flows is not None:
        code_flows.update(cached_flows)
    return findings


def _tree_sitter_taint_findings_uncached(
    content: str,
    ext: str,
    code_flows: dict[tuple[int, str], list[dict]] | None = None,
    relative_path: str = "",
    file_path: Path | None = None,
) -> dict[tuple[int, int, str], str]:
    """Track source-to-sink flows, including summaries for same-file JS helpers."""
    is_js = ext in _JS_EXTENSIONS
    if is_js and not _JS_TAINT_FAST_REJECT.search(content):
        return {}
    content_bytes, tree, file_key = _cached_tree_parse(content, ext, file_path)
    if tree is None:
        return {}
    root = tree.root_node
    tainted: set[str] = set()
    taint_paths: dict[str, list[dict]] = {}
    aliases: dict[str, str] = {}
    if is_js:
        aliases.update({
            name: "promisified_exec"
            for name in _promisified_exec_aliases(content)
        })
    dynamic_template_variables: set[str] = set()
    findings: dict[tuple[int, int, str], str] = {}
    source_pattern = _TREE_SITTER_SOURCES
    sanitizer_pattern = _TREE_SITTER_SANITIZERS
    is_php = ext == ".php"
    is_c = ext in _C_EXTENSIONS

    def node_text(node) -> str:
        return content_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")

    source_lines = content.splitlines()

    def flow_step(lineno: int, message: str) -> dict:
        code = source_lines[lineno - 1].strip()[:500] if 0 < lineno <= len(source_lines) else ""
        return {
            "file": relative_path,
            "line": lineno,
            "message": message,
            "code": code,
        }

    def name_from_node(node) -> str:
        text = node_text(node).strip()
        match = re.search(r"[\w$]+", text)
        return match.group(0) if match else ""

    def references_variable(expression: str, name: str) -> bool:
        return bool(
            re.search(rf"(?<![\w])\$?{re.escape(name)}(?![\w])", expression)
        )

    def is_dynamic_template_expression(expression: str) -> bool:
        return bool(
            re.search(r"`(?:\\.|[^`\\])*?\$\{", expression)
            or re.search(r"""(?:["'`][^"'`]*["'`]\s*\+|\+\s*[^;]+)""", expression)
        )

    def taint_sink_issue(callee: str) -> str | None:
        normalized = "".join(callee.split())
        if normalized in _JS_SSRF_SINKS:
            return "Potential SSRF (User-Controlled URL)"
        if normalized in _JS_TEMPLATE_SINKS:
            return "Server-Side Template Injection (SSTI; Untrusted User Input)"
        if normalized in _JS_VM_SINKS:
            return "Code Execution Risk (Untrusted vm Input)"
        if normalized in _JS_REDIRECT_SINKS:
            return "Open Redirect (Untrusted Redirect Target)"
        return None

    def nodes(node):
        pending = [node]
        while pending:
            current = pending.pop()
            yield current
            pending.extend(reversed(current.children))

    def argument_nodes(arguments):
        return list(arguments.named_children) if arguments is not None else []

    def call_arguments(call):
        return argument_nodes(call.child_by_field_name("arguments"))

    def source_line_in_node(node, expression: str) -> int:
        match = source_pattern.search(expression)
        if match is None:
            return node.start_point[0] + 1
        return node.start_point[0] + 1 + expression[:match.start()].count("\n")

    function_nodes = {}
    for candidate in nodes(root):
        if not is_js:
            break
        if candidate.type not in {
            "function_declaration",
            "function_expression",
            "arrow_function",
            "method_definition",
        }:
            continue
        name_node = candidate.child_by_field_name("name")
        name = name_from_node(name_node) if name_node is not None else ""
        if not name and candidate.parent is not None:
            parent_name = candidate.parent.child_by_field_name("name")
            if parent_name is not None:
                name = name_from_node(parent_name)
        parameter_node = candidate.child_by_field_name("parameters")
        if parameter_node is None:
            parameter_node = candidate.child_by_field_name("parameter")
        parameters = []
        if parameter_node is not None:
            for parameter in parameter_node.named_children:
                identifier = next(
                    (item for item in nodes(parameter) if item.type == "identifier"),
                    None,
                )
                if identifier is not None:
                    parameters.append(node_text(identifier))
        body = candidate.child_by_field_name("body")
        if name and body is not None:
            function_nodes[name] = (parameters, body)

    function_summaries = {}
    for function_name, (parameters, body) in function_nodes.items():
        return_parameters = set()
        return_source_line = None
        sink_parameters = {}
        parameter_aliases = {}
        source_parameters = {}
        body_nodes = list(nodes(body))
        assignment_nodes = [
            item for item in body_nodes
            if item.type in {"variable_declarator", "assignment_expression"}
        ]
        return_nodes = [item for item in body_nodes if item.type == "return_statement"]
        call_nodes = [
            item for item in body_nodes
            if "call" in item.type or item.type == "new_expression"
        ]
        function_source_lines = {}
        changed = True
        while changed:
            changed = False
            for assignment in assignment_nodes:
                left = (
                    assignment.child_by_field_name("name")
                    or assignment.child_by_field_name("left")
                )
                right = (
                    assignment.child_by_field_name("value")
                    or assignment.child_by_field_name("right")
                )
                if left is None or right is None:
                    continue
                assigned_name = name_from_node(left)
                expression = node_text(right)
                if not assigned_name or assigned_name in function_source_lines:
                    continue
                if source_pattern.search(expression):
                    function_source_lines[assigned_name] = source_line_in_node(
                        right,
                        expression,
                    )
                    changed = True
                else:
                    source_line = next(
                        (
                            line
                            for alias, line in function_source_lines.items()
                            if references_variable(expression, alias)
                        ),
                        None,
                    )
                    if source_line is not None:
                        function_source_lines[assigned_name] = source_line
                        changed = True

        for returned in return_nodes:
            expression_node = returned.child_by_field_name("argument")
            if expression_node is None and returned.named_children:
                expression_node = returned.named_children[-1]
            if expression_node is None:
                continue
            expression = node_text(expression_node)
            if source_pattern.search(expression):
                return_source_line = source_line_in_node(
                    expression_node,
                    expression,
                )
                break
            return_source_line = next(
                (
                    line
                    for alias, line in function_source_lines.items()
                    if references_variable(expression, alias)
                ),
                None,
            )
            if return_source_line is not None:
                break

        for parameter_index, parameter_name in enumerate(parameters):
            aliases_for_parameter = {parameter_name}
            source_aliases = set()
            changed = True
            while changed:
                changed = False
                for assignment in assignment_nodes:
                    left = (
                        assignment.child_by_field_name("name")
                        or assignment.child_by_field_name("left")
                    )
                    right = (
                        assignment.child_by_field_name("value")
                        or assignment.child_by_field_name("right")
                    )
                    if left is None or right is None:
                        continue
                    assigned_name = name_from_node(left)
                    expression = node_text(right)
                    if assigned_name and source_pattern.search(expression):
                        source_aliases.add(assigned_name)
                    if assigned_name and any(
                        references_variable(expression, alias)
                        for alias in aliases_for_parameter
                    ) and assigned_name not in aliases_for_parameter:
                        aliases_for_parameter.add(assigned_name)
                        changed = True
            parameter_aliases[parameter_index] = aliases_for_parameter
            source_nodes = [
                item for item in body_nodes
                if source_pattern.search(node_text(item))
                and any(
                    references_variable(node_text(item), alias)
                    for alias in aliases_for_parameter
                )
            ]
            if source_nodes:
                source_node = min(
                    source_nodes,
                    key=lambda item: item.end_byte - item.start_byte,
                )
                source_parameters[parameter_index] = source_node.start_point[0] + 1

            for returned in return_nodes:
                expression_node = returned.child_by_field_name("argument")
                if expression_node is None and returned.named_children:
                    expression_node = returned.named_children[-1]
                if expression_node is None:
                    continue
                expression = node_text(expression_node)
                if any(
                    references_variable(expression, alias)
                    for alias in aliases_for_parameter
                ):
                    return_parameters.add(parameter_index)
            for call in call_nodes:
                callee = (
                    call.child_by_field_name("function")
                    or call.child_by_field_name("constructor")
                    or call.child_by_field_name("name")
                )
                arguments = call.child_by_field_name("arguments")
                if callee is None:
                    continue
                callee_name = node_text(callee).strip()
                argument_text = node_text(arguments) if arguments is not None else node_text(call)
                if not any(
                    references_variable(argument_text, alias)
                    for alias in aliases_for_parameter
                ):
                    continue
                issue = taint_sink_issue(callee_name) if is_js else None
                if issue is None and re.search(
                    r"(?:^|\.)(?:eval|Function|exec|execSync|spawnSync|"
                    r"runInNewContext|runInThisContext)$",
                    callee_name,
                ):
                    issue = "Code Execution Risk (Tree-sitter Taint Flow)"
                elif issue is None and re.search(r"(?:^|\.)query$", callee_name):
                    issue = "SQL Injection (Tree-sitter Taint Flow)"
                if issue:
                    sink_parameters[parameter_index] = (
                        issue,
                        call.start_point[0] + 1,
                        [],
                    )
        function_summaries[function_name] = {
            "return_parameters": return_parameters,
            "return_source_line": return_source_line,
            "sink_parameters": sink_parameters,
            "parameter_aliases": parameter_aliases,
            "source_parameters": source_parameters,
        }

    for _ in range(len(function_summaries)):
        changed = False
        for function_name, (parameters, body) in function_nodes.items():
            summary = function_summaries[function_name]
            for call in nodes(body):
                if "call" not in call.type:
                    continue
                callee = call.child_by_field_name("function")
                if callee is None:
                    continue
                callee_summary = function_summaries.get(node_text(callee).strip())
                if callee_summary is None:
                    continue
                actual_arguments = call_arguments(call)
                for parameter_index, aliases_for_parameter in summary["parameter_aliases"].items():
                    if parameter_index >= len(parameters):
                        continue
                    for callee_parameter, (issue, sink_line, nested_calls) in callee_summary[
                        "sink_parameters"
                    ].items():
                        if callee_parameter >= len(actual_arguments):
                            continue
                        expression = node_text(actual_arguments[callee_parameter])
                        if not any(
                            references_variable(expression, alias)
                            for alias in aliases_for_parameter
                        ):
                            continue
                        if parameter_index not in summary["sink_parameters"]:
                            summary["sink_parameters"][parameter_index] = (
                                issue,
                                sink_line,
                                [call.start_point[0] + 1, *nested_calls],
                            )
                            changed = True
                    for callee_parameter in callee_summary["return_parameters"]:
                        if callee_parameter >= len(actual_arguments):
                            continue
                        expression = node_text(actual_arguments[callee_parameter])
                        if (
                            any(
                                references_variable(expression, alias)
                                for alias in aliases_for_parameter
                            )
                            and parameter_index not in summary["return_parameters"]
                        ):
                            summary["return_parameters"].add(parameter_index)
                            changed = True
                    for callee_parameter, source_line in callee_summary[
                        "source_parameters"
                    ].items():
                        if callee_parameter >= len(actual_arguments):
                            continue
                        expression = node_text(actual_arguments[callee_parameter])
                        if (
                            any(
                                references_variable(expression, alias)
                                for alias in aliases_for_parameter
                            )
                            and parameter_index not in summary["source_parameters"]
                        ):
                            summary["source_parameters"][parameter_index] = source_line
                            changed = True
                    if (
                        callee_summary["return_source_line"] is not None
                        and any(
                            references_variable(
                                node_text(argument),
                                alias,
                            )
                            for argument in actual_arguments
                            for alias in aliases_for_parameter
                        )
                        and summary["return_source_line"] is None
                    ):
                        summary["return_source_line"] = callee_summary["return_source_line"]
                        changed = True
        if not changed:
            break

    def taint_path_for_expression(expression: str, source_line: int) -> list[dict]:
        for name in tainted:
            if references_variable(expression, name) and name in taint_paths:
                return list(taint_paths[name])
        return [flow_step(source_line, "Untrusted data enters the program.")]

    def returned_taint_flow(
        expression_node,
        depth: int = 0,
        visited: frozenset[tuple] = frozenset(),
    ) -> tuple[list[dict], int] | None:
        if depth >= _MAX_TAINT_DEPTH:
            return None
        if sanitizer_pattern.search(node_text(expression_node)):
            return None
        for call in nodes(expression_node):
            if "call" not in call.type:
                continue
            callee = call.child_by_field_name("function")
            if callee is None:
                continue
            function_name = node_text(callee).strip()
            summary = function_summaries.get(function_name)
            if summary is None:
                continue
            function_marker = (file_key, function_name)
            if function_marker in visited:
                continue
            call_args = call_arguments(call)
            tainted_arg_mask = 0
            nested_flows = {}
            for index, argument in enumerate(call_args):
                argument_text = node_text(argument)
                is_directly_tainted = (
                    source_pattern.search(argument_text)
                    or any(
                        references_variable(argument_text, name)
                        for name in tainted
                    )
                    or index in summary["source_parameters"]
                )
                if is_directly_tainted:
                    tainted_arg_mask |= 1 << index
                    continue
                nested_flow = returned_taint_flow(
                    argument,
                    depth + 1,
                    visited | {function_marker},
                )
                if nested_flow is not None:
                    tainted_arg_mask |= 1 << index
                    nested_flows[index] = nested_flow
            memo_key = (
                file_key,
                function_name,
                tainted_arg_mask,
                depth,
            )
            missing = object()
            with _JS_TAINT_CACHE_LOCK:
                memoized = (
                    _JS_RETURN_FLOW_CACHE.get(memo_key, missing)
                    if file_key is not None
                    else missing
                )
            if memoized is missing:
                if summary["return_source_line"] is not None:
                    memoized = ("source", summary["return_source_line"])
                else:
                    memoized = next(
                        (
                            ("parameter", parameter_index)
                            for parameter_index in summary["return_parameters"]
                            if parameter_index < len(call_args)
                            and tainted_arg_mask & (1 << parameter_index)
                        ),
                        None,
                    )
                if file_key is not None:
                    with _JS_TAINT_CACHE_LOCK:
                        _JS_RETURN_FLOW_CACHE[memo_key] = memoized
            if memoized is None:
                continue
            if memoized[0] == "source":
                source_line = memoized[1]
                call_line = call.start_point[0] + 1
                return (
                    [
                        flow_step(
                            source_line,
                            "Untrusted data enters the program.",
                        ),
                        flow_step(
                            call_line,
                            f"Untrusted data is returned by same-file helper '{function_name}'.",
                        ),
                    ],
                    call_line,
                )
            parameter_index = memoized[1]
            if parameter_index < len(call_args):
                argument = call_args[parameter_index]
                argument_text = node_text(argument)
                source_line = summary["source_parameters"].get(
                    parameter_index,
                    source_line_in_node(argument, argument_text),
                )
                nested_flow = nested_flows.get(parameter_index)
                flow = (
                    list(nested_flow[0])
                    if nested_flow is not None
                    else taint_path_for_expression(argument_text, source_line)
                )
                flow.append(flow_step(
                    call.start_point[0] + 1,
                    f"Untrusted data is returned by same-file helper '{function_name}'.",
                ))
                return flow, call.start_point[0] + 1
        return None

    for node in nodes(root):
        node_type = node.type
        if node_type in {
            "variable_declarator",
            "init_declarator",
            "assignment_expression",
            "augmented_assignment_expression",
        }:
            left = (
                node.child_by_field_name("name")
                or node.child_by_field_name("left")
                or node.child_by_field_name("declarator")
            )
            right = (
                node.child_by_field_name("value")
                or node.child_by_field_name("right")
            )
            if left is not None and right is not None:
                variable = name_from_node(left)
                expression = node_text(right)
                returned_taint = None
                if is_js:
                    returned_taint = returned_taint_flow(right)
                if variable:
                    if (
                        source_pattern.search(expression)
                        or any(
                            references_variable(expression, name)
                            for name in tainted
                        )
                        or is_dynamic_template_expression(expression)
                        or re.search(r"\.\s*(?:replace|replaceAll)\s*\(", expression)
                    ):
                        dynamic_template_variables.add(variable)
                    else:
                        dynamic_template_variables.discard(variable)
                    if sanitizer_pattern.search(expression):
                        tainted.discard(variable)
                        taint_paths.pop(variable, None)
                    elif returned_taint or source_pattern.search(expression) or any(
                        references_variable(expression, name) for name in tainted
                    ):
                        if returned_taint:
                            path = list(returned_taint[0])
                            call_step = flow_step(
                                returned_taint[1],
                                "Untrusted data is returned by a same-file helper function.",
                            )
                            if not path or path[-1]["line"] != call_step["line"]:
                                path.append(call_step)
                        else:
                            referenced_paths = [
                                taint_paths[name]
                                for name in tainted
                                if references_variable(expression, name)
                                and name in taint_paths
                            ]
                            if referenced_paths:
                                path = list(referenced_paths[0])
                            else:
                                source_line = right.start_point[0] + 1
                                path = [flow_step(
                                    source_line,
                                    "Untrusted data enters the program.",
                                )]
                        if not returned_taint and path:
                            source_line = right.start_point[0] + 1
                            assignment_line = node.start_point[0] + 1
                            assignment = flow_step(
                                assignment_line,
                                f"Untrusted data is assigned to '{variable}'.",
                            )
                            if (
                                path[-1]["line"] != assignment_line
                                or path[-1]["code"] != assignment["code"]
                            ):
                                path.append(assignment)
                        taint_paths[variable] = path
                        tainted.add(variable)
                    else:
                        tainted.discard(variable)
                        taint_paths.pop(variable, None)

                    alias = re.fullmatch(r"\s*(eval|Function)\s*", expression)
                    if alias:
                        aliases[variable] = alias.group(1)
                    elif _PROMISIFIED_EXEC_EXPRESSION.fullmatch(expression):
                        aliases[variable] = "promisified_exec"
                    else:
                        aliases.pop(variable, None)

        if "call" not in node_type and not (
            is_js and node_type == "new_expression"
        ):
            continue
        callee = (
            node.child_by_field_name("function")
            or node.child_by_field_name("constructor")
            or node.child_by_field_name("name")
        )
        arguments = node.child_by_field_name("arguments")
        if callee is None:
            continue
        callee_text = node_text(callee).strip()
        effective_callee = aliases.get(callee_text, callee_text)
        argument_text = node_text(arguments) if arguments is not None else node_text(node)
        actual_arguments = argument_nodes(arguments)
        helper_return = (
            returned_taint_flow(arguments)
            if is_js and arguments is not None
            else None
        )
        helper_return_flow = helper_return[0] if helper_return is not None else None
        if is_js and effective_callee in function_summaries:
            summary = function_summaries[effective_callee]
            for parameter_index, (issue, sink_line, nested_calls) in summary[
                "sink_parameters"
            ].items():
                if parameter_index >= len(actual_arguments):
                    continue
                argument = actual_arguments[parameter_index]
                argument_expression = node_text(argument)
                if sanitizer_pattern.search(argument_expression):
                    continue
                if not (
                    source_pattern.search(argument_expression)
                    or any(
                        references_variable(argument_expression, name)
                        for name in tainted
                    )
                ):
                    continue
                call_line = node.start_point[0] + 1
                call_column = node.start_point[1]
                findings[(sink_line, call_column, issue)] = issue
                if code_flows is not None:
                    flow = taint_path_for_expression(
                        argument_expression,
                        summary["source_parameters"].get(
                            parameter_index,
                            source_line_in_node(argument, argument_expression),
                        ),
                    )
                    flow.append(flow_step(
                        call_line,
                        f"Untrusted data is passed to helper function '{effective_callee}'.",
                    ))
                    for helper_line in nested_calls:
                        flow.append(flow_step(
                            helper_line,
                            "Untrusted data is passed to another same-file helper function.",
                        ))
                    flow.append(flow_step(
                        sink_line,
                        "Untrusted data reaches a security-sensitive sink.",
                    ))
                    code_flows[(sink_line, issue)] = flow
        if sanitizer_pattern.search(f"{effective_callee}({argument_text})"):
            continue
        is_tainted = bool(
            source_pattern.search(argument_text)
            or any(
                references_variable(argument_text, name) for name in tainted
            )
        ) or helper_return_flow is not None

        issue = None
        if is_js:
            dynamic_template = (
                "".join(effective_callee.split()) in _JS_TEMPLATE_SINKS
                and (
                    is_dynamic_template_expression(argument_text)
                    or any(
                        references_variable(argument_text, name)
                        for name in dynamic_template_variables
                    )
                )
            )
            issue = (
                taint_sink_issue(effective_callee)
                if is_tainted or dynamic_template else None
            )
            if effective_callee == "promisified_exec" and is_tainted:
                issue = "Command Injection Risk (Tree-sitter Taint Flow)"
            elif issue is None and re.search(
                r"(?:^|\.)(?:eval|Function|exec|execSync|spawnSync|"
                r"runInNewContext|runInThisContext)$",
                effective_callee,
            ):
                if is_tainted:
                    issue = "Code Execution Risk (Tree-sitter Taint Flow)"
            elif (
                issue is None
                and re.search(r"(?:^|\.)query$", effective_callee)
                and is_tainted
            ):
                issue = "SQL Injection (Tree-sitter Taint Flow)"
            elif issue is None and (
                re.match(
                    r"^(?:res|response)\s*\.\s*(?:type|status|set)\s*\(",
                    effective_callee,
                )
                and re.search(r"\.\s*send\s*$", effective_callee)
                and not re.search(
                    r"""(?:\.\s*type\s*\(\s*['"](?:text/plain|application/json)"""
                    r"""(?:;[^'"]*)?['"]|\.\s*set\s*\(\s*['"]content-type['"]\s*,"""
                    r"""\s*['"](?:text/plain|application/json)(?:;[^'"]*)?['"])""",
                    effective_callee,
                    re.IGNORECASE,
                )
                and is_tainted
            ):
                issue = "XSS (Tree-sitter Taint Flow: Express response send)"
        elif is_php:
            if re.search(r"(?:^|::|->)(?:system|exec|shell_exec|passthru|unserialize)$", effective_callee):
                if is_tainted or effective_callee.endswith("unserialize"):
                    issue = "Dangerous Code / Command Execution (Tree-sitter Taint Flow)"
        elif is_c and re.search(
            r"(?:^|\.)(?:strcpy|strcat|sprintf|vsprintf)$",
            effective_callee,
        ):
            if is_tainted:
                issue = "C Buffer Overflow Risk (Tree-sitter Taint Flow)"
        elif is_c and re.search(r"(?:^|\.)(?:gets|popen)$", effective_callee):
            if is_tainted or effective_callee.endswith(".gets") or effective_callee == "gets":
                issue = "Unsafe C Sink (Tree-sitter Taint Flow)"

        if issue:
            row, column = node.start_point
            findings[(row + 1, column, issue)] = issue
            if code_flows is not None:
                flow = helper_return_flow or next(
                    (
                        taint_paths[name]
                        for name in tainted
                        if references_variable(argument_text, name)
                        and name in taint_paths
                    ),
                    None,
                )
                if flow is None:
                    source_argument = next(
                        (
                            argument
                            for argument in actual_arguments
                            if source_pattern.search(node_text(argument))
                        ),
                        None,
                    )
                    source_line = (
                        source_line_in_node(
                            source_argument,
                            node_text(source_argument),
                        )
                        if source_argument is not None
                        else row + 1
                    )
                    flow = [flow_step(
                        source_line,
                        "Untrusted data enters the program.",
                    )]
                code_flows[(row + 1, issue)] = [
                    *flow,
                    flow_step(
                        row + 1,
                        "Untrusted data reaches a security-sensitive sink.",
                    ),
                ]

    if is_js:
        for node in nodes(root):
            if node.type not in {"assignment_expression", "augmented_assignment_expression"}:
                continue
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is None or right is None:
                continue
            left_text = node_text(left).strip()
            if re.fullmatch(
                r"""[\w$]+\s*\[\s*[^\]]+\s*\]\s*\[\s*[^\]]+\s*\]""",
                left_text,
            ):
                right_text = node_text(right)
                is_tainted = source_pattern.search(right_text) or any(
                    references_variable(right_text, name) for name in tainted
                )
                block = node.parent
                while block is not None and block.type not in {
                    "statement_block",
                    "program",
                }:
                    block = block.parent
                preceding = ""
                if block is not None:
                    preceding = content_bytes[
                        block.start_byte:node.start_byte
                    ].decode("utf-8", errors="ignore")
                proto_guard = re.search(
                    r"""if\s*\([^)]*["']?__proto__["']?[^)]*\)\s*(?:\{\s*)?(?:return|continue|throw)\b""",
                    preceding,
                )
                constructor_guard = re.search(
                    r"""if\s*\([^)]*["']?constructor["']?[^)]*\)\s*(?:\{\s*)?(?:return|continue|throw)\b""",
                    preceding,
                )
                if is_tainted and not (proto_guard and constructor_guard):
                    row, column = node.start_point
                    issue = "Prototype Pollution (Dynamic Nested Object Assignment)"
                    findings[(row + 1, column, issue)] = issue
                    if code_flows is not None:
                        source_line = right.start_point[0] + 1
                        flow = [flow_step(
                            source_line,
                            "Untrusted data enters the program.",
                        )]
                        flow.append(flow_step(
                            row + 1,
                            "Untrusted data reaches a dynamic nested object assignment.",
                        ))
                        code_flows[(row + 1, issue)] = flow

            if left is None or right is None or "innerHTML" not in node_text(left):
                continue
            expression = node_text(right)
            if sanitizer_pattern.search(expression):
                continue
            if source_pattern.search(expression) or any(
                references_variable(expression, name) for name in tainted
            ):
                row, column = node.start_point
                issue = "XSS (Tree-sitter Taint Flow: innerHTML)"
                findings[(row + 1, column, issue)] = issue
                if code_flows is not None:
                    flow = next(
                        (
                            taint_paths[name]
                            for name in tainted
                            if references_variable(expression, name)
                            and name in taint_paths
                        ),
                        None,
                    )
                    if flow is None:
                        flow = [flow_step(
                            right.start_point[0] + 1,
                            "Untrusted data enters the program.",
                        )]
                    code_flows[(row + 1, issue)] = [
                        *flow,
                        flow_step(
                            row + 1,
                            "Untrusted data reaches an HTML injection sink.",
                        ),
                    ]

    return findings


def _remove_sanitized_javascript_xss_findings(
    content: str,
    line_issues: dict[int | tuple[int, int, str], str],
) -> None:
    safe_variables = set(re.findall(
        r"""(?:const|let|var)\s+([\w$]+)\s*=\s*"""
        r"""(?:DOMPurify\s*\.\s*sanitize|escapeHtml)\s*\(""",
        content,
        re.IGNORECASE,
    ))
    if not safe_variables:
        return
    lines = content.splitlines()
    for key, issue in list(line_issues.items()):
        if "XSS" not in issue:
            continue
        lineno = key[0] if isinstance(key, tuple) else key
        if not 1 <= lineno <= len(lines):
            continue
        sink = re.search(
            r"""(?:innerHTML|outerHTML|dangerouslySetInnerHTML)\s*\+?=\s*([^;]+)""",
            lines[lineno - 1],
            re.IGNORECASE,
        )
        if sink and any(
            re.search(rf"(?<![\w$]){re.escape(name)}(?![\w$])", sink.group(1))
            for name in safe_variables
        ):
            del line_issues[key]


def _cross_file_js_excluded(path: Path) -> bool:
    parts = tuple(part.casefold() for part in path.parts)
    name = path.name.casefold()
    if any(
        name.endswith(suffix)
        for suffix in (
            ".spec.ts", ".spec.js", ".test.ts", ".test.js",
        )
    ):
        return True
    if {"test", "tests", "cypress", "e2e", ".angular"}.intersection(parts):
        return True
    return any(
        parts[index:index + 2] == ("frontend", "dist")
        for index in range(len(parts) - 1)
    )


def _cross_file_js_taint_findings(
    root: Path,
    js_ts_sources: dict[Path, tuple[str, str]],
) -> list[dict]:
    eligible_sources = {}
    file_keys = []
    cacheable = True
    for path, (relative_path, content) in js_ts_sources.items():
        if (
            path.suffix.lower() not in _JS_EXTENSIONS
            or _cross_file_js_excluded(Path(relative_path))
            or not _CROSS_FILE_JS_CANDIDATE.search(content)
        ):
            continue
        eligible_sources[path] = (relative_path, content)
        file_key = _file_cache_key(path)
        if file_key is None:
            cacheable = False
        else:
            file_keys.append(file_key)

    if not eligible_sources:
        return []
    if not cacheable:
        return _cross_file_js_taint_findings_uncached(root, eligible_sources)

    project_cache_key = (
        str(root.resolve()),
        tuple(sorted(file_keys)),
    )
    with _JS_TAINT_CACHE_LOCK:
        future = _JS_PROJECT_RESULT_CACHE.get(project_cache_key)
        is_owner = future is None
        if future is None:
            future = Future()
            _JS_PROJECT_RESULT_CACHE[project_cache_key] = future
            for old_key, old_future in list(_JS_PROJECT_RESULT_CACHE.items()):
                if (
                    old_key[0] == project_cache_key[0]
                    and old_key != project_cache_key
                    and old_future.done()
                ):
                    _JS_PROJECT_RESULT_CACHE.pop(old_key, None)
            while len(_JS_PROJECT_RESULT_CACHE) > 32:
                oldest_key = next(iter(_JS_PROJECT_RESULT_CACHE))
                oldest_future = _JS_PROJECT_RESULT_CACHE[oldest_key]
                if not oldest_future.done():
                    break
                _JS_PROJECT_RESULT_CACHE.pop(oldest_key, None)

    if is_owner:
        try:
            result = _cross_file_js_taint_findings_uncached(
                root,
                eligible_sources,
            )
            future.set_result(deepcopy(result))
        except Exception as error:
            future.set_exception(error)
            with _JS_TAINT_CACHE_LOCK:
                _JS_PROJECT_RESULT_CACHE.pop(project_cache_key, None)
            raise
        return result
    return deepcopy(future.result())


def _cross_file_js_taint_findings_uncached(
    root: Path,
    js_ts_sources: dict[Path, tuple[str, str]],
) -> list[dict]:
    """Report source-to-sink flows through imported JavaScript/TypeScript helpers."""
    parsed = {}
    source_pattern = re.compile(
        r"\b(?:req|request)\s*\.\s*(?:body|query|params|file|cookies|headers)\b"
        r"|\bfile\s*\.\s*(?:buffer|path)\b"
        r"|\bprocess\s*\.\s*argv\b|\blocation\s*\.\s*(?:search|hash|href)\b"
        r"|\bwindow\s*\.\s*name\b|\bdocument\s*\.\s*cookie\b"
        r"|\blocalStorage\s*\.\s*(?:getItem|[\w$]+)\b"
        r"|\bsessionStorage\s*\.\s*(?:getItem|[\w$]+)\b"
        r"|\b(?:input|prompt)\s*\(",
        re.IGNORECASE,
    )
    sanitizer_pattern = _TREE_SITTER_SANITIZERS
    js_extensions = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
    candidate_extensions = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")

    def code_expression(expression: str) -> str:
        def blank(match):
            return "".join(
                "\n" if char == "\n" else " "
                for char in match.group(0)
            )

        expression = re.sub(
            r"""'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*""",
            blank,
            expression,
        )

        def mask_template(match):
            literal = match.group(0)
            masked = list(blank(match))
            for interpolation in re.finditer(r"\$\{([^{}]*)\}", literal):
                start, end = interpolation.span(1)
                masked[start:end] = literal[start:end]
            return "".join(masked)

        expression = re.sub(r"`(?:\\.|[^`\\])*`", mask_template, expression)
        return re.sub(r"/\*[\s\S]*?\*/|//[^\r\n]*", blank, expression)

    def external_source_match(expression: str):
        return source_pattern.search(code_expression(expression))

    def node_text(node, content_bytes: bytes) -> str:
        return content_bytes[node.start_byte:node.end_byte].decode(
            "utf-8", errors="ignore"
        )

    def nodes(node):
        pending = [node]
        while pending:
            current = pending.pop()
            yield current
            pending.extend(reversed(current.children))

    def identifiers(node, content_bytes):
        if node is None:
            return []
        return [
            node_text(item, content_bytes)
            for item in nodes(node)
            if item.type == "identifier"
        ]

    def source_location(expression_node, expression: str, content_bytes):
        match = external_source_match(expression)
        if match is None:
            return expression_node.start_point[0] + 1
        prefix = content_bytes[
            expression_node.start_byte:
            expression_node.start_byte + len(expression[:match.start()].encode("utf-8"))
        ].decode("utf-8", errors="ignore")
        return expression_node.start_point[0] + 1 + prefix.count("\n")

    def get_assignment(node):
        if node.type == "variable_declarator":
            return node.child_by_field_name("name"), node.child_by_field_name("value")
        if node.type in {"assignment_expression", "augmented_assignment_expression"}:
            return node.child_by_field_name("left"), node.child_by_field_name("right")
        return None, None

    def parameters_for(function, content_bytes):
        parameter_node = (
            function.child_by_field_name("parameters")
            or function.child_by_field_name("parameter")
        )
        if parameter_node is None:
            return []
        result = []
        for parameter in parameter_node.named_children:
            name_node = (
                parameter.child_by_field_name("pattern")
                or parameter.child_by_field_name("name")
            )
            candidates = identifiers(name_node or parameter, content_bytes)
            if candidates:
                result.append(candidates[0])
        return result

    def sink_kind(
        callee: str,
        aliases: set[str] | None = None,
    ) -> str | None:
        normalized = "".join(callee.split())
        if normalized in (aliases or set()):
            return "command"
        if normalized in _JS_SSRF_SINKS:
            return "ssrf"
        if normalized in _JS_TEMPLATE_SINKS:
            return "ssti"
        if normalized in _JS_VM_SINKS:
            return "vm"
        if normalized in _JS_REDIRECT_SINKS:
            return "redirect"
        name = callee.strip().rsplit(".", 1)[-1].strip()
        if name in {"exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync"}:
            return "command"
        if name in {"eval", "Function", "runInNewContext", "runInThisContext"}:
            return "code"
        if name in {"readFile", "readFileSync", "createReadStream", "sendFile"}:
            return "path"
        if name in {"query", "execute", "executemany", "raw", "rawQuery"}:
            return "sql"
        if name == "insertAdjacentHTML" or re.search(
            r"\bdocument\s*\.\s*(?:write|writeln)$",
            callee.strip(),
        ):
            return "xss"
        return None

    def is_unsafe_xml_sink(callee: str, content: str) -> bool:
        return bool(
            re.search(
                r"(?:^|\.)(?:parseXml(?:String)?|fromString|parseString)$",
                callee.strip(),
            )
            and re.search(
                r"\b(?:noent|dtdload|dtdattr|resolveExternals|externalEntities)"
                r"\s*:\s*true\b|\bXML_PARSE_NOENT\b",
                content,
                re.IGNORECASE,
            )
        )

    def issue_name(kind: str) -> str:
        return {
            "command": "Command Injection Risk",
            "code": "Dangerous Code Execution Risk",
            "path": "Path Traversal (CWE-22) Risk",
            "sql": "SQL Injection Risk",
            "xss": "Cross-Site Scripting (XSS) Risk",
            "ssrf": "Potential SSRF (User-Controlled URL)",
            "xxe": "XXE Risk (External Entity Resolution Enabled)",
            "ssti": "Server-Side Template Injection (SSTI; Untrusted User Input)",
            "vm": "Code Execution Risk (Untrusted vm Input)",
            "redirect": "Open Redirect (Untrusted Redirect Target)",
        }[kind]

    for path, (relative_path, content) in js_ts_sources.items():
        ext = path.suffix.lower()
        if ext not in js_extensions:
            continue
        content_bytes, tree, _file_key = _cached_tree_parse(content, ext, path)
        if tree is None:
            continue
        node_count = 0
        for _ in nodes(tree.root_node):
            node_count += 1
            if node_count > _MAX_CROSS_FILE_AST_NODES:
                break
        if node_count > _MAX_CROSS_FILE_AST_NODES:
            continue
        parsed[path] = {
            "relative": relative_path,
            "content": content,
            "bytes": content_bytes,
            "root": tree.root_node,
        }

    if len(parsed) < 2:
        return []

    promisified_aliases = {
        path: _promisified_exec_aliases(info["content"])
        for path, info in parsed.items()
    }

    files_by_path = {
        path.resolve(): path
        for path in parsed
    }

    def resolve_relative(source_path: Path, module: str) -> Path | None:
        if not module.startswith("."):
            return None
        base = source_path.parent / module
        candidates = [base]
        if base.suffix:
            candidates.append(base.with_suffix(""))
        else:
            candidates.extend(base.with_suffix(ext) for ext in candidate_extensions)
            candidates.extend(
                base / f"index{ext}" for ext in candidate_extensions
            )
        for candidate in candidates:
            resolved = candidate.resolve()
            try:
                resolved.relative_to(root.resolve())
            except ValueError:
                continue
            if resolved in files_by_path:
                return files_by_path[resolved]
        return None

    functions = {}
    exports = {}
    imports = {}
    for path, info in parsed.items():
        content = info["content"]
        content_bytes = info["bytes"]
        function_map = {}
        for candidate in nodes(info["root"]):
            if candidate.type not in {
                "function_declaration", "function_expression",
                "arrow_function", "method_definition",
            }:
                continue
            name_node = candidate.child_by_field_name("name")
            name = node_text(name_node, content_bytes).strip() if name_node else ""
            parent = candidate.parent
            if not name and parent is not None and parent.type == "variable_declarator":
                name_node = parent.child_by_field_name("name")
                name = node_text(name_node, content_bytes).strip() if name_node else ""
            if not name and parent is not None and parent.type == "assignment_expression":
                left = parent.child_by_field_name("left")
                name = node_text(left, content_bytes).strip() if left else ""
            if (
                not name
                and parent is not None
                and parent.type == "export_statement"
                and re.match(
                    r"\s*export\s+default\b",
                    node_text(parent, content_bytes),
                )
            ):
                name = "default"
            body = candidate.child_by_field_name("body")
            if name and body is not None:
                function_map[name] = {
                    "node": candidate,
                    "body": body,
                    "params": parameters_for(candidate, content_bytes),
                    "content": content,
                    "bytes": content_bytes,
                    "relative": info["relative"],
                    "path": path,
                }
        functions[path] = function_map

        exported = {}
        for match in re.finditer(
            r"\bexport\s+(?:declare\s+)?(?:async\s+)?(?:function|class|const|let|var)\s+"
            r"([A-Za-z_$][\w$]*)",
            content,
        ):
            exported[match.group(1)] = match.group(1)
        for match in re.finditer(
            r"\bexport\s*\{\s*([^}]+)\s*\}", content, re.DOTALL
        ):
            for specifier in match.group(1).split(","):
                item = re.match(
                    r"\s*([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$",
                    specifier,
                )
                if item:
                    exported[item.group(2) or item.group(1)] = item.group(1)
        for match in re.finditer(
            r"\b(?:module\s*\.\s*exports|exports)\s*\.\s*"
            r"([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)",
            content,
        ):
            exported[match.group(1)] = match.group(2)
        for match in re.finditer(
            r"\bmodule\s*\.\s*exports\s*=\s*\{([^}]+)\}", content, re.DOTALL
        ):
            for item in match.group(1).split(","):
                pair = re.match(
                    r"\s*(?:([A-Za-z_$][\w$]*)\s*:\s*)?"
                    r"([A-Za-z_$][\w$]*)\s*$",
                    item,
                )
                if pair:
                    exported[pair.group(1) or pair.group(2)] = pair.group(2)
        default_match = re.search(
            r"\bexport\s+default\s+(?:async\s+)?function\s*"
            r"([A-Za-z_$][\w$]*)?",
            content,
        )
        if default_match:
            exported["default"] = default_match.group(1) or "default"
        elif re.search(r"\bexport\s+default\s+", content):
            default_name = "default"
            default_expression = re.search(
                r"\bexport\s+default\s+([A-Za-z_$][\w$]*)", content
            )
            if default_expression:
                default_name = default_expression.group(1)
            exported["default"] = default_name
        exports[path] = exported

        bindings = {}
        namespaces = {}
        import_pattern = re.compile(
            r"^\s*import\s+([\s\S]*?)\s+from\s*['\"]([^'\"]+)['\"]",
            re.MULTILINE,
        )
        for match in import_pattern.finditer(content):
            target = resolve_relative(path, match.group(2))
            if target is None:
                continue
            clause = match.group(1).strip()
            named = re.search(r"\{([^}]+)\}", clause)
            namespace = re.search(r"\*\s+as\s+([A-Za-z_$][\w$]*)", clause)
            if namespace:
                namespaces[namespace.group(1)] = target
            if named:
                for specifier in named.group(1).split(","):
                    item = re.match(
                        r"\s*([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$",
                        specifier,
                    )
                    if item:
                        bindings[item.group(2) or item.group(1)] = (
                            target, item.group(1)
                        )
            default_clause = re.sub(r"\{[^}]*\}|\*\s+as\s+\w+", "", clause)
            default_clause = default_clause.strip().rstrip(",").strip()
            if default_clause and re.fullmatch(r"[A-Za-z_$][\w$]*", default_clause):
                bindings[default_clause] = (target, "default")

        for match in re.finditer(
            r"\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\s*"
            r"\(\s*['\"]([^'\"]+)['\"]\s*\)",
            content,
        ):
            target = resolve_relative(path, match.group(2))
            if target is None:
                continue
            for specifier in match.group(1).split(","):
                item = re.match(
                    r"\s*([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*$",
                    specifier,
                )
                if item:
                    bindings[item.group(2) or item.group(1)] = (
                        target, item.group(1)
                    )
        for match in re.finditer(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*"
            r"\(\s*['\"]([^'\"]+)['\"]\s*\)",
            content,
        ):
            target = resolve_relative(path, match.group(2))
            if target is not None:
                namespaces[match.group(1)] = target
        imports[path] = bindings, namespaces

    # Keep only imports that resolve to an exported function.
    def resolve_import(
        path: Path,
        callee: str,
        depth: int = 0,
        visited: frozenset[tuple[Path, str]] = frozenset(),
    ):
        marker = (path, callee)
        if depth >= _MAX_TAINT_DEPTH or marker in visited:
            return None
        bindings, namespaces = imports[path]
        if callee in bindings:
            target, exported_name = bindings[callee]
        elif "." in callee:
            namespace, exported_name = callee.split(".", 1)
            target = namespaces.get(namespace)
            if target is None:
                return None
        else:
            return None
        local_name = exports.get(target, {}).get(exported_name)
        if local_name is None:
            return None
        function = functions.get(target, {}).get(local_name)
        if function is None:
            return resolve_import(
                target,
                local_name,
                depth + 1,
                visited | {marker},
            )
        return target, local_name, function

    def has_path_boundary_check(body, content_bytes: bytes) -> bool:
        has_resolve = False
        has_startswith = False
        for node in nodes(body):
            if node.type not in {"call_expression", "new_expression"}:
                continue
            callee = node.child_by_field_name("function")
            if callee is None:
                continue
            name = node_text(callee, content_bytes).strip()
            has_resolve |= bool(re.search(r"(?:^|\.)resolve$", name))
            has_startswith |= bool(re.search(r"\.startsWith$", name))
        return has_resolve and has_startswith

    summaries = {}
    for path, function_map in functions.items():
        content = parsed[path]["content"]
        content_bytes = parsed[path]["bytes"]
        for name, function in function_map.items():
            body_nodes = list(nodes(function["body"]))
            assignments = [
                node for node in body_nodes
                if node.type in {"variable_declarator", "assignment_expression"}
            ]
            ordered_assignments = sorted(
                assignments, key=lambda node: node.start_byte
            )

            def function_state_before(position: int):
                source_aliases = {}
                parameter_aliases = {
                    index: {parameter}
                    for index, parameter in enumerate(function["params"])
                }
                for assignment in ordered_assignments:
                    if assignment.start_byte >= position:
                        break
                    left, right = get_assignment(assignment)
                    if left is None or right is None:
                        continue
                    variable = node_text(left, content_bytes).strip()
                    if not re.fullmatch(r"[A-Za-z_$][\w$]*", variable):
                        continue
                    expression = node_text(right, content_bytes)
                    if sanitizer_pattern.search(expression):
                        source_aliases.pop(variable, None)
                        for known_names in parameter_aliases.values():
                            known_names.discard(variable)
                        continue
                    if external_source_match(expression):
                        source_aliases[variable] = source_location(
                            right, expression, content_bytes
                        )
                    else:
                        source_origin = next(
                            (
                                source_aliases[alias]
                                for alias in source_aliases
                                if re.search(
                                    rf"(?<![\w$]){re.escape(alias)}(?![\w$])",
                                    expression,
                                )
                            ),
                            None,
                        )
                        if source_origin is None:
                            source_aliases.pop(variable, None)
                        else:
                            source_aliases[variable] = source_origin
                    for known_names in parameter_aliases.values():
                        if any(
                            re.search(
                                rf"(?<![\w$]){re.escape(alias)}(?![\w$])",
                                expression,
                            )
                            for alias in known_names
                        ):
                            known_names.add(variable)
                        else:
                            known_names.discard(variable)
                return source_aliases, parameter_aliases

            return_source = None
            return_line = None
            for returned in (
                node for node in body_nodes if node.type == "return_statement"
            ):
                expression_node = returned.child_by_field_name("argument")
                if expression_node is None and returned.named_children:
                    expression_node = returned.named_children[-1]
                if expression_node is None:
                    continue
                expression = node_text(expression_node, content_bytes)
                match = external_source_match(expression)
                if sanitizer_pattern.search(expression):
                    continue
                source_aliases, _ = function_state_before(returned.start_byte)
                source_line = (
                    source_location(
                        expression_node, expression, content_bytes
                    )
                    if match else next(
                        (
                            source_aliases[alias]
                            for alias in source_aliases
                            if re.search(
                                rf"(?<![\w$]){re.escape(alias)}(?![\w$])",
                                expression,
                            )
                        ),
                        None,
                    )
                )
                if source_line is not None:
                    return_source = source_line
                    return_line = returned.start_point[0] + 1
                    break
            if (
                return_source is None
                and function["body"].type != "statement_block"
                and external_source_match(
                    node_text(function["body"], content_bytes)
                )
                and not sanitizer_pattern.search(
                    node_text(function["body"], content_bytes)
                )
            ):
                return_source = source_location(
                    function["body"],
                    node_text(function["body"], content_bytes),
                    content_bytes,
                )
                return_line = function["body"].start_point[0] + 1

            sink_summaries = []
            for node in body_nodes:
                _source_aliases, parameter_aliases = function_state_before(
                    node.start_byte
                )
                if node.type in {"call_expression", "new_expression"}:
                    callee_node = (
                        node.child_by_field_name("function")
                        or node.child_by_field_name("constructor")
                    )
                    argument_node = node.child_by_field_name("arguments")
                    if callee_node is None or argument_node is None:
                        continue
                    callee = node_text(callee_node, content_bytes)
                    kind = sink_kind(callee, promisified_aliases[path])
                    if kind is None and is_unsafe_xml_sink(callee, content):
                        kind = "xxe"
                    if kind is None:
                        continue
                    if kind == "path" and has_path_boundary_check(
                        function["body"], content_bytes
                    ):
                        continue
                    for argument in argument_node.named_children:
                        expression = node_text(argument, content_bytes)
                        if sanitizer_pattern.search(expression):
                            continue
                        for index, known_names in parameter_aliases.items():
                            if any(
                                re.search(
                                    rf"(?<![\w$]){re.escape(alias)}(?![\w$])",
                                    expression,
                                )
                                for alias in known_names
                            ):
                                sink_summaries.append({
                                    "kind": kind,
                                    "parameter": index,
                                    "line": node.start_point[0] + 1,
                                    "code": node_text(node, content_bytes),
                                })
                elif node.type == "assignment_expression":
                    left, right = get_assignment(node)
                    if left is None or right is None:
                        continue
                    left_text = node_text(left, content_bytes)
                    right_text = node_text(right, content_bytes)
                    if not re.search(
                        r"\b(?:innerHTML|outerHTML|dangerouslySetInnerHTML)\b",
                        left_text,
                    ):
                        continue
                    for index, known_names in parameter_aliases.items():
                        if any(
                            re.search(
                                rf"(?<![\w$]){re.escape(alias)}(?![\w$])",
                                right_text,
                            )
                            for alias in known_names
                        ):
                            sink_summaries.append({
                                "kind": "xss",
                                "parameter": index,
                                "line": node.start_point[0] + 1,
                                "code": node_text(node, content_bytes),
                            })
            body_text = node_text(function["body"], content_bytes)
            for parameter_index, known_names in parameter_aliases.items():
                if any(
                    re.search(
                        rf"dangerouslySetInnerHTML\s*=\s*\{{[^}}]*"
                        rf"(?<![\w$]){re.escape(alias)}(?![\w$])",
                        body_text,
                        re.DOTALL,
                    )
                    for alias in known_names
                ):
                    match = re.search(
                        r"dangerouslySetInnerHTML\s*=\s*\{",
                        body_text,
                    )
                    sink_line = (
                        function["body"].start_point[0] + 1
                        + body_text[:match.start()].count("\n")
                        if match else function["body"].start_point[0] + 1
                    )
                    sink_summaries.append({
                        "kind": "xss",
                        "parameter": parameter_index,
                        "line": sink_line,
                        "code": next(
                            (
                                line.strip()
                                for line in content.splitlines()
                                if "dangerouslySetInnerHTML" in line
                            ),
                            "dangerouslySetInnerHTML",
                        ),
                    })
            summaries[(path, name)] = {
                "return_source": return_source,
                "return_line": return_line,
                "sinks": sink_summaries,
            }

    results = []

    def flow_step(path: Path, line: int, message: str, code: str | None = None):
        lines = parsed[path]["content"].splitlines()
        actual_code = (
            lines[line - 1].strip()[:500]
            if code is None and 0 < line <= len(lines)
            else (code or "")[:500]
        )
        return {
            "file": parsed[path]["relative"],
            "line": line,
            "message": message,
            "code": actual_code,
        }

    def add_finding(
        source_path: Path,
        source_line: int,
        call_path: Path,
        call_line: int,
        call_code: str,
        sink_path: Path,
        sink_line: int,
        sink_code: str,
        kind: str,
        chain: list[str],
        flow: list[dict],
    ):
        sink_relative = parsed[sink_path]["relative"]
        call_chain = " -> ".join([
            *chain,
            f"{sink_relative}:{sink_line} ({sink_code[:160]})",
        ])
        source_relative = parsed[source_path]["relative"]
        flow_label = (
            f"Cross-File Data Flow: {source_relative} -> {sink_relative}"
            if source_relative != sink_relative
            else "Data Flow"
        )
        context_label = (
            "Cross-file data flow"
            if source_relative != sink_relative
            else "Data flow"
        )
        results.append({
            "file": sink_relative,
            "abs_path": str(sink_path),
            "line": sink_line,
            "is_binary": False,
            "issue": f"{issue_name(kind)} ({flow_label})",
            "code": sink_code[:500],
            "context": (
                f"{context_label}:\n"
                f"Source {source_relative}:{source_line}\n"
                f"Call {parsed[call_path]['relative']}:{call_line}: {call_code}\n"
                f"Sink {sink_relative}:{sink_line}: {sink_code}"
            ),
            "code_flow": flow,
            "call_chain": call_chain,
            "encoding": "utf-8",
        })

    router_exports = {}
    for path, info in parsed.items():
        content_bytes = info["bytes"]
        names = set()
        for candidate in nodes(info["root"]):
            if candidate.type != "variable_declarator":
                continue
            name_node, value_node = get_assignment(candidate)
            if name_node is None or value_node is None:
                continue
            initializer = node_text(value_node, content_bytes).strip()
            if re.search(r"(?:^|\.)(?:Router|Router\.Router)\s*\(", initializer):
                names.add(node_text(name_node, content_bytes).strip())
        exported = {
            key: local_name
            for key, local_name in exports.get(path, {}).items()
            if local_name in names
        }
        commonjs_default = re.search(
            r"\bmodule\s*\.\s*exports\s*=\s*([A-Za-z_$][\w$]*)",
            info["content"],
        )
        if commonjs_default and commonjs_default.group(1) in names:
            exported["default"] = commonjs_default.group(1)
        router_exports[path] = exported

    router_mounts = []
    for path, info in parsed.items():
        content_bytes = info["bytes"]
        bindings, namespaces = imports[path]
        for call in (
            node for node in nodes(info["root"])
            if node.type == "call_expression"
        ):
            callee_node = call.child_by_field_name("function")
            arguments_node = call.child_by_field_name("arguments")
            if callee_node is None or arguments_node is None:
                continue
            callee_text = node_text(callee_node, content_bytes).strip()
            if not callee_text.endswith(".use"):
                continue
            for argument in arguments_node.named_children:
                argument_text = node_text(argument, content_bytes).strip()
                target_path = None
                exported_name = None
                if argument.type == "identifier":
                    local_name = argument_text
                    if local_name in bindings:
                        target_path, exported_name = bindings[local_name]
                    elif local_name in namespaces:
                        target_path = namespaces[local_name]
                        exported_name = "default"
                elif argument.type == "member_expression":
                    object_node = argument.child_by_field_name("object")
                    property_node = argument.child_by_field_name("property")
                    if object_node is not None and property_node is not None:
                        namespace = node_text(object_node, content_bytes).strip()
                        if namespace in namespaces:
                            target_path = namespaces[namespace]
                            exported_name = node_text(
                                property_node, content_bytes
                            ).strip()
                if target_path is None:
                    continue
                local_router = router_exports.get(target_path, {}).get(
                    exported_name or ""
                )
                if local_router is None and exported_name == "default":
                    candidates = router_exports.get(target_path, {})
                    local_router = next(iter(candidates.values()), None) if len(
                        candidates
                    ) == 1 else None
                if local_router:
                    router_mounts.append({
                        "mount_path": path,
                        "mount_line": call.start_point[0] + 1,
                        "mount_code": node_text(call, content_bytes),
                        "router_path": target_path,
                        "router_name": local_router,
                    })

    route_methods = {
        "get", "post", "put", "patch", "delete", "options", "head", "use",
    }
    for mount in router_mounts:
        router_path = mount["router_path"]
        info = parsed[router_path]
        content_bytes = info["bytes"]
        function_map = functions.get(router_path, {})
        for route_call in (
            node for node in nodes(info["root"])
            if node.type == "call_expression"
        ):
            callee_node = route_call.child_by_field_name("function")
            arguments_node = route_call.child_by_field_name("arguments")
            if callee_node is None or arguments_node is None:
                continue
            if callee_node.type != "member_expression":
                continue
            receiver = callee_node.child_by_field_name("object")
            method = callee_node.child_by_field_name("property")
            if (
                receiver is None
                or method is None
                or node_text(receiver, content_bytes).strip() != mount["router_name"]
                or node_text(method, content_bytes).strip() not in route_methods
            ):
                continue
            route_arguments = list(arguments_node.named_children)
            handler_nodes = []
            for argument in route_arguments:
                if argument.type in {
                    "arrow_function", "function_expression",
                }:
                    handler_nodes.append((argument, None))
                elif argument.type == "identifier":
                    handler_name = node_text(argument, content_bytes).strip()
                    handler = function_map.get(handler_name)
                    if handler is not None:
                        handler_nodes.append((handler["node"], handler_name))

            for handler_node, handler_name in handler_nodes:
                body = handler_node.child_by_field_name("body")
                if body is None and handler_name:
                    body = function_map[handler_name]["body"]
                if body is None:
                    continue
                body_nodes = list(nodes(body))
                has_validated_path = has_path_boundary_check(
                    body, content_bytes
                )
                tainted_variables = {}
                assignments = sorted(
                    (
                        node for node in body_nodes
                        if node.type in {
                            "variable_declarator", "assignment_expression",
                        }
                    ),
                    key=lambda node: node.start_byte,
                )
                for assignment in assignments:
                    left, right = get_assignment(assignment)
                    if left is None or right is None:
                        continue
                    target_vars: list[str] = []
                    raw_left = node_text(left, content_bytes).strip()
                    if re.fullmatch(r"[A-Za-z_$][\w$]*", raw_left):
                        target_vars = [raw_left]
                    elif left.type in {"object_pattern", "array_pattern"}:
                        for item in nodes(left):
                            if item.type == "pair_pattern":
                                val_node = item.child_by_field_name("value")
                                if val_node is not None and val_node.type == "identifier":
                                    target_vars.append(node_text(val_node, content_bytes).strip())
                            elif item.type in {"shorthand_property_identifier_pattern", "identifier"}:
                                parent = item.parent
                                if (
                                    parent is not None
                                    and parent.type == "pair_pattern"
                                    and parent.child_by_field_name("key") == item
                                ):
                                    continue
                                name = node_text(item, content_bytes).strip()
                                if re.fullmatch(r"[A-Za-z_$][\w$]*", name):
                                    target_vars.append(name)
                    if not target_vars:
                        continue
                    expression = node_text(right, content_bytes)
                    if sanitizer_pattern.search(expression):
                        for var in target_vars:
                            tainted_variables.pop(var, None)
                        continue
                    source_match = external_source_match(expression)
                    if source_match:
                        loc = source_location(right, expression, content_bytes)
                        for var in target_vars:
                            tainted_variables[var] = (router_path, loc)
                        continue
                    origin = next(
                        (
                            tainted_variables[name]
                            for name in tainted_variables
                            if re.search(
                                rf"(?<![\w$]){re.escape(name)}(?![\w$])",
                                expression,
                            )
                        ),
                        None,
                    )
                    for var in target_vars:
                        if origin is not None:
                            tainted_variables[var] = origin
                        else:
                            tainted_variables.pop(var, None)

                route_line = route_call.start_point[0] + 1
                route_code = node_text(route_call, content_bytes)
                for call in (
                    node for node in body_nodes
                    if node.type == "call_expression"
                ):
                    call_callee = call.child_by_field_name("function")
                    call_arguments_node = call.child_by_field_name("arguments")
                    if call_callee is None or call_arguments_node is None:
                        continue
                    call_name = node_text(call_callee, content_bytes).strip()
                    arguments = list(call_arguments_node.named_children)
                    kind = sink_kind(
                        call_name,
                        promisified_aliases[router_path],
                    )
                    candidate_sinks = []
                    if kind is not None:
                        candidate_sinks.extend(
                            (kind, argument, None)
                            for argument in arguments
                        )
                    resolved = resolve_import(router_path, call_name)
                    if resolved is not None:
                        target_path, function_name, _ = resolved
                        for sink in summaries.get(
                            (target_path, function_name), {}
                        ).get("sinks", []):
                            if sink["parameter"] < len(arguments):
                                candidate_sinks.append((
                                    sink["kind"],
                                    arguments[sink["parameter"]],
                                    sink,
                                ))

                    for sink_kind_name, argument, imported_sink in candidate_sinks:
                        if sink_kind_name == "path" and has_validated_path:
                            continue
                        expression = node_text(argument, content_bytes)
                        if sanitizer_pattern.search(expression):
                            continue
                        source_match = external_source_match(expression)
                        origin = (
                            (
                                router_path,
                                source_location(argument, expression, content_bytes),
                            )
                            if source_match else next(
                                (
                                    tainted_variables[name]
                                    for name in tainted_variables
                                    if re.search(
                                        rf"(?<![\w$]){re.escape(name)}(?![\w$])",
                                        expression,
                                    )
                                ),
                                None,
                            )
                        )
                        if origin is None:
                            continue
                        sink_path = (
                            resolved[0] if imported_sink is not None
                            else router_path
                        )
                        sink_line = (
                            imported_sink["line"]
                            if imported_sink is not None
                            else call.start_point[0] + 1
                        )
                        sink_code = (
                            imported_sink["code"]
                            if imported_sink is not None
                            else node_text(call, content_bytes)
                        )
                        flow = [
                            flow_step(
                                origin[0], origin[1],
                                "Untrusted data enters the program.",
                            ),
                            flow_step(
                                router_path, route_line,
                                "Express router registers the request handler.",
                                route_code,
                            ),
                            flow_step(
                                mount["mount_path"], mount["mount_line"],
                                "Express router is mounted with app.use().",
                                mount["mount_code"],
                            ),
                        ]
                        if imported_sink is not None:
                            flow.append(flow_step(
                                router_path, call.start_point[0] + 1,
                                f"Untrusted data is passed to imported helper '{resolved[1]}'.",
                                node_text(call, content_bytes),
                            ))
                        flow.append(flow_step(
                            sink_path, sink_line,
                            "Untrusted data reaches a security-sensitive sink.",
                            sink_code,
                        ))
                        mount_relative = parsed[mount["mount_path"]]["relative"]
                        router_relative = info["relative"]
                        chain = [
                            (
                                f"{mount_relative}:{mount['mount_line']} "
                                f"({mount['mount_code'][:120]})"
                            ),
                            f"{router_relative}:{route_line} ({route_code[:120]})",
                        ]
                        if imported_sink is not None:
                            chain.append(
                                f"{parsed[sink_path]['relative']}:{function_name}"
                            )
                        add_finding(
                            origin[0], origin[1],
                            mount["mount_path"], mount["mount_line"],
                            mount["mount_code"],
                            sink_path, sink_line, sink_code,
                            sink_kind_name, chain, flow,
                        )

    for caller_path, info in parsed.items():
        content = info["content"]
        content_bytes = info["bytes"]
        call_nodes = [
            node for node in nodes(info["root"])
            if node.type in {"call_expression", "new_expression"}
        ]
        return_calls = {}
        for call in call_nodes:
            callee_node = (
                call.child_by_field_name("function")
                or call.child_by_field_name("constructor")
            )
            if callee_node is None:
                continue
            resolved = resolve_import(
                caller_path, node_text(callee_node, content_bytes).strip()
            )
            if resolved is None:
                continue
            target_path, function_name, _function = resolved
            summary = summaries.get((target_path, function_name), {})
            if summary.get("return_source") is not None:
                return_calls[call] = (
                    target_path,
                    function_name,
                    summary["return_source"],
                    summary["return_line"],
                    call.start_point[0] + 1,
                    node_text(call, content_bytes),
                )

        assignment_nodes = [
            node for node in nodes(info["root"])
            if node.type in {"variable_declarator", "assignment_expression"}
        ]
        tainted = {}

        def origin_for(return_info):
            (
                target_path, function_name, source_line, return_line,
                call_line, call_code,
            ) = return_info
            return {
                "path": target_path,
                "source_line": source_line,
                "return_line": return_line,
                "call_path": caller_path,
                "call_line": call_line,
                "call_code": call_code,
                "function": function_name,
            }

        for assignment in sorted(assignment_nodes, key=lambda node: node.start_byte):
            left, right = get_assignment(assignment)
            if left is None or right is None:
                continue
            name = node_text(left, content_bytes).strip()
            if not re.fullmatch(r"[A-Za-z_$][\w$]*", name):
                continue
            expression = node_text(right, content_bytes)
            if sanitizer_pattern.search(expression):
                tainted.pop(name, None)
                continue
            returned_origin = next(
                (
                    origin_for(return_info)
                    for returned_call, return_info in return_calls.items()
                    if returned_call.start_byte >= right.start_byte
                    and returned_call.end_byte <= right.end_byte
                ),
                None,
            )
            if returned_origin is not None:
                tainted[name] = returned_origin
                continue
            source_match = external_source_match(expression)
            if source_match:
                tainted[name] = {
                    "path": caller_path,
                    "source_line": source_location(
                        right, expression, content_bytes
                    ),
                }
                continue
            origin = next(
                (
                    item for variable, item in tainted.items()
                    if re.search(
                        rf"(?<![\w$]){re.escape(variable)}(?![\w$])",
                        expression,
                    )
                ),
                None,
            )
            if origin is None:
                tainted.pop(name, None)
            else:
                tainted[name] = origin

        for call in call_nodes:
            callee_node = (
                call.child_by_field_name("function")
                or call.child_by_field_name("constructor")
            )
            arguments_node = call.child_by_field_name("arguments")
            if callee_node is None or arguments_node is None:
                continue
            callee = node_text(callee_node, content_bytes).strip()
            kind = sink_kind(callee, promisified_aliases[caller_path])
            arguments = list(arguments_node.named_children)
            if kind is not None:
                for argument in arguments:
                    expression = node_text(argument, content_bytes)
                    if sanitizer_pattern.search(expression):
                        continue
                    returned_origin = next(
                        (
                            origin_for(return_info)
                            for returned_call, return_info in return_calls.items()
                            if returned_call == argument
                            or (
                                returned_call.start_byte >= argument.start_byte
                                and returned_call.end_byte <= argument.end_byte
                            )
                        ),
                        None,
                    )
                    origin = returned_origin or next(
                        (
                            tainted[name]
                            for name in tainted
                            if re.search(
                                rf"(?<![\w$]){re.escape(name)}(?![\w$])",
                                expression,
                            )
                            and "return_line" in tainted[name]
                        ),
                        None,
                    )
                    if origin is None:
                        continue
                    flow = [
                        flow_step(
                            origin["path"], origin["source_line"],
                            "Untrusted data enters the program.",
                        ),
                        flow_step(
                            origin["path"], origin["return_line"],
                            f"Untrusted data is returned by '{origin['function']}'.",
                        ),
                        flow_step(
                            caller_path, origin["call_line"],
                            "Untrusted data is returned by an imported helper.",
                            origin["call_code"],
                        ),
                        flow_step(
                            caller_path, call.start_point[0] + 1,
                            "Untrusted data reaches a security-sensitive sink.",
                            node_text(call, content_bytes),
                        ),
                    ]
                    add_finding(
                        origin["path"], origin["source_line"],
                        caller_path, origin["call_line"],
                        origin["call_code"], caller_path,
                        call.start_point[0] + 1, node_text(call, content_bytes),
                        kind,
                        [
                            f"{parsed[origin['path']]['relative']}:{origin['function']}",
                            f"{info['relative']}:{origin['call_line']}",
                        ],
                        flow,
                    )

            resolved = resolve_import(caller_path, callee)
            if resolved is None:
                continue
            target_path, function_name, _target_function = resolved
            for sink in summaries.get((target_path, function_name), {}).get("sinks", []):
                if sink["parameter"] >= len(arguments):
                    continue
                argument = arguments[sink["parameter"]]
                expression = node_text(argument, content_bytes)
                source_match = external_source_match(expression)
                source_line = (
                    source_location(argument, expression, content_bytes)
                    if source_match and not sanitizer_pattern.search(expression)
                    else None
                )
                if source_line is None:
                    if sanitizer_pattern.search(expression):
                        continue
                    source = next(
                        (
                            tainted[name]
                            for name in tainted
                            if re.search(
                                rf"(?<![\w$]){re.escape(name)}(?![\w$])",
                                expression,
                            )
                        ),
                        None,
                    )
                    if source is not None:
                        source_line = source["source_line"]
                        source_path = source["path"]
                    else:
                        continue
                else:
                    source_path = caller_path
                call_line = call.start_point[0] + 1
                call_code = node_text(call, content_bytes)
                flow = [
                    flow_step(
                        source_path, source_line,
                        "Untrusted data enters the program.",
                    ),
                    flow_step(
                        caller_path, call_line,
                        f"Untrusted data is passed to imported helper '{function_name}'.",
                        call_code,
                    ),
                    flow_step(
                        target_path, sink["line"],
                        "Untrusted data reaches a security-sensitive sink.",
                        sink["code"],
                    ),
                ]
                add_finding(
                    source_path, source_line, caller_path, call_line, call_code,
                    target_path, sink["line"], sink["code"], sink["kind"],
                    [
                        f"{parsed[source_path]['relative']}:{source_line}",
                        f"{info['relative']}:{function_name}",
                    ],
                    flow,
                )

        for assignment in assignment_nodes:
            left, right = get_assignment(assignment)
            if left is None or right is None:
                continue
            left_text = node_text(left, content_bytes)
            expression = node_text(right, content_bytes)
            if (
                not re.search(
                    r"\b(?:innerHTML|outerHTML|dangerouslySetInnerHTML)\b",
                    left_text,
                )
                or sanitizer_pattern.search(expression)
            ):
                continue
            origin = next(
                (
                    origin_for(value)
                    for returned_call, value in return_calls.items()
                    if returned_call.start_byte >= right.start_byte
                    and returned_call.end_byte <= right.end_byte
                ),
                None,
            )
            if origin is None:
                origin = next(
                    (
                tainted[name]
                for name in tainted
                if "return_line" in tainted[name]
                and re.search(
                    rf"(?<![\w$]){re.escape(name)}(?![\w$])",
                    expression,
                )
                    ),
                    None,
                )
            if origin is None:
                continue
            sink_line = assignment.start_point[0] + 1
            sink_code = node_text(assignment, content_bytes)
            flow = [
                flow_step(
                    origin["path"], origin["source_line"],
                    "Untrusted data enters the program.",
                ),
                flow_step(
                    origin["path"], origin["return_line"],
                    f"Untrusted data is returned by '{origin['function']}'.",
                ),
                flow_step(
                    caller_path, origin["call_line"],
                    "Untrusted data is returned by an imported helper.",
                    origin["call_code"],
                ),
                flow_step(
                    caller_path, sink_line,
                    "Untrusted data reaches a security-sensitive sink.",
                    sink_code,
                ),
            ]
            add_finding(
                origin["path"], origin["source_line"],
                caller_path, origin["call_line"], origin["call_code"],
                caller_path, sink_line, sink_code, "xss",
                [
                    f"{parsed[origin['path']]['relative']}:{origin['function']}",
                    f"{info['relative']}:{origin['call_line']}",
                ],
                flow,
            )

        for attribute in (
            node for node in nodes(info["root"])
            if node.type == "jsx_attribute"
            and "dangerouslySetInnerHTML" in node_text(node, content_bytes)
        ):
            for returned_call, return_info in return_calls.items():
                if not (
                    attribute.start_byte <= returned_call.start_byte
                    and returned_call.end_byte <= attribute.end_byte
                ):
                    continue
                origin = origin_for(return_info)
                sink_line = attribute.start_point[0] + 1
                sink_code = node_text(attribute, content_bytes)
                flow = [
                    flow_step(
                        origin["path"], origin["source_line"],
                        "Untrusted data enters the program.",
                    ),
                    flow_step(
                        origin["path"], origin["return_line"],
                        f"Untrusted data is returned by '{origin['function']}'.",
                    ),
                    flow_step(
                        caller_path, origin["call_line"],
                        "Untrusted data is returned by an imported helper.",
                        origin["call_code"],
                    ),
                    flow_step(
                        caller_path, sink_line,
                        "Untrusted data reaches a security-sensitive sink.",
                        sink_code,
                    ),
                ]
                add_finding(
                    origin["path"], origin["source_line"],
                    caller_path, origin["call_line"], origin["call_code"],
                    caller_path, sink_line, sink_code, "xss",
                    [
                        f"{parsed[origin['path']]['relative']}:{origin['function']}",
                        f"{info['relative']}:{origin['call_line']}",
                    ],
                    flow,
                )

    return results


