import ast
import builtins
import difflib
from pathlib import Path
import re
import shutil
import textwrap

try:
    from tree_sitter import Language, Parser
    import tree_sitter_c
    import tree_sitter_javascript
    import tree_sitter_php
except ImportError:
    Language = Parser = None
    tree_sitter_c = tree_sitter_javascript = tree_sitter_php = None

try:
    import tree_sitter_typescript
except ImportError:
    tree_sitter_typescript = None

COMMON_IMPORTS = {
    "os": "import os",
    "ast": "import ast",
    "json": "import json",
    "socket": "import socket",
    "ipaddress": "import ipaddress",
    "operator": "import operator",
    "subprocess": "import subprocess",
    "hashlib": "import hashlib",
    "secrets": "import secrets",
    "urlparse": "from urllib.parse import urlparse",
    "abort": "from flask import abort",
    "send_from_directory": "from flask import send_from_directory",
    "render_template_string": "from flask import render_template_string",
    "secure_filename": "from werkzeug.utils import secure_filename",
    "generate_password_hash": "from werkzeug.security import generate_password_hash",
    "check_password_hash": "from werkzeug.security import check_password_hash",
    "escape": "from markupsafe import escape",
}


class _UndefinedNameVisitor(ast.NodeVisitor):
    """AST üzerinden dosyada tanımlanmamış değişken ve eksik import isimlerini bulur."""

    def __init__(self):
        self.defined: set[str] = set(dir(builtins))
        self.loaded: set[str] = set()

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            self.defined.add(alias.asname or alias.name.split(".")[0])

    def visit_ImportFrom(self, node: ast.ImportFrom):
        for alias in node.names:
            self.defined.add(alias.asname or alias.name)

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self.defined.add(node.name)
        for arg in (
            node.args.posonlyargs
            + node.args.args
            + node.args.kwonlyargs
            + ([node.args.vararg] if node.args.vararg else [])
            + ([node.args.kwarg] if node.args.kwarg else [])
        ):
            self.defined.add(arg.arg)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self.visit_FunctionDef(node)  # type: ignore[arg-type]

    def visit_ClassDef(self, node: ast.ClassDef):
        self.defined.add(node.name)
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        if node.name:
            self.defined.add(node.name)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name):
        if isinstance(node.ctx, (ast.Store, ast.Param)):
            self.defined.add(node.id)
        elif isinstance(node.ctx, ast.Load):
            self.loaded.add(node.id)


def _find_undefined_names(tree: ast.AST) -> set[str]:
    visitor = _UndefinedNameVisitor()
    visitor.visit(tree)
    return visitor.loaded - visitor.defined


def _inject_missing_imports(code: str, undefined: set[str]) -> str:
    """Eksik standart/Flask/Werkzeug importlarını dosyanın üstüne ekler."""
    imports_to_add = [COMMON_IMPORTS[name] for name in sorted(undefined) if name in COMMON_IMPORTS]
    if not imports_to_add:
        return code

    lines = code.splitlines()
    insert_idx = 0

    # Shebang veya encoding yorumlarını atla
    while insert_idx < len(lines) and lines[insert_idx].startswith("#"):
        insert_idx += 1

    # Modül docstring varsa sonrasına ekle
    if insert_idx < len(lines) and lines[insert_idx].strip().startswith(('"""', "'''")):
        quote = lines[insert_idx].strip()[:3]
        if lines[insert_idx].strip().count(quote) >= 2 and len(lines[insert_idx].strip()) > 3:
            insert_idx += 1
        else:
            insert_idx += 1
            while insert_idx < len(lines) and quote not in lines[insert_idx]:
                insert_idx += 1
            if insert_idx < len(lines):
                insert_idx += 1

    existing_lines = {line.strip() for line in lines}
    new_imports = [imp for imp in imports_to_add if imp not in existing_lines]
    if not new_imports:
        return code

    updated_lines = lines[:insert_idx] + new_imports + lines[insert_idx:]
    return "\n".join(updated_lines) + ("\n" if code.endswith("\n") else "")


def _reindent(code: str, indent: str) -> str:
    """Üretilen güvenli kodu hedef satırın girinti seviyesine hizalar."""
    dedented = textwrap.dedent(code).strip("\n")
    return "\n".join(f"{indent}{line}" if line.strip() else "" for line in dedented.splitlines())


def _function_patch_name(fixed_code: str, suffix: str) -> str | None:
    first_line = next(
        (line.strip() for line in fixed_code.splitlines() if line.strip()),
        "",
    )
    if suffix == ".py":
        match = re.match(
            r"^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(",
            first_line,
        )
    else:
        match = re.match(
            r"^(?:async\s+)?function\s*\*?\s*&?\s*([A-Za-z_$][\w$]*)\s*\(",
            first_line,
            re.IGNORECASE if suffix == ".php" else 0,
        )
    return match.group(1) if match else None


def _replace_enclosing_python_function(
    original_content: str,
    vulnerable_line: int,
    fixed_code: str,
) -> str | None:
    try:
        original_tree = ast.parse(original_content)
        patch_tree = ast.parse(textwrap.dedent(fixed_code))
    except SyntaxError:
        return None

    original_functions = [
        node for node in ast.walk(original_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno < vulnerable_line <= (node.end_lineno or node.lineno)
    ]
    if not original_functions:
        return None
    original_function = min(
        original_functions,
        key=lambda node: (node.end_lineno or node.lineno) - node.lineno,
    )
    patch_function = next(
        (
            node for node in patch_tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ),
        None,
    )
    if patch_function is None or patch_function.name != original_function.name:
        return None

    original_lines = original_content.splitlines()
    patch_lines = textwrap.dedent(fixed_code).strip("\n").splitlines()
    if not patch_lines:
        return None
    original_start = original_function.lineno
    if (
        patch_lines[0].lstrip().startswith("@")
        and original_function.decorator_list
    ):
        original_start = min(
            decorator.lineno for decorator in original_function.decorator_list
        )
    original_end = original_function.end_lineno or original_function.lineno
    indent_line = original_lines[original_function.lineno - 1]
    indent = indent_line[: len(indent_line) - len(indent_line.lstrip())]
    replacement = _reindent("\n".join(patch_lines), indent).splitlines()
    updated_lines = (
        original_lines[: original_start - 1]
        + replacement
        + original_lines[original_end:]
    )
    return "\n".join(updated_lines) + (
        "\n" if original_content.endswith("\n") else ""
    )


def _tree_sitter_parser(suffix: str):
    if Parser is None:
        return None
    if suffix in {".js", ".jsx", ".mjs", ".cjs"}:
        grammar = tree_sitter_javascript
        factory = grammar.language
    elif suffix == ".ts":
        if tree_sitter_typescript is None:
            return None
        grammar = tree_sitter_typescript
        factory = grammar.language_typescript
    elif suffix == ".php":
        grammar = tree_sitter_php
        factory = grammar.language_php
    else:
        return None
    try:
        language = Language(factory())
        try:
            return Parser(language)
        except TypeError:
            parser = Parser()
            parser.language = language
            return parser
    except (AttributeError, TypeError, ValueError):
        return None


def _replace_enclosing_tree_sitter_function(
    original_content: str,
    vulnerable_line: int,
    fixed_code: str,
    suffix: str,
) -> str | None:
    parser = _tree_sitter_parser(suffix)
    if parser is None:
        return None
    original_bytes = original_content.encode("utf-8")
    patch_source = textwrap.dedent(fixed_code).strip("\n")
    if suffix == ".php" and not patch_source.lstrip().startswith("<?php"):
        patch_source = "<?php\n" + patch_source
    patch_bytes = patch_source.encode("utf-8")
    original_tree = parser.parse(original_bytes)
    patch_tree = parser.parse(patch_bytes)
    if original_tree.root_node.has_error or patch_tree.root_node.has_error:
        return None

    function_type = "function_definition" if suffix == ".php" else "function_declaration"

    def named_functions(root, source_bytes):
        pending = [root]
        while pending:
            node = pending.pop()
            if node.type == function_type:
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    name = source_bytes[name_node.start_byte:name_node.end_byte].decode(
                        "utf-8",
                        errors="ignore",
                    )
                    yield node, name
            pending.extend(reversed(node.children))

    patch_name = _function_patch_name(fixed_code, suffix)
    if patch_name is None:
        return None
    original_functions = [
        (node, name)
        for node, name in named_functions(original_tree.root_node, original_bytes)
        if name == patch_name
        and node.start_point.row + 1 < vulnerable_line <= node.end_point.row + 1
    ]
    if not original_functions:
        return None
    original_function = min(
        original_functions,
        key=lambda pair: pair[0].end_point.row - pair[0].start_point.row,
    )[0]
    patch_function = next(
        (
            node for node, name in named_functions(patch_tree.root_node, patch_bytes)
            if name == patch_name
        ),
        None,
    )
    if patch_function is None:
        return None
    function_source = patch_bytes[
        patch_function.start_byte:patch_function.end_byte
    ].decode("utf-8", errors="ignore")

    line_start = original_bytes.rfind(b"\n", 0, original_function.start_byte) + 1
    line_prefix = original_bytes[line_start:original_function.start_byte]
    indent_match = re.match(rb"[ \t]*", line_prefix)
    indent = indent_match.group(0).decode("utf-8") if indent_match else ""
    replacement_lines = textwrap.dedent(function_source).strip("\n").splitlines()
    if not replacement_lines:
        return None
    replacement = replacement_lines[0] + "".join(
        "\n" + (indent + line if line.strip() else "")
        for line in replacement_lines[1:]
    )
    updated_bytes = (
        original_bytes[:original_function.start_byte]
        + replacement.encode("utf-8")
        + original_bytes[original_function.end_byte:]
    )
    return updated_bytes.decode("utf-8", errors="ignore")


def _replace_vulnerable_block(
    original_content: str,
    vulnerable_code: str,
    fixed_code: str,
    suffix: str = "",
    line_hint: int | None = None,
) -> tuple[str | None, str]:
    if vulnerable_code in original_content:
        offsets = []
        offset = 0
        while True:
            offset = original_content.find(vulnerable_code, offset)
            if offset < 0:
                break
            offsets.append(offset)
            offset += len(vulnerable_code)
        match_offset = (
            min(
                offsets,
                key=lambda candidate: abs(
                    original_content.count("\n", 0, candidate) + 1 - line_hint
                ),
            )
            if line_hint and len(offsets) > 1
            else offsets[0]
        )
        vulnerable_line = original_content.count("\n", 0, match_offset) + 1
        if _function_patch_name(fixed_code, suffix):
            function_content = (
                _replace_enclosing_python_function(
                    original_content,
                    vulnerable_line,
                    fixed_code,
                )
                if suffix == ".py"
                else _replace_enclosing_tree_sitter_function(
                    original_content,
                    vulnerable_line,
                    fixed_code,
                    suffix,
                )
            )
            if function_content is not None:
                return function_content, ""
        return original_content.replace(vulnerable_code, fixed_code, 1), ""
    else:
        vuln_lines = [line.strip() for line in vulnerable_code.strip().splitlines() if line.strip()]
        if not vuln_lines:
            return None, "Eşleştirilecek geçerli satır bulunamadı."

        file_lines = original_content.splitlines()
        match_start = -1
        match_end = -1

        line_order = list(range(len(file_lines)))
        if line_hint:
            line_order.sort(key=lambda i: abs(i + 1 - line_hint))
        for i in line_order:
            if file_lines[i].strip() != vuln_lines[0]:
                continue

            v_idx = 0
            f_idx = i
            while f_idx < len(file_lines) and v_idx < len(vuln_lines):
                if not file_lines[f_idx].strip():
                    f_idx += 1
                    continue
                if file_lines[f_idx].strip() == vuln_lines[v_idx]:
                    v_idx += 1
                    f_idx += 1
                else:
                    break

            if v_idx == len(vuln_lines):
                match_start = i
                match_end = f_idx
                break

        if match_start == -1:
            return None, "Otomatik yama eşleşmedi; önerilen kodu elle uygulayabilirsiniz."

        vulnerable_line = match_start + 1
        if _function_patch_name(fixed_code, suffix):
            function_content = (
                _replace_enclosing_python_function(
                    original_content,
                    vulnerable_line,
                    fixed_code,
                )
                if suffix == ".py"
                else _replace_enclosing_tree_sitter_function(
                    original_content,
                    vulnerable_line,
                    fixed_code,
                    suffix,
                )
            )
            if function_content is not None:
                return function_content, ""

        first_line = file_lines[match_start]
        base_indent = first_line[: len(first_line) - len(first_line.lstrip())]
        indented_fix = _reindent(fixed_code, base_indent)

        new_lines = file_lines[:match_start] + indented_fix.splitlines() + file_lines[match_end:]
        updated_content = "\n".join(new_lines) + ("\n" if original_content.endswith("\n") else "")
        return updated_content, ""


def preview_patch(
    file_path: str,
    vulnerable_code: str,
    fixed_code: str,
) -> tuple[bool, str]:
    """Return a unified diff without writing or creating a backup."""
    target = Path(file_path)
    if not target.is_file() or not vulnerable_code.strip():
        return False, "Hedef dosya veya zafiyetli kod bloğu boş."
    try:
        original_content = target.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        return False, f"Dosya okunamadı: {error}"
    updated_content, error = _replace_vulnerable_block(
        original_content,
        vulnerable_code,
        fixed_code,
        target.suffix.lower(),
    )
    if updated_content is None:
        return False, error
    diff = difflib.unified_diff(
        original_content.splitlines(),
        updated_content.splitlines(),
        fromfile=f"a/{target}",
        tofile=f"b/{target}",
        lineterm="",
    )
    return True, "\n".join(diff)


def _tree_sitter_syntax_error(source: str, suffix: str) -> str | None:
    if Parser is None:
        return "Tree-sitter kurulu değil; dil sözdizimi doğrulanamadı."
    if suffix == ".ts":
        if tree_sitter_typescript is None:
            return "Tree-sitter TypeScript grammar kurulu değil."
        grammar = tree_sitter_typescript
        factory = grammar.language_typescript
    elif suffix in {".js", ".jsx", ".mjs", ".cjs"}:
        grammar = tree_sitter_javascript
        factory = grammar.language
    elif suffix == ".php":
        grammar = tree_sitter_php
        factory = grammar.language_php
    elif suffix in {".c", ".h"}:
        grammar = tree_sitter_c
        factory = grammar.language
    else:
        return None

    try:
        language = Language(factory())
        try:
            parser = Parser(language)
        except TypeError:
            parser = Parser()
            parser.language = language
        tree = parser.parse(source.encode("utf-8"))
    except (AttributeError, TypeError, ValueError) as error:
        return f"Tree-sitter ayrıştırıcısı başlatılamadı: {error}"
    if tree.root_node.has_error:
        return "Tree-sitter sözdizimi hatası"
    return None


def _validate_updated_content(
    original_content: str,
    updated_content: str,
    suffix: str,
) -> tuple[str | None, str | None]:
    if suffix == ".py":
        try:
            original_undefined = _find_undefined_names(ast.parse(original_content))
        except (SyntaxError, ValueError, RecursionError):
            original_undefined = set()
        try:
            tree = ast.parse(updated_content)
        except SyntaxError as error:
            return None, f"Python SyntaxError: {error.msg}"
        undefined = _find_undefined_names(tree)
        if undefined:
            updated_content = _inject_missing_imports(
                updated_content,
                undefined,
            )
            try:
                tree = ast.parse(updated_content)
            except SyntaxError as error:
                return None, f"Import ekleme sonrası SyntaxError: {error.msg}"
            newly_undefined = _find_undefined_names(tree) - original_undefined
            if newly_undefined:
                missing = ", ".join(sorted(newly_undefined))
                return None, f"Yeni tanımsız isim/eksik import: {missing}"
        return updated_content, None
    syntax_error = _tree_sitter_syntax_error(updated_content, suffix)
    if syntax_error:
        return None, syntax_error
    return updated_content, None


def _build_patched_content(
    original_content: str,
    patches: list[dict],
    suffix: str,
) -> tuple[str, set[int], dict[int, str]]:
    content = original_content
    applied: set[int] = set()
    errors: dict[int, str] = {}
    ordered = sorted(
        enumerate(patches),
        key=lambda pair: int(pair[1].get("line", 0) or 0),
        reverse=True,
    )
    for index, patch in ordered:
        vulnerable = patch.get("vulnerable_code", "")
        fixed = patch.get("fixed_code", "")
        if not isinstance(vulnerable, str) or not isinstance(fixed, str):
            errors[index] = "Yama kodu geçerli metin değil."
            continue
        updated, error = _replace_vulnerable_block(
            content,
            vulnerable,
            fixed,
            suffix,
            int(patch.get("line", 0) or 0) or None,
        )
        if updated is None:
            errors[index] = error
            continue
        content = updated
        applied.add(index)
    return content, applied, errors


def preview_patches(
    file_path: str,
    patches: list[dict],
    validate: bool = True,
) -> tuple[set[int], str]:
    """Build and syntax-check a set of file patches without writing them."""
    target = Path(file_path)
    if not target.is_file() or not patches:
        return set(), "Hedef dosya veya yama listesi boş."
    try:
        original = target.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        return set(), f"Dosya okunamadı: {error}"
    updated, applied, errors = _build_patched_content(
        original,
        patches,
        target.suffix.lower(),
    )
    if not applied:
        return set(), "; ".join(errors.values()) or "Uygulanabilir yama bulunamadı."
    if validate:
        updated, syntax_error = _validate_updated_content(
            original,
            updated,
            target.suffix.lower(),
        )
        if syntax_error:
            return set(), f"Dosya yama sonrası doğrulanamadı ({syntax_error})."
    diff = difflib.unified_diff(
        original.splitlines(),
        updated.splitlines(),
        fromfile=f"a/{target}",
        tofile=f"b/{target}",
        lineterm="",
    )
    return applied, "\n".join(diff)


def apply_patches(
    file_path: str,
    patches: list[dict],
    backup: bool = True,
) -> tuple[set[int], str]:
    """Apply a file's patches bottom-to-top with one write and one normal-path validation."""
    target = Path(file_path)
    if not target.is_file() or not patches:
        return set(), "Hedef dosya veya yama listesi boş."
    try:
        original = target.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        return set(), f"Dosya okunamadı: {error}"

    updated, applied, errors = _build_patched_content(
        original,
        patches,
        target.suffix.lower(),
    )
    if not applied:
        return set(), "; ".join(errors.values()) or "Uygulanabilir yama bulunamadı."

    updated, syntax_error = _validate_updated_content(
        original,
        updated,
        target.suffix.lower(),
    )
    if syntax_error:
        accepted: list[int] = []
        for index, _ in sorted(
            enumerate(patches),
            key=lambda pair: int(pair[1].get("line", 0) or 0),
            reverse=True,
        ):
            candidate_indexes = {*accepted, index}
            candidate_patches = [
                patch for patch_index, patch in enumerate(patches)
                if patch_index in candidate_indexes
            ]
            candidate, candidate_applied, candidate_errors = _build_patched_content(
                original,
                candidate_patches,
                target.suffix.lower(),
            )
            if len(candidate_applied) != len(candidate_indexes):
                errors[index] = "Yama, diğer değişikliklerle birlikte eşleşmedi."
                continue
            candidate, candidate_error = _validate_updated_content(
                original,
                candidate,
                target.suffix.lower(),
            )
            if candidate_error is None:
                accepted = list(candidate_indexes)
                updated = candidate
            else:
                errors[index] = (
                    f"Yama sözdizimi doğrulamasından geçmedi: {candidate_error}"
                )
        if not accepted:
            return set(), (
                "Dosya değişmedi; yama(lar) sözdizimi doğrulamasından geçemedi "
                f"({syntax_error})."
            )
        applied = set(accepted)

    if backup:
        backup_path = target.with_suffix(target.suffix + ".bak")
        if not backup_path.exists():
            shutil.copy2(target, backup_path)
    try:
        target.write_text(updated, encoding="utf-8")
    except OSError as error:
        return set(), f"Yama dosyaya yazılamadı: {error}"

    rejected = len(patches) - len(applied)
    message = "Düzeltildi!"
    if backup:
        message += f" (Yedek: {target.name}.bak)"
    if rejected:
        message += f" {rejected} yama doğrulama/eşleşme nedeniyle atlandı."
        details = "; ".join(errors.values())
        if details:
            message += f" Ayrıntı: {details}"
    return applied, message


def apply_patch(file_path: str, vulnerable_code: str, fixed_code: str, backup: bool = True) -> tuple[bool, str]:
    """Yamayı uygular, sözdizimi doğrular ve geçersiz değişikliği yazmadan reddeder."""
    if not vulnerable_code.strip():
        return False, "Hedef dosya veya zafiyetli kod bloğu boş."
    applied, message = apply_patches(
        file_path,
        [{
            "line": 0,
            "vulnerable_code": vulnerable_code,
            "fixed_code": fixed_code,
        }],
        backup=backup,
    )
    return 0 in applied, message
