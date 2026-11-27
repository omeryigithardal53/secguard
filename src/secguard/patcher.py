import ast
import builtins
from pathlib import Path
import shutil
import textwrap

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


def apply_patch(file_path: str, vulnerable_code: str, fixed_code: str, backup: bool = True) -> tuple[bool, str]:
    """Yamayı uygular, sözdizimi ve eksik import doğrulaması yapar; hata varsa geri alır."""
    target = Path(file_path)
    if not target.exists() or not vulnerable_code.strip():
        return False, "Hedef dosya veya zafiyetli kod bloğu boş."

    original_content = target.read_text(encoding="utf-8")

    # 1. Aşama: Birebir tam eşleşme
    if vulnerable_code in original_content:
        updated_content = original_content.replace(vulnerable_code, fixed_code, 1)
    else:
        # 2. Aşama: Girinti (indentation) ve boş satır toleranslı eşleşme
        vuln_lines = [line.strip() for line in vulnerable_code.strip().splitlines() if line.strip()]
        if not vuln_lines:
            return False, "Eşleştirilecek geçerli satır bulunamadı."

        file_lines = original_content.splitlines()
        match_start = -1
        match_end = -1

        for i in range(len(file_lines)):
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
            return False, "Otomatik yama eşleşmedi; önerilen kodu elle uygulayabilirsiniz."

        first_line = file_lines[match_start]
        base_indent = first_line[: len(first_line) - len(first_line.lstrip())]
        indented_fix = _reindent(fixed_code, base_indent)

        new_lines = file_lines[:match_start] + indented_fix.splitlines() + file_lines[match_end:]
        updated_content = "\n".join(new_lines) + ("\n" if original_content.endswith("\n") else "")

    # 3. Aşama: Python dosyaları için AST sözdizimi + otomatik import + NameError kontrolü
    if target.suffix == ".py":
        try:
            orig_tree = ast.parse(original_content)
            original_undefined = _find_undefined_names(orig_tree)
        except SyntaxError:
            original_undefined = set()

        try:
            tree = ast.parse(updated_content)
        except SyntaxError as e:
            return False, f"Yama sözdizimi hatası (SyntaxError: {e.msg}) ürettiği için geri alındı."

        undefined = _find_undefined_names(tree)
        if undefined:
            updated_content = _inject_missing_imports(updated_content, undefined)
            try:
                tree = ast.parse(updated_content)
            except SyntaxError as e:
                return False, f"Import ekleme sonrası sözdizimi hatası oluştu, geri alındı ({e.msg})."

            remaining_undefined = _find_undefined_names(tree)
            newly_undefined = remaining_undefined - original_undefined
            if newly_undefined:
                missing_str = ", ".join(sorted(newly_undefined))
                return False, f"Yama tanımsız isim/eksik import ({missing_str}) içerdiği için geri alındı."

    if backup:
        backup_path = target.with_suffix(target.suffix + ".bak")
        if not backup_path.exists():
            shutil.copy2(target, backup_path)

    target.write_text(updated_content, encoding="utf-8")
    return True, f"Düzeltildi! (Yedek: {target.name}.bak)"
