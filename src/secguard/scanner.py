import ast
from concurrent.futures import ThreadPoolExecutor
import hashlib
import inspect
import io
import json
import math
import os
import re
import struct
import subprocess
import threading
import tokenize
import zipfile
from pathlib import Path
from secguard.config import BaselineManager, ProjectConfig
from secguard.cache import ScanCache
from secguard.rules_loader import (
    CustomRule,
    discover_default_rule_paths,
    find_custom_rule_findings,
    load_custom_rules,
)

from secguard.analyzers.python_taint import (
    PLACEHOLDER_VALUE,
    SECRET_NAME,
    SECRET_SUFFIX_IGNORE,
    SENSITIVE_LOG_NAME,
    SQL_KEYWORDS,
    PythonSecurityASTVisitor,
    _STATIC_UNKNOWN,
    _ast_assigned_names,
    _call_argument_for_parameter,
    _class_attribute_taint_findings,
    _collect_vulnerable_param_summaries,
    _cross_file_python_findings,
    _deduplicate_ast_findings,
    _deduplicate_findings,
    _expression_attributes,
    _expression_names,
    _finding_category,
    _framework_route_parameters,
    _function_parameter_map,
    _function_parameter_origins,
    _function_parameters,
    _function_sanitized_values,
    _has_framework_route_decorator,
    _is_external_input,
    _is_framework_injected_parameter,
    _is_placeholder,
    _parse_python,
    _project_sanitized_for_sink,
    _project_sanitizer_sinks,
    _python_import_target,
    _python_module_name,
    _scan_python_ast,
    _shannon_entropy,
    _sink_arguments,
    _summary_snapshot,
    _tree_has_jwt_decode,
)

from secguard.analyzers.js_taint import (
    _TREE_SITTER_SANITIZERS,
    _TREE_SITTER_SOURCES,
    _cross_file_js_taint_findings,
    _remove_sanitized_javascript_xss_findings,
    _tree_sitter_parser,
    _tree_sitter_taint_findings,
)

from secguard.analyzers.iac import (
    _GITHUB_ACTIONS_UNTRUSTED_EXPRESSIONS,
    _add_iac_finding,
    _compose_secret_assignment,
    _docker_secret_assignments,
    _is_github_actions_workflow,
    _is_hardcoded_iac_value,
    _is_sensitive_host_path,
    _scan_docker_compose,
    _scan_dockerfile,
    _scan_github_actions_workflow,
    _scan_kubernetes_manifest,
    _scan_terraform_configuration,
    _terraform_module_findings,
    _terraform_block_end,
    _terraform_brace_delta,
    _terraform_open_ingress_line,
    _terraform_without_comment,
)
from secguard.analyzers.php_c_taint import (
    C_EXTENSIONS,
    _cross_file_php_c_taint_findings,
    _php_sanitized_command_lines,
    _php_sanitized_command_sink_lines,
)
from secguard.analyzers.suppressions import (
    _ISSUE_CWE_PATTERNS,
    _SUPPRESSION_MARKER,
    _has_suppression_comment,
    _mark_suppressed_findings,
    _normalized_issue_slug,
    _suppression_directives,
    _suppression_matches,
    decode_source_bytes,
    finding_cwe_ids,
    normalize_cwe_id,
)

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

# ---------------------------------------------------------------------------
# Supported extensions.
# ---------------------------------------------------------------------------
TEXT_EXTENSIONS = {
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".css",
    ".go", ".java",
    ".php", ".html",
    ".txt", ".log", ".md", ".rst", ".env", ".json",
    ".yml", ".yaml", ".ini", ".conf", ".cfg",
    ".sh", ".ps1", ".bat", ".sql",
    ".dockerfile",
    ".tf",
    ".c", ".h", ".cpp", ".cc", ".hpp",
}
BINARY_EXTENSIONS = {".exe", ".dll", ".bin", ".elf", ".so"}
APK_EXTENSIONS = {".apk"}
IGNORE_DIRS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__",
    "dist", "build", ".angular", ".next", "coverage", "vendor",
}
IGNORE_FILES = {".secguard-cache.json"}
IGNORE_FILES.update({
    ".secguard-baseline.json",
    ".secguard.yml",
    ".secguard.yaml",
    ".secguard.json",
    ".secguard-rules.yml",
})
DEFAULT_EXCLUDED_TEST_DIRS = {"test", "tests", "__tests__", "cypress", "e2e"}

JS_EXTENSIONS = {
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
}
TS_EXTENSIONS = {".ts", ".tsx", ".mts", ".cts"}
CONFIG_EXTENSIONS = {".env", ".ini", ".conf", ".cfg", ".yml", ".yaml", ".json"}
# File types that may contain unquoted values (KEY=value, key: value).
UNQUOTED_SECRET_EXTENSIONS = {".env", ".ini", ".conf", ".cfg", ".yml", ".yaml", ".sh", ".bat"}

# File types that are ignored without reporting an unsupported-format warning.
IGNORED_NON_CODE = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".bmp", ".webp", ".pdf",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".pyc", ".pyo", ".lock", ".map",
    ".zip", ".gz", ".tar", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".mp3", ".mp4",
    ".o", ".a", ".class", ".jar", ".whl", ".egg", ".db", ".sqlite", ".sqlite3",
    ".scss", ".less", ".csv", ".tsv", ".dat", ".pem.pub", ".pub",
}
RULE_SCAN_EXCLUDED_EXTENSIONS = {
    ".json", ".svg", ".css", ".scss", ".less", ".md", ".rst", ".txt", ".csv",
    ".lock", ".map",
}

MAX_TEXT_BYTES = 20 * 1024 * 1024
DEFAULT_MAX_FILE_SIZE = 1_048_576
CRITICAL_ISSUE_MARKERS = (
    "sql injection",
    "command injection",
    "command execution",
    "code execution",
    "remote code execution",
    "server-side template injection",
    "ssti",
    "pickle",
    "unsafe deserialization",
)
HIGH_ISSUE_MARKERS = (
    "cross-site scripting",
    "xss",
    "path traversal",
    "format string",
    "hardcoded secret",
    "hard-coded secret",
    "unrestricted ingress",
    "unrestricted inbound",
)
HIGH_OVERRIDE_ISSUE_MARKERS = (
    "ssrf",
    "xxe",
    "ssti; untrusted user input",
    "zip slip",
    "zip/tar slip",
    "extractall",
    "open redirect (untrusted redirect target)",
    "code execution risk (untrusted vm",
    "insecure jwt verification",
    "aws access key id",
    "stripe live key",
)
STATIC_CODE_LITERAL_CALL = re.compile(
    r"""(?:new\s+)?(?:eval|Function|setTimeout|setInterval)\s*\(\s*"""
    r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')\s*\)"""
)


def _static_javascript_eval_locations(
    content: str,
    ext: str,
) -> set[tuple[int, int]]:
    parser = _tree_sitter_parser(ext)
    if parser is None:
        return set()

    content_bytes = content.encode("utf-8")
    tree = parser.parse(content_bytes)
    function_scopes = {
        "function_declaration",
        "function_expression",
        "arrow_function",
        "method_definition",
        "generator_function_declaration",
        "generator_function",
    }

    def walk(node):
        pending = [node]
        while pending:
            current = pending.pop()
            yield current
            pending.extend(reversed(current.named_children))

    def scope_bindings(scope) -> dict[str, bool]:
        declarations: dict[str, list[bool]] = {}
        writes: dict[str, int] = {}
        pending = [scope]
        while pending:
            node = pending.pop()
            if node is not scope and node.type in function_scopes:
                continue
            if node.type in {"formal_parameters", "parameter"}:
                for child in walk(node):
                    if child.type == "identifier":
                        declarations.setdefault(
                            content_bytes[child.start_byte:child.end_byte].decode(
                                "utf-8", errors="ignore"
                            ),
                            [],
                        ).append(False)
                        name = content_bytes[
                            child.start_byte:child.end_byte
                        ].decode("utf-8", errors="ignore")
                        writes[name] = writes.get(name, 0) + 1
            if node.type == "variable_declarator":
                name_node = node.child_by_field_name("name")
                value_node = node.child_by_field_name("value")
                names = (
                    [content_bytes[name_node.start_byte:name_node.end_byte].decode(
                        "utf-8", errors="ignore"
                    )]
                    if name_node is not None and name_node.type == "identifier"
                    else [
                        content_bytes[item.start_byte:item.end_byte].decode(
                            "utf-8", errors="ignore"
                        )
                        for item in walk(name_node)
                        if item.type == "identifier"
                    ]
                )
                literal_value = bool(
                    value_node is not None
                    and (
                        value_node.type in {"string", "number"}
                        or value_node.type == "template_string"
                        and all(
                            item.type == "string_fragment"
                            for item in value_node.named_children
                        )
                    )
                )
                for name in names:
                    declarations.setdefault(name, []).append(literal_value)
                    writes[name] = writes.get(name, 0) + 1
            elif node.type == "assignment_expression":
                target = node.child_by_field_name("left")
                if target is not None and target.type == "identifier":
                    name = content_bytes[target.start_byte:target.end_byte].decode(
                        "utf-8", errors="ignore"
                    )
                    writes[name] = writes.get(name, 0) + 1
            elif node.type == "update_expression":
                for child in node.named_children:
                    if child.type == "identifier":
                        name = content_bytes[child.start_byte:child.end_byte].decode(
                            "utf-8", errors="ignore"
                        )
                        writes[name] = writes.get(name, 0) + 1
            pending.extend(reversed(node.named_children))

        return {
            name: len(values) == 1 and values[0] and writes.get(name) == 1
            for name, values in declarations.items()
        }

    def expression_is_static(node, visible_bindings: list[dict[str, bool]]) -> bool:
        if node.type in {"string", "number"}:
            return True
        if node.type == "template_string":
            return all(
                child.type == "string_fragment"
                for child in node.named_children
            )
        if node.type == "identifier":
            name = content_bytes[node.start_byte:node.end_byte].decode(
                "utf-8", errors="ignore"
            )
            for bindings in visible_bindings:
                if name in bindings:
                    return bindings[name]
            return False
        if node.type == "parenthesized_expression":
            children = node.named_children
            return len(children) == 1 and expression_is_static(
                children[0], visible_bindings
            )
        if node.type == "binary_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            operator = next(
                (
                    child.type
                    for child in node.children
                    if child.type in {"+", "-", "*", "/", "%", "**"}
                ),
                "",
            )
            return (
                operator == "+"
                and left is not None
                and right is not None
                and expression_is_static(left, visible_bindings)
                and expression_is_static(right, visible_bindings)
            )
        return False

    safe_locations = set()
    for node in walk(tree.root_node):
        if node.type != "call_expression":
            continue
        callee = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if (
            callee is None
            or content_bytes[callee.start_byte:callee.end_byte] != b"eval"
            or arguments is None
            or not arguments.named_children
        ):
            continue

        scopes = []
        ancestor = node.parent
        while ancestor is not None:
            if ancestor.type in function_scopes or ancestor.type == "program":
                scopes.append(scope_bindings(ancestor))
            ancestor = ancestor.parent
        visible_bindings = scopes
        if expression_is_static(
            arguments.named_children[0],
            visible_bindings,
        ):
            safe_locations.add(
                (node.start_point[0] + 1, node.start_point[1])
            )
    return safe_locations


def ensure_finding_severity(finding: dict) -> dict:
    """Assign a conservative default severity when static rules omit one."""
    severity = finding.get("severity")
    issue = str(finding.get("issue") or "").lower()
    if any(marker in issue for marker in HIGH_OVERRIDE_ISSUE_MARKERS):
        if not isinstance(severity, str) or severity.upper() not in {
            "HIGH", "CRITICAL",
        }:
            finding["severity"] = "HIGH"
        return finding
    if isinstance(severity, str) and severity.strip():
        return finding

    if (
        any(marker in issue for marker in CRITICAL_ISSUE_MARKERS)
        or re.search(r"\brce\b", issue)
    ):
        finding["severity"] = "CRITICAL"
    elif any(marker in issue for marker in HIGH_ISSUE_MARKERS):
        finding["severity"] = "HIGH"
    else:
        finding["severity"] = "MEDIUM"
    return finding
MINIFIED_SAMPLE_BYTES = 8 * 1024
MINIFIED_FILENAME_SUFFIXES = (
    ".min.js",
    ".min.mjs",
    ".min.cjs",
    ".min.css",
    ".bundle.js",
    ".chunk.js",
    ".map",
)
VENDORED_JS_FILENAMES = {
    "three.js",
    "jquery.js",
    "bootstrap.js",
    "vendor.js",
    "bundle.js",
}
MAX_BINARY_BYTES = 100 * 1024 * 1024
MAX_APK_ENTRY_BYTES = 32 * 1024 * 1024
MAX_APK_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
MAX_LINE_LEN = 2000
MAX_FINDINGS_PER_RULE = 25

# Statistics from the latest scan distinguish no findings from skipped files.
SCAN_STATS: dict = {}
SCAN_STATS_LOCK = threading.Lock()




def get_scan_stats() -> dict:
    return SCAN_STATS


def _is_known_minified_filename(filename: str) -> bool:
    lowered = filename.lower()
    return (
        lowered in VENDORED_JS_FILENAMES
        or lowered.endswith((".min.js", ".bundle.js"))
        or lowered.endswith(MINIFIED_FILENAME_SUFFIXES)
    )


def _is_skipped_filename(filename: str, explicit_target: bool = False) -> bool:
    return not (
        explicit_target and filename.casefold() in VENDORED_JS_FILENAMES
    ) and _is_known_minified_filename(filename)


def _is_minified_content(file_path: Path) -> bool:
    try:
        with file_path.open("rb") as source_file:
            sample = source_file.read(MINIFIED_SAMPLE_BYTES)
    except OSError:
        return False

    content, _encoding = decode_source_bytes(sample)
    nonempty_lines = [line.strip() for line in content.splitlines() if line.strip()]
    if not nonempty_lines:
        return False
    return (
        max(map(len, nonempty_lines)) > MAX_LINE_LEN
        or sum(map(len, nonempty_lines)) / len(nonempty_lines) > 500
    )




def R(name: str, pattern: str, exclude: str | None = None):
    """Build a (rule name, pattern, exclusion pattern) tuple."""
    return (
        RULE_NAMES[name] if name.startswith("scan.rule.") else name,
        re.compile(pattern, re.IGNORECASE),
        re.compile(exclude, re.IGNORECASE) if exclude else None,
    )


RULE_NAMES = {
    "scan.rule.command_execution": "Dangerous Code / Command Execution",
    "scan.rule.weak_hash_lib": "Weak Cryptographic Hash (hashlib.md5/sha1)",
    "scan.rule.unsafe_yaml": "Unsafe YAML Deserialization (yaml.load)",
    "scan.rule.tls_verify_disabled": "SSL/TLS Certificate Verification Disabled (verify=False)",
    "scan.rule.unsafe_server_debug": "Unsafe Server Configuration (debug=True)",
    "scan.rule.ssti_render": "Potential SSTI / XSS (dynamic render_template_string)",
    "scan.rule.sql_concat": "Potential SQL Injection (string concatenation)",
    "scan.rule.path_join": "Potential Path Traversal (dynamic Path concatenation)",
    "scan.rule.auth_or": "Authorization Logic Review (OR-based access control)",
    "scan.rule.eval_assert": "Code Execution Risk (eval / assert / create_function)",
    "scan.rule.lfi_rfi": "Potential LFI/RFI (Dynamic include/require)",
    "scan.rule.sql_dynamic": "SQL Injection Risk (Dynamic Query)",
    "scan.rule.unrestricted_upload": "Unrestricted File Upload (move_uploaded_file)",
    "scan.rule.unsafe_unserialize": "Unsafe Deserialization (unrestricted unserialize)",
    "scan.rule.location_redirect": "Potential Open Redirect (Location header)",
    "scan.rule.path_ssrf": "Potential Path Traversal / SSRF (dynamic file path)",
    "scan.rule.reflected_xss": "Potential Reflected XSS (unescaped user input in output)",
    "scan.rule.stored_xss": "Potential Stored XSS (unescaped database output)",
    "scan.rule.weak_hash": "Weak Cryptographic Hash (md5/sha1)",
    "scan.rule.phpinfo": "Information Disclosure (phpinfo)",
    "scan.rule.db_hardcoded_credentials": "Hardcoded Credentials (database connection)",
    "scan.rule.curl_tls_disabled": "TLS Verification Disabled (cURL)",
    "scan.rule.extract_get": "Variable Overwrite Risk (extract($_GET))",
    "scan.rule.extract_dynamic": "Variable Overwrite Risk (extract / parse_str / $$)",
    "scan.rule.display_errors": "Error Display Enabled (display_errors)",
    "scan.rule.insecure_cookie_flags": "Insecure Cookie (missing httponly/secure flags)",
    "scan.rule.unsafe_cors": "Unsafe CORS Configuration",
    "scan.rule.weak_random_php": "Weak Randomness (rand/mt_rand/uniqid)",
    "scan.rule.dom_xss": "Potential DOM XSS (innerHTML / document.write)",
    "scan.rule.eval_function": "Code Execution Risk (eval / Function / string setTimeout)",
    "scan.rule.unsafe_source": "Unsafe Resource Loading (http:// script/iframe/link)",
    "scan.rule.sri_missing": "Missing Integrity Check (SRI) - External Script",
    "scan.rule.tabnabbing": "Tabnabbing Risk (target=_blank without rel=noopener)",
    "scan.rule.insecure_form": "Insecure Form (http:// action)",
    "scan.rule.iframe_sandbox": "Missing iframe sandbox",
    "scan.rule.hidden_sensitive_data": "Sensitive Data in Hidden Field (hidden input)",
    "scan.rule.comment_sensitive_data": "Sensitive Data in HTML Comment",
    "scan.rule.remote_shell": "Download and Execute Remote Script (curl|wget | sh)",
    "scan.rule.reverse_shell": "Possible Reverse Shell / Backdoor",
    "scan.rule.obfuscated_shell": "Obfuscated Command Execution (base64 | sh / eval)",
    "scan.rule.dynamic_eval": "Dynamic Command Execution (eval)",
    "scan.rule.dangerous_permissions": "Dangerous Permissions (chmod 777/666)",
    "scan.rule.suid_sgid": "SUID/SGID Bit Configuration",
    "scan.rule.variable_rm": "Variable-Based rm -rf (empty variable risk)",
    "scan.rule.curl_tls_flags": "TLS Verification Disabled (curl -k / wget --no-check-certificate)",
    "scan.rule.password_cli": "Password on Command Line (sshpass / mysql -p / curl -u)",
    "scan.rule.predictable_tmp": "Predictable Temporary File (fixed /tmp name)",
    "scan.rule.shell_injection_bash": "Shell Injection Risk (bash -c + variable)",
    "scan.rule.unquoted_args": "Unquoted Positional Parameter ($1/$@)",
    "scan.rule.weak_hash_sum": "Weak Cryptographic Hash (md5sum/sha1sum)",
    "scan.rule.sudo_password_pipe": "Passwordless sudo / Password Pipe",
    "scan.rule.public_service": "Service Listening on All Network Interfaces (0.0.0.0)",
    "scan.rule.powershell_cradle": "Download and Execute Remote Code (Download Cradle + IEX)",
    "scan.rule.invoke_expression": "Dynamic Code Execution (Invoke-Expression / iex)",
    "scan.rule.encoded_command": "Encoded / Obfuscated Command (EncodedCommand / FromBase64String)",
    "scan.rule.execution_policy": "Security Policy Bypass (ExecutionPolicy Bypass)",
    "scan.rule.hidden_window": "Hidden Window / Background Execution",
    "scan.rule.defender_disabled": "Antivirus / Defender Disabled",
    "scan.rule.tls_disabled": "TLS Verification Disabled",
    "scan.rule.plaintext_password": "Plaintext Password (ConvertTo-SecureString -AsPlainText)",
    "scan.rule.process_injection": "Process Injection / Win32 API Abuse",
    "scan.rule.persistence": "Persistence (Run Key / Scheduled Task / Service)",
    "scan.rule.account_manipulation": "Privilege / Account Manipulation",
    "scan.rule.command_injection_cmd": "Command Injection Risk (cmd /c / Start-Process + variable)",
    "scan.rule.suspicious_powershell": "Suspicious PowerShell Execution (encoded / bypass / hidden / IEX)",
    "scan.rule.lolbin": "Download / Execution via LOLBin (certutil, bitsadmin, mshta, regsvr32, rundll32)",
    "scan.rule.privilege_escalation": "Privilege Escalation / Account Creation (net user /add, localgroup administrators)",
    "scan.rule.persistence_windows": "Persistence (Registry Run / schtasks / Startup)",
    "scan.rule.disable_security": "Security Controls Disabled (firewall / Defender / UAC)",
    "scan.rule.ransomware_cleanup": "Ransomware / Trace-Removal Behavior (vssadmin, wbadmin, bcdedit, wevtutil)",
    "scan.rule.everyone_full_control": "Dangerous File Permissions (Everyone Full Control)",
    "scan.rule.password_runas": "Password on Command Line (runas /savecred, net use, schtasks /rp)",
    "scan.rule.remote_script_url": "Remote Script Execution (HTTP(S) URL)",
    "scan.rule.dangerous_delete": "Dangerous Deletion / Formatting",
    "scan.rule.excessive_grants": "Excessive Privileges (GRANT ALL / *.* / WITH GRANT OPTION)",
    "scan.rule.any_host_access": "Access from Any Host (@'%')",
    "scan.rule.sql_hardcoded_password": "Hardcoded Password (CREATE USER / IDENTIFIED BY / PASSWORD)",
    "scan.rule.empty_password": "Account with Empty Password",
    "scan.rule.weak_password_storage": "Weak Password Storage (MD5 / SHA1 / PASSWORD())",
    "scan.rule.dangerous_db_feature": "Dangerous Server Feature (xp_cmdshell / OLE / LOAD_FILE / INTO OUTFILE / COPY PROGRAM)",
    "scan.rule.sql_dynamic_execution": "Dynamic SQL (EXEC / sp_executesql / EXECUTE IMMEDIATE)",
    "scan.rule.sql_missing_where": "UPDATE/DELETE Without WHERE",
    "scan.rule.sensitive_column": "Sensitive Field Stored in Plaintext (card / TCKN / SSN)",
    "scan.rule.security_feature_off": "Security Feature Disabled (skip-grant-tables / local_infile / TRUSTWORTHY)",
    "scan.rule.debug_enabled": "Debug Mode Enabled",
    "scan.rule.all_interfaces": "Listening on All Network Interfaces (0.0.0.0)",
    "scan.rule.tls_verification_off": "TLS / Certificate Verification Disabled",
    "scan.rule.weak_tls": "Weak / Deprecated TLS-SSL Protocol",
    "scan.rule.weak_cipher": "Weak Cipher Suite (RC4/DES/NULL/EXPORT/MD5)",
    "scan.rule.directory_listing": "Directory Listing / Version Information Disclosure",
    "scan.rule.unsafe_ssh": "Insecure SSH Configuration",
    "scan.rule.unsafe_php_config": "Insecure PHP Setting (allow_url_include / register_globals / display_errors / cookie flags)",
    "scan.rule.unsafe_db_config": "Insecure Database / Service Configuration (protected-mode, skip-grant-tables, local-infile)",
    "scan.rule.unsafe_session": "Insecure Cookie / Session Setting",
    "scan.rule.auth_csrf_disabled": "Authentication / CSRF Protection Disabled",
    "scan.rule.privileged_container": "Privileged Container / Running as Root",
    "scan.rule.supply_chain": "Supply Chain Risk (download/execute in install script)",
    "scan.rule.unpinned_dependency": "Unpinned Dependency Version (* / latest)",
    "scan.rule.http_dependency": "Unencrypted Dependency Source (http://)",
    "scan.rule.log4shell": "Log4Shell / JNDI Injection Attempt",
    "scan.rule.log_sql_attempt": "SQL Injection Attempt (Log)",
    "scan.rule.log_path_attempt": "Path Traversal / Sensitive File Access Attempt (Log)",
    "scan.rule.log_xss_attempt": "XSS Attempt (Log)",
    "scan.rule.log_command_webshell": "Command Injection / Web Shell Attempt (Log)",
    "scan.rule.log_sensitive_data": "Sensitive Data Written to Log (Authorization / Bearer / password)",
    "scan.rule.log_stack_trace": "Error Details / Stack Trace Disclosure",
    "scan.rule.gets": "Dangerous Function: gets() (unbounded read)",
    "scan.rule.buffer_overflow_copy": "Buffer Overflow Risk (strcpy/strcat/wcscpy)",
    "scan.rule.buffer_overflow_format": "Buffer Overflow Risk (sprintf/vsprintf)",
    "scan.rule.scanf_unbounded": "Unbounded Input Read (scanf %s)",
    "scan.rule.format_string": "Format String Vulnerability (user-controlled format)",
    "scan.rule.command_injection_native": "Command Injection Risk (variable passed to system/popen/exec*)",
    "scan.rule.integer_overflow_assign": "Integer Overflow Risk (multiplication assigned to int)",
    "scan.rule.integer_overflow_alloc": "Integer Overflow Risk (multiplication in malloc/alloca)",
    "scan.rule.weak_random_native": "Weak Randomness (rand/srand/random)",
    "scan.rule.unsafe_temp_native": "Insecure Temporary File (mktemp/tmpnam/tempnam)",
    "scan.rule.native_permissions": "Dangerous Permissions (chmod 0777 / umask 0)",
    "scan.rule.length_copy": "Copy Length Derived from Source (strncpy/memcpy + strlen)",
    "scan.rule.argv_file_access": "File Access Using User Input (argv)",
    "scan.rule.native_hardcoded_secret": "Hardcoded Password / Key (#define / string literal)",
}


# ---------------------------------------------------------------------------
# Secret key and password detection (all text files)
# ---------------------------------------------------------------------------

SECRET_QUOTED = re.compile(
    r"(?i)" + SECRET_NAME + r"""\w*["']?\s*(?::=|=>|[:=])\s*(?P<q>["'`])(?P<val>[^"'`\n]{8,512}?)(?P=q)"""
)
SECRET_UNQUOTED = re.compile(
    r"""(?i)(?P<key>[\w.\-]*""" + SECRET_NAME + r"""(?P<suf>\w*))["']?\s*(?::=|[:=])\s*(?P<val>[^\s"'`#;,{}()\[\]<>]{8,512})"""
)

URI_PASSWORD = re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://[^:\s'\"/@]+:[^@\s'\"]+@[^\s'\"]+")
URI_PLACEHOLDER = re.compile(r"://[^:\s]+:(?:\$|\{|<|%|\*|x{3,}@)", re.IGNORECASE)
SECRET_FAST_CANDIDATE = re.compile(
    r"(?i)(?P<key>" + SECRET_NAME + r")|"
    r"""(?P<token>["'`][A-Za-z0-9_+/=-]{32,512}["'`])"""
)
HIGH_ENTROPY_QUOTED = re.compile(
    r"""(?P<q>["'`])(?P<val>[A-Za-z0-9_+/=-]{32,512})(?P=q)"""
)
_LIBXMLJS_PARSER_CALL = re.compile(
    r"\b(?:[\w$]+\s*\.\s*)*parseXml(?:String)?\s*\(",
    re.IGNORECASE,
)
_UNSAFE_XML_OPTIONS = re.compile(
    r"\b(?:noent|dtdload|dtdattr|resolveExternals|externalEntities)"
    r"\s*:\s*true\b",
    re.IGNORECASE,
)
_ARCHIVE_EXTRACT_CALL = re.compile(
    r"\b(?:unzipper\s*\.\s*(?:Extract|Open\s*\.\s*(?:buffer|file))|"
    r"\w+\s*\.\s*(?:extractAllTo|extractEntryTo))\s*\(",
    re.IGNORECASE,
)
_ARCHIVE_PATH_VALIDATION = re.compile(
    r"\b(?:startsWith|secure_filename|sanitizePath|validateArchivePath|"
    r"isPathInside)\s*\(",
    re.IGNORECASE,
)
_HASHIDS_CALL = re.compile(r"\b(?:new\s+)?Hashids\s*\([^)]*\)", re.IGNORECASE)
_EVM_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}\Z")
_CHARACTER_SET_SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "0123456789",
)
KNOWN_SECRET_FAST_REJECT = re.compile(
    r"(?i)(?:AKIA|ASIA|gh[pousr]_|glpat-|AIza|xox[abprs]-|[sr]k_live_|sk-|"
    r"npm_|SG\.|-----BEGIN |eyJ|[0-9]{8,10}:|discord(?:app)?\.com/api/webhooks/)"
)
LONG_LINE_SECRET_PREFIX = re.compile(
    r"(?i)(?:AKIA|ASIA|ghp_|gho_|glpat-|xox|sk-|-----BEGIN)"
)
RULE_KEYWORD_PREFIX = re.compile(
    r"^(?:\^|\\b|\\s\*|\\s\+)*([A-Za-z][A-Za-z0-9_]*)"
)
EXAMPLE_TEST_NAME = re.compile(r"(?:^|[._-])tests?(?:[._-]|$)")
PYTHON_RULE_NAME = re.compile(r"(?i)(?:pattern|regex|rule)")
PATH_LIKE_SECRET = re.compile(r"^(?:\.{1,2}[\\/]|[\\/]|~[\\/]|[A-Za-z]:[\\/])")
STATIC_DATA_DIRS = {"i18n", "locale", "locales"}
LOCK_FILE_NAMES = {
    "npm-shrinkwrap.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "poetry.lock",
    "pipfile.lock",
    "cargo.lock",
    "composer.lock",
}
LOCK_FILE_NAMES_CASEFOLD = frozenset(name.casefold() for name in LOCK_FILE_NAMES)

# Secret rule labels are fixed English strings to keep findings language-independent.
KNOWN_SECRET_RULES = [
    ("AWS Access Key ID (Recognized Secret Format)", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub Token (Recognized Secret Format)", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitLab Token (Recognized Secret Format)", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("Google API Key (Recognized Secret Format)", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack Token (Recognized Secret Format)", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("Stripe Live Key (Recognized Secret Format)", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b")),
    ("OpenAI API Key (Recognized Secret Format)", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("Anthropic API Key (Recognized Secret Format)", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("npm Access Token (Recognized Secret Format)", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("SendGrid API Key (Recognized Secret Format)", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b")),
    ("Private Key File (PEM Private Key)", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY")),
    ("JWT Token Leak", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("Telegram Bot Token Leak", re.compile(r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b")),
    ("Discord Webhook Leak", re.compile(r"discord(?:app)?\.com/api/webhooks/\d+/[\w\-]+")),
]
DOCUMENT_SECRET_RULES = {
    "AWS Access Key ID (Recognized Secret Format)",
    "GitHub Token (Recognized Secret Format)",
    "GitLab Token (Recognized Secret Format)",
    "Slack Token (Recognized Secret Format)",
    "OpenAI API Key (Recognized Secret Format)",
    "Anthropic API Key (Recognized Secret Format)",
    "Private Key File (PEM Private Key)",
}

# ---------------------------------------------------------------------------
# Python (fallback regex rules for cases missed by AST and legacy rules)
# ---------------------------------------------------------------------------
STATIC_PATTERNS = {
    "Hardcoded Secret / API Key": re.compile(
        r"(?i)(api_key|secret_key|password|passwd|pwd|secret|token|auth_token|access_key|aws_secret_access_key|aws_access_key_id|private_key|client_secret|jwt_secret)[\"']?\s*[:=]\s*['\"`]?[A-Za-z0-9_\-\.!@#$%^&*+/=]{4,}['\"`]?"
    ),
    "Cleartext Password in Database / Service URI": URI_PASSWORD,
    "Dangerous Code / Command Execution": re.compile(
        r"\b(eval|exec|os\.system|os\.popen|pickle\.loads|__import__)\s*\(|shell\s*=\s*True"
    ),
    "Potential SQL Injection (string concatenation)": re.compile(
        r"(?i)(f['\"].*(SELECT|INSERT|UPDATE|DELETE)|(SELECT|INSERT|UPDATE|DELETE).*(\+|%s|\{))"
    ),
}

PY_FALLBACK_RULES = [
    R("scan.rule.command_execution", r"\b(?:eval|exec|os\.system|os\.popen|pickle\.loads?|__import__)\s*\(|shell\s*=\s*True"),
    R("scan.rule.weak_hash_lib", r"\bhashlib\.(?:md5|sha1)\s*\("),
    R("scan.rule.unsafe_yaml", r"\byaml\.load\s*\(", r"SafeLoader"),
    R("scan.rule.tls_verify_disabled", r"\bverify\s*=\s*False"),
    R("scan.rule.unsafe_server_debug", r"\bdebug\s*=\s*True"),
    R("scan.rule.ssti_render", r"\brender_template_string\s*\(\s*[^\s\"')]"),
    R("scan.rule.sql_concat", r"(?:f['\"].*(?:SELECT|INSERT|UPDATE|DELETE)|(?:SELECT|INSERT|UPDATE|DELETE).*(?:\+|%s|\{))"),
        R("scan.rule.path_join",
            r"\bPath\s*\([^)]*\)\s*/\s*[A-Za-z_]\w*",
            r"\b(?:resolve|relative_to|is_relative_to|secure_filename)\s*\("),
        R("scan.rule.auth_or",
            r"\breturn\b[^#\n]*\b(?:is_owner|is_admin|role|admin|permission|authorized)\b[^#\n]*\bor\b"),
]

# ---------------------------------------------------------------------------
# JavaScript / TypeScript / Node.js
# ---------------------------------------------------------------------------
JS_PATTERNS = {
    "Hardcoded Secret / API Key": re.compile(
        r"""(?i)\b(jwt_secret|secret|password|passwd|pwd|token|api[_-]?key|db_pass)\b\s*[:=]\s*["'`]([^"'`\n]{4,})["'`]"""
    ),
    "Potential SQL Injection (string concatenation)": re.compile(
        r"""(?i)(`[^`]*\b(SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|["'][^"']*\b(SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+)"""
    ),
    "Dangerous Code / Command Execution": re.compile(
        r"""\bchild_process\.(?:exec|execSync)\s*\(|\b(?:exec|execSync)\s*\((?=.*(?:\+|\$\{))|\bspawn\s*\(.*shell\s*:\s*true"""
    ),
    "Potential Path Traversal (dynamic Path concatenation)": re.compile(
        r"""\b(readFile|readFileSync|writeFile|writeFileSync|createReadStream|sendFile|download)\s*\((?=.*(?:\+|\$\{))"""
    ),
    "Potential Reflected XSS (unescaped user input in output)": re.compile(
        r"""\bres\.(send|write|end)\s*\((?=.*(?:\+|\$\{))"""
    ),
    "Code Execution Risk (eval / Function / string setTimeout)": re.compile(
        r"""\b(eval|vm\.runInNewContext|vm\.runInThisContext)\s*\(|\bnew\s+Function\s*\("""
    ),
    "Insecure JWT Verification (jwt.decode)": re.compile(r"""\bjwt\.decode\s*\("""),
    "Weak JWT Signing / Authorization Control (jwt.sign)": re.compile(r"""\bjwt\.sign\s*\("""),
    "Insecure JWT Settings (algorithm none / ignoreExpiration)": re.compile(
        r"""(?i)algorithms?\s*:\s*\[?\s*["'`]none["'`]|ignoreExpiration\s*:\s*true"""
    ),
    "Potential Open Redirect (Unvalidated Redirect)": re.compile(
        r"""\bres\.redirect\s*\((?!\s*["'`]/[^/"'`])"""
    ),
    "Listening on All Network Interfaces (0.0.0.0)": re.compile(
        r"""\.listen\s*\([^)]*["'`]0\.0\.0\.0["'`]"""
    ),
    "Potential DOM XSS (innerHTML / document.write)": re.compile(
        r"""\.(?:innerHTML|outerHTML)\s*\+?=|\bdocument\.write(?:ln)?\s*\(|\binsertAdjacentHTML\s*\(|dangerouslySetInnerHTML"""
    ),
    "Obfuscated Dynamic Call (Obfuscated eval)": re.compile(
        r"""(?:"ev"\s*\+\s*"al"|'ev'\s*\+\s*'al'|\bwindow\s*\[[^\]]+\]|\b__builtins__\s*\[[^\]]+\]|\b(?:const|let|var)\s+\w+\s*=\s*eval\b)"""
    ),
    "Code Execution Risk (Sink after Base64 decoding)": re.compile(
        r"""(?:atob\s*\(|Buffer\.from\s*\([^)]*base64|base64(?:\.b64decode)?\s*\()[\s\S]{0,500}?\b(?:eval|Function|exec|execSync|runInNewContext)\s*\("""
    ),
    "Code Execution Risk (vm.runInNewContext)": re.compile(
        r"""\bvm\.runInNewContext\s*\("""
    ),
    "NoSQL Injection Risk (User Input Directly in Query)": re.compile(
        r"""\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|aggregate)\s*\(\s*(?:req\.(?:body|query|params)\b|\{[^}]*req\.(?:body|query|params))|\$where"""
    ),
    "Potential SSRF (User-Controlled URL)": re.compile(
        r"""\b(?:fetch|axios(?:\.(?:get|post|put|delete|request))?|request(?:\.(?:get|post|put|delete|request))?|http\.get|https\.get|got|superagent(?:\.(?:get|post|put|delete))?)\s*\(\s*(?:req|request)\s*\.\s*(?:query|body|params)\b"""
    ),
    "TLS Verification Disabled (rejectUnauthorized=false)": re.compile(
        r"""rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["'`]?0"""
    ),
    "Weak Cryptographic Hash (md5/sha1)": re.compile(
        r"""(?i)createHash\s*\(\s*["'`](?:md5|sha1)["'`]"""
    ),
    "Weak Randomness (Math.random)": re.compile(r"""\bMath\.random\s*\("""),
    "Unsafe CORS Configuration": re.compile(
        r"""\bcors\s*\(\s*\)|origin\s*:\s*["'`]\*["'`]|Access-Control-Allow-Origin["'`]?\s*[,:]\s*["'`]\*"""
    ),
}

# ---------------------------------------------------------------------------
# PHP
# ---------------------------------------------------------------------------
_XSS_SAFE = r"htmlspecialchars|htmlentities|esc_html|esc_attr|intval|\(int\)|filter_var|strip_tags|json_encode"

PHP_RULES = [
    R("scan.rule.command_execution",
      r"\b(?:shell_exec|exec|system|passthru|popen|proc_open|pcntl_exec)\s*\([^;]*\$|`[^`]*\$[A-Za-z_]",
      r"escapeshellarg|escapeshellcmd"),
    R("scan.rule.eval_assert",
      r"""\beval\s*\(|\bcreate_function\s*\(|\bassert\s*\(\s*\$|\bpreg_replace\s*\(\s*["'][^"']*/[a-z]*e[a-z]*["']"""),
    R("scan.rule.lfi_rfi",
      r"\b(?:include|include_once|require|require_once)\b\s*\(?[^;]*\$[A-Za-z_]"),
    R("scan.rule.sql_dynamic",
      r"(?:SELECT\b[^;]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^;]*\$[A-Za-z_]",
      r"\bprepare\s*\(|bind_param|bindParam|bindValue"),
    R("scan.rule.unrestricted_upload", r"\bmove_uploaded_file\s*\("),
    R(
        "scan.rule.unsafe_unserialize",
        r"\bunserialize\s*\(",
        r"allowed_classes\s*['\"]?\s*=>\s*(?:false|\[)",
    ),
    R("scan.rule.location_redirect", r"""\bheader\s*\(\s*["']Location:[^;]*\$"""),
    R("scan.rule.path_ssrf",
      r"\b(?:file_get_contents|fopen|readfile|file|fread|file_put_contents|unlink|copy|rename|mkdir|rmdir|show_source|highlight_file|simplexml_load_file)\s*\([^;]*\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b",
      r"basename\s*\(|realpath\s*\("),
    R("scan.rule.reflected_xss",
      r"\b(?:echo|print|printf|print_r)\b[^;]*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b|<\?=\s*[^?]*\$_(?:GET|POST|REQUEST|COOKIE)\b",
      _XSS_SAFE),
    R("scan.rule.stored_xss",
      r"\b(?:echo|print)\b[^;]*\$(?:row|result|data|rec|record|user|item)\s*(?:\[|->)",
      _XSS_SAFE),
    R("scan.rule.weak_hash", r"""\b(?:md5|sha1|crc32)\s*\(|\bhash\s*\(\s*["'](?:md5|sha1)["']"""),
    R("scan.rule.phpinfo", r"\bphpinfo\s*\("),
    R("scan.rule.db_hardcoded_credentials",
      r"""\b(?:new\s+mysqli|mysqli_connect|mysql_connect|pg_connect|new\s+PDO)\s*\(\s*[^,)]*,\s*[^,)]*,\s*["'][^"']+["']"""),
    R("scan.rule.curl_tls_disabled", r"CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)\b"),
    R("scan.rule.extract_get",
      r"\bextract\s*\(\s*\$_GET\b"),
    R("scan.rule.extract_dynamic",
      r"\bextract\s*\(\s*\$_(?:POST|REQUEST|COOKIE)|\bparse_str\s*\([^,)]*\)\s*;|\$\$\w+"),
    R("scan.rule.display_errors", r"""\bini_set\s*\(\s*["']display_errors["']\s*,\s*["']?(?:1|on|true)"""),
    R("scan.rule.insecure_cookie_flags", r"\bsetcookie\s*\([^;]*\)\s*;", r"httponly|secure|samesite"),
    R("scan.rule.unsafe_cors", r"Access-Control-Allow-Origin:\s*\*"),
    R("scan.rule.weak_random_php", r"\b(?:rand|mt_rand|srand|mt_srand|uniqid|lcg_value)\s*\("),
]

# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------
HTML_RULES = [
    R("scan.rule.dom_xss",
      r"\.(?:innerHTML|outerHTML)\s*\+?=|\bdocument\.write(?:ln)?\s*\(|\binsertAdjacentHTML\s*\("),
    R("scan.rule.eval_function",
      r"""\beval\s*\(|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*["'`]"""),
    R("scan.rule.unsafe_source",
      r"""<(?:script|iframe|link|img)\b[^>]*\b(?:src|href)\s*=\s*["']http://"""),
    R("scan.rule.sri_missing",
      r"""<script\b(?![^>]*\bintegrity\s*=)[^>]*\bsrc\s*=\s*["'](?:https?:)?//"""),
    R("scan.rule.tabnabbing",
      r"""<a\b(?=[^>]*\btarget\s*=\s*["']_blank["'])(?![^>]*\brel\s*=\s*["'][^"']*noopener)[^>]*>"""),
    R("scan.rule.insecure_form", r"""<form\b[^>]*\baction\s*=\s*["']http://"""),
    R("scan.rule.iframe_sandbox", r"<iframe\b(?![^>]*\bsandbox)"),
    R("scan.rule.hidden_sensitive_data",
      r"""<input\b[^>]*type\s*=\s*["']hidden["'][^>]*(?:name|id)\s*=\s*["'][^"']*(?:password|secret|token|key)[^"']*["'][^>]*value\s*=\s*["'][^"']{4,}"""),
    R("scan.rule.comment_sensitive_data",
      r"<!--[^>]*(?:password|passwd|secret|token|api[_-]?key)[^>]*-->"),
]

# ---------------------------------------------------------------------------
# Shell (.sh)
# ---------------------------------------------------------------------------
SHELL_RULES = [
    R("scan.rule.remote_shell", r"\b(?:curl|wget)\b[^|;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"),
    R("scan.rule.reverse_shell",
      r"/dev/tcp/|\bnc(?:at)?\b[^\n]*\s-[a-z]*e\b|\bsocat\b[^\n]*\bexec:|bash\s+-i\s*>&"),
    R("scan.rule.obfuscated_shell",
      r"""base64\s+(?:-d|--decode)[^|]*\|\s*(?:ba)?sh\b|\beval\s+["']?\$"""),
    R("scan.rule.dynamic_eval", r"(?<![\w.\-])eval\s+\S"),
    R("scan.rule.dangerous_permissions", r"\bchmod\s+(?:-[a-zA-Z]+\s+)*(?:0?777|0?666|a\+[rwx]*w|o\+[rwx]*w|ugo\+rwx)"),
    R("scan.rule.suid_sgid", r"\bchmod\s+(?:[ugoa]*\+s\b|[2467][0-7]{3}\b)"),
    R("scan.rule.variable_rm", r"\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+(?:--\s+)?[^;|&]*\$", r":\?"),
    R("scan.rule.curl_tls_flags",
      r"\bcurl\b[^\n]*\s(?:-k\b|--insecure)|\bwget\b[^\n]*--no-check-certificate|StrictHostKeyChecking\s*=?\s*no|\bgit\b[^\n]*sslVerify=false"),
    R("scan.rule.password_cli",
      r"\bsshpass\s+-p|\bmysql(?:dump|admin)?\b[^\n]*\s-p\S+|\bcurl\b[^\n]*\s-u\s+\S+:\S+|\bPGPASSWORD="),
    R("scan.rule.predictable_tmp", r">{1,2}\s*/tmp/[\w.\-]+", r"mktemp"),
    R("scan.rule.shell_injection_bash", r"""\b(?:ba)?sh\s+-c\s+["']?[^\n]*\$"""),
    R("scan.rule.unquoted_args",
      r"""\b(?:cat|cp|mv|rm|chmod|chown|ls|tar|unzip|ssh|scp|rsync|find|grep|sed|awk|source)\b[^\n"'|;&]*\s\$(?:[1-9@*]|\{[1-9@*]\})(?:\s|$)"""),
    R("scan.rule.weak_hash_sum", r"\b(?:md5sum|sha1sum)\b|openssl\s+(?:md5|sha1|des|rc4)\b"),
    R("scan.rule.sudo_password_pipe", r"NOPASSWD\s*:\s*ALL|\bsudo\s+-S\b"),
    R("scan.rule.public_service", r"\b0\.0\.0\.0\b"),
]

# ---------------------------------------------------------------------------
# PowerShell (.ps1)
# ---------------------------------------------------------------------------
PS_RULES = [
    R("scan.rule.powershell_cradle",
      r"(?:\biex\b|invoke-expression)[^\n]*(?:downloadstring|downloadfile|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|net\.webclient|start-bitstransfer)|(?:downloadstring|invoke-webrequest|\biwr\b|\birm\b)[^\n]*\|\s*(?:iex|invoke-expression)"),
    R("scan.rule.invoke_expression", r"\binvoke-expression\b|(?<![\w\-])iex(?:\s|\()"),
    R("scan.rule.encoded_command",
      r"-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|\bfrombase64string\b"),
    R("scan.rule.execution_policy",
      r"-(?:ep|executionpolicy)\s+(?:bypass|unrestricted)|set-executionpolicy\s+(?:bypass|unrestricted)"),
    R("scan.rule.hidden_window", r"-(?:w|windowstyle)\s+hidden"),
    R("scan.rule.defender_disabled",
      r"set-mppreference|add-mppreference[^\n]*exclusion|DisableRealtimeMonitoring|DisableAntiSpyware"),
    R("scan.rule.tls_disabled",
      r"servercertificatevalidationcallback\s*=\s*\{\s*\$true|-skipcertificatecheck"),
    R("scan.rule.plaintext_password", r"convertto-securestring\b[^\n]*-asplaintext"),
    R("scan.rule.process_injection",
      r"\b(?:VirtualAlloc(?:Ex)?|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|SetWindowsHookEx)\b|add-type[^\n]*dllimport"),
    R("scan.rule.persistence",
      r"\\CurrentVersion\\Run\b|register-scheduledtask|new-scheduledtask|schtasks\s+/create|new-service\b"),
    R("scan.rule.account_manipulation",
      r"new-localuser|add-localgroupmember[^\n]*administrators|net\s+user\b[^\n]*/add"),
    R("scan.rule.command_injection_cmd",
      r"\bcmd(?:\.exe)?\s+/c\b[^\n]*\$|\bstart-process\b[^\n]*-argumentlist[^\n]*\$"),
]

# ---------------------------------------------------------------------------
# Batch (.bat)
# ---------------------------------------------------------------------------
BAT_RULES = [
    R("scan.rule.suspicious_powershell",
      r"\bpowershell(?:\.exe)?\b[^\n]*(?:-e(?:nc(?:odedcommand)?)?\s|-ep\s+bypass|-executionpolicy\s+bypass|-w(?:indowstyle)?\s+hidden|\biex\b|invoke-expression|downloadstring|downloadfile|invoke-webrequest|\biwr\b)"),
    R("scan.rule.lolbin",
      r"\bcertutil(?:\.exe)?\b[^\n]*(?:-urlcache|-decode|-encode)|\bbitsadmin\b[^\n]*/transfer|\bmshta(?:\.exe)?\s+(?:https?:|vbscript|javascript)|\bregsvr32\b[^\n]*(?:/i:|scrobj)|\brundll32\b[^\n]*(?:javascript:|shell32\.dll,ShellExec_RunDLL)"),
    R("scan.rule.privilege_escalation",
      r"\bnet1?\s+user\b[^\n]*/add\b|\bnet1?\s+localgroup\s+administrators?\b[^\n]*/add\b"),
    R("scan.rule.persistence_windows",
      r"\breg(?:\.exe)?\s+add\b[^\n]*\\(?:CurrentVersion\\Run|Winlogon)|\bschtasks(?:\.exe)?\s+/create\b|\\Start Menu\\Programs\\Startup"),
    R("scan.rule.disable_security",
      r"\bnetsh\s+(?:adv)?firewall\b[^\n]*(?:state\s+off|opmode\s+(?:mode=)?disable)|\bsc\s+(?:config|stop)\s+(?:WinDefend|MpsSvc|wscsvc)\b|DisableAntiSpyware|DisableRealtimeMonitoring|EnableLUA\s*/t\s*REG_DWORD\s*/d\s*0|Set-MpPreference"),
    R("scan.rule.ransomware_cleanup",
      r"\bvssadmin(?:\.exe)?\s+delete\s+shadows|\bwbadmin\s+delete\b|\bbcdedit\b[^\n]*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)|\bwevtutil\s+cl\b"),
    R("scan.rule.everyone_full_control",
      r"\bicacls\b[^\n]*(?:Everyone|\*S-1-1-0)[^\n]*(?:\(F\)|\(M\)|:F)|\bcacls\b[^\n]*/[eg]\s+everyone:f"),
    R("scan.rule.password_runas",
      r"\brunas\b[^\n]*/savecred|\bnet\s+use\b[^\n]*\s/user:\S+\s+\S+|\bschtasks\b[^\n]*\s/rp\s+\S+"),
    R("scan.rule.remote_script_url", r"\b(?:start|call|cmd\s+/c)\b[^\n]*https?://|\bwscript(?:\.exe)?\b[^\n]*https?://"),
    R("scan.rule.dangerous_delete", r"\b(?:del|erase)\s+(?:/[a-z]\s+)*[a-z]:\\\*|\brd\s+/s\s+/q\s+[a-z]:\\\s*$|\bformat\s+[a-z]:"),
]

# ---------------------------------------------------------------------------
# SQL
# ---------------------------------------------------------------------------
SQL_RULES = [
    R("scan.rule.excessive_grants",
      r"\bgrant\s+all\b|\bgrant\b[^;]*\bon\s+\*\.\*|\bwith\s+grant\s+option\b"),
    R("scan.rule.any_host_access", r"""@\s*['"`]%['"`]"""),
    R("scan.rule.sql_hardcoded_password",
      r"""\bidentified\s+by\s+['"][^'"]+['"]|\b(?:create|alter)\s+(?:user|login|role)\b[^;]*\bpassword\s*(?:=|\s)\s*['"][^'"]+['"]|\bwith\s+password\s*=?\s*['"][^'"]+['"]|\bset\s+password\b[^\n]*=\s*(?:password\s*\()?['"][^'"]+['"]"""),
    R("scan.rule.empty_password", r"""\bidentified\s+by\s+['"]{2}|\bpassword\s*=\s*['"]{2}"""),
    R("scan.rule.weak_password_storage", r"\b(?:md5|sha1|old_password|password)\s*\(\s*(?:['\"]|\w)"),
    R("scan.rule.dangerous_db_feature",
      r"\bxp_cmdshell\b|\bsp_oacreate\b|\bload_file\s*\(|\binto\s+(?:outfile|dumpfile)\b|\bload\s+data\s+(?:local\s+)?infile\b|\bcopy\b[^\n]*\b(?:to|from)\s+program\b|\blo_import\s*\(|\bpg_read_file\s*\("),
    R("scan.rule.sql_dynamic_execution",
      r"""\bexec(?:ute)?\s*\(\s*['"@]|\bexec(?:ute)?\s+@\w+|\bsp_executesql\b[^\n]*@|\bexecute\s+immediate\b[^\n;]*(?:\|\||\+)|\bprepare\s+\w+\s+from\s+@"""),
    R("scan.rule.sql_missing_where",
      r"""^\s*(?:delete\s+from\s+[\w.\[\]`"]+|update\s+[\w.\[\]`"]+\s+set\b[^;]*)\s*;""", r"\bwhere\b"),
    R("scan.rule.sensitive_column",
      r"\b(?:credit_?card|card_?number|cvv|ssn|tckn)\b\s+(?:varchar|text|char|nvarchar|bigint|int)\b"),
    R("scan.rule.security_feature_off",
      r"\bset\s+global\s+(?:log_bin_trust_function_creators|local_infile)\s*=\s*(?:1|on)|\bskip-grant-tables\b|\btrustworthy\s+on\b"),
]

# ---------------------------------------------------------------------------
# Configuration files: .env .ini .conf .cfg .yml .yaml .json
# ---------------------------------------------------------------------------
CONFIG_RULES = [
    R("scan.rule.debug_enabled",
      r"""^\s*(?:-\s*)?["']?(?:debug|app[_-]?debug|flask[_-]?debug|django[_-]?debug|debug[_-]?mode|xdebug\.remote_enable)["']?\s*[:=]\s*["']?(?:true|1|on|yes|enabled?)\b"""),
    R("scan.rule.all_interfaces",
      r"""^\s*(?:-\s*)?["']?(?:host|bind|bind[_-]?address|bind[_-]?ip|listen|listen[_-]?address)["']?\s*[:=]\s*["']?(?:0\.0\.0\.0|\*|::)(?:[:"'\s,]|$)"""),
    R("scan.rule.tls_verification_off",
      r"""(?:verify[_-]?(?:ssl|tls|certs?|peer|host)|ssl[_-]?verify|tls[_-]?verify|sslverify|reject[_-]?unauthorized|check[_-]?hostname)["']?\s*[:=]\s*["']?(?:false|0|off|no|none)\b|\binsecure(?:[_-]?skip[_-]?(?:tls[_-]?)?verify)?["']?\s*[:=]\s*["']?(?:true|1|yes|on)\b|\bsslmode\s*[:=]\s*["']?(?:disable|allow)\b"""),
    R("scan.rule.unsafe_cors",
    r"""(?:access[-_]control[-_]allow[-_]origin|cors[_-]?(?:allowed[_-]?)?origins?|allowed[_-]?origins?|allow[_-]?origins?)["']?\s*[:=]\s*[\["']*\s*\*"""),
    R("scan.rule.weak_tls",
      r"\b(?:ssl_protocols|SSLProtocol|MinProtocol|tls[_-]?min[_-]?version|ssl[_-]?version)\b[^\n]*\b(?:SSLv2|SSLv3|TLSv1(?![\d.])|TLSv1\.[01]\b|TLS1\.[01]\b)"),
    R("scan.rule.weak_cipher",
      r"\b(?:ssl_ciphers|SSLCipherSuite|ciphers?)\b[^\n]*(?:\bRC4\b|\b3?DES\b|\bNULL\b|EXPORT|\bMD5\b|aNULL|eNULL)"),
    R("scan.rule.directory_listing",
      r"\bautoindex\s+on\b|\bOptions\b[^\n#]*\+?Indexes\b|\bserver_tokens\s+on\b|\bServerTokens\s+(?:Full|OS|Minor)\b|\bServerSignature\s+On\b|\bexpose_php\s*=\s*On\b|\bTraceEnable\s+On\b"),
    R("scan.rule.unsafe_ssh",
      r"^\s*PermitRootLogin\s+(?:yes|without-password)\b|^\s*PasswordAuthentication\s+yes\b|^\s*PermitEmptyPasswords\s+yes\b|^\s*Protocol\s+1\b|^\s*StrictModes\s+no\b"),
    R("scan.rule.unsafe_php_config",
      r"^\s*(?:allow_url_include|register_globals|enable_dl|allow_url_fopen|display_errors|session\.use_trans_sid)\s*=\s*(?:On|1|true)\b|^\s*(?:session\.cookie_httponly|session\.cookie_secure|session\.use_strict_mode)\s*=\s*(?:Off|0|false)\b"),
    R("scan.rule.unsafe_db_config",
      r"^\s*protected-mode\s+no\b|^\s*skip[-_]grant[-_]tables\b|^\s*local[-_]infile\s*=\s*1\b|^\s*requirepass\s*$"),
    R("scan.rule.unsafe_session",
      r"""\b(?:session[_-]?cookie[_-]?(?:secure|httponly)|cookie[_-]?(?:secure|httponly)|secure[_-]?cookie|http[_-]?only)["']?\s*[:=]\s*["']?(?:false|0|off|no)\b|\bsamesite["']?\s*[:=]\s*["']?none\b"""),
    R("scan.rule.auth_csrf_disabled",
      r"""\b(?:auth(?:entication)?|require[_-]?auth|login[_-]?required|csrf(?:_protection)?|csrf[_-]?enabled|xsrf)["']?\s*[:=]\s*["']?(?:false|0|off|no|disabled)\b"""),
    R("scan.rule.privileged_container",
      r"""\bprivileged\s*:\s*true\b|\brunAsUser\s*:\s*0\b|\bhostNetwork\s*:\s*true\b|\bhostPID\s*:\s*true\b|\ballowPrivilegeEscalation\s*:\s*true\b|\bnetwork_mode\s*:\s*["']?host\b"""),
]

JSON_RULES = [
    R("scan.rule.supply_chain",
      r"""["'](?:pre|post)?install["']\s*:\s*["'][^"']*(?:curl|wget|powershell|\bsh\b|\bbash\b|node\s+-e|eval|base64)"""),
    R("scan.rule.unpinned_dependency", r"""["'][@\w./\-]+["']\s*:\s*["'](?:\*|latest|x)["']"""),
    R("scan.rule.http_dependency", r"""["'][^"']+["']\s*:\s*["'](?:git\+)?http://"""),
]

# ---------------------------------------------------------------------------
# Log files: attack traces and sensitive data leaks
# ---------------------------------------------------------------------------
LOG_RULES = [
    R("scan.rule.log4shell", r"\$\{\s*(?:jndi|\$\{)"),
    R("scan.rule.log_sql_attempt",
      r"union(?:\s|\+|%20)+(?:all(?:\s|\+|%20)+)?select|(?:'|%27)\s*(?:or|and)\s*(?:'|%27)?\s*\d|(?:'|%27)\s*(?:or|and)\s+\d+\s*=\s*\d+|sleep\s*\(\s*\d+\s*\)|benchmark\s*\(|information_schema|;\s*drop\s+table|extractvalue\s*\(|waitfor\s+delay"),
    R("scan.rule.log_path_attempt",
      r"\.\./|\.\.\\|%2e%2e(?:%2f|/|%5c)|\.\.%2f|/etc/(?:passwd|shadow)|boot\.ini|win\.ini|/proc/self/environ"),
    R("scan.rule.log_xss_attempt", r"(?:<|%3c)\s*(?:script|img|svg|iframe)\b|javascript\s*:|onerror\s*=|onload\s*="),
    R("scan.rule.log_command_webshell",
      r"(?:;|\||`|%7c|%3b|\$\()\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|cmd|powershell)\b|cmd\.exe|/bin/(?:ba)?sh\b|c99\.php|r57\.php|\bwebshell\b|\beval\s*\(\s*(?:base64_decode|\$_)"),
    R("scan.rule.log_sensitive_data",
      r"""\bauthorization\s*[:=]\s*(?:bearer|basic)\s+\S{8,}|\bbearer\s+[A-Za-z0-9\-._~+/]{20,}=*|\bset-cookie\s*:\s*\S+|(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[=:]\s*[^\s&"',;]{3,}"""),
    R("scan.rule.log_stack_trace",
      r"Traceback \(most recent call last\)|\bat\s+[\w.$]+\([\w.]+\.java:\d+\)|Exception in thread|SQLSTATE\[|ORA-\d{5}|You have an error in your SQL syntax|Warning:\s+mysqli?_|Fatal error:.*\bon line\s+\d+"),
]

CARD_CANDIDATE = re.compile(r"\b(?:\d[ -]?){13,19}\b")

# ---------------------------------------------------------------------------
# C / C++
# ---------------------------------------------------------------------------
C_RULES = [
    R("scan.rule.gets", r"\bgets\s*\("),
    R("scan.rule.buffer_overflow_copy", r"\b(?:strcpy|strcat|stpcpy|wcscpy|wcscat|lstrcpy[AW]?)\s*\("),
    R("scan.rule.buffer_overflow_format", r"\b(?:sprintf|vsprintf|swprintf)\s*\("),
    R("scan.rule.scanf_unbounded", r"\b(?:scanf|sscanf|fscanf)\s*\([^;]*%s"),
    R("scan.rule.format_string",
      r"\b(?:printf|vprintf)\s*\(\s*[A-Za-z_]\w*\s*\)|\b(?:fprintf|dprintf|syslog|vfprintf)\s*\(\s*[\w>.\-]+\s*,\s*[A-Za-z_]\w*\s*\)|\bsnprintf\s*\([^,]+,[^,]+,\s*[A-Za-z_]\w*\s*\)|\bsprintf\s*\([^,]+,\s*[A-Za-z_]\w*\s*\)"),
    R("scan.rule.command_injection_native",
      r"""\b(?:system|popen|execl|execlp|execle|execv|execvp|execvpe|_popen|_wsystem|WinExec|ShellExecute[AW]?)\s*\(\s*[^\s")]"""),
    R("scan.rule.integer_overflow_assign",
      r"\b(?:int|short|unsigned(?:\s+int)?|uint32_t|int32_t)\s+\w+\s*=\s*\w+\s*\*\s*\w+\s*;"),
    R("scan.rule.integer_overflow_alloc", r"\b(?:malloc|alloca|realloc)\s*\([^;]*\*"),
    R("scan.rule.weak_random_native", r"\b(?:rand|srand|random|srandom|drand48|lrand48)\s*\("),
    R("scan.rule.unsafe_temp_native", r"\b(?:mktemp|tmpnam|tempnam)\s*\("),
    R("scan.rule.native_permissions", r"\bchmod\s*\([^;]*0?777|\bumask\s*\(\s*0\s*\)"),
    R("scan.rule.length_copy",
      r"\b(?:strncpy|strncat|memcpy|memmove)\s*\([^;]*\bstrlen\s*\("),
    R("scan.rule.argv_file_access", r"\b(?:fopen|open|unlink|remove|rename|chdir|access)\s*\(\s*argv\s*\["),
    R("scan.rule.native_hardcoded_secret",
      r"""#\s*define\s+\w*(?:pass|pwd|secret|token|key|cred)\w*\s+"[^"]{3,}"|\bconst\s+char\s*\*?\s*\w*(?:pass|pwd|secret|token|key)\w*\s*(?:\[\s*\])?\s*=\s*"[^"]{3,}"|\bchar\s*\*?\s*\w*(?:pass|pwd|secret|token)\w*\s*(?:\[\s*\d*\s*\])?\s*=\s*"[^"]{3,}\""""),
]

RULES_BY_EXT = {
    ".php": PHP_RULES,
    ".html": HTML_RULES,
    ".sh": SHELL_RULES,
    ".ps1": PS_RULES,
    ".bat": BAT_RULES,
    ".sql": SQL_RULES,
    ".json": JSON_RULES + CONFIG_RULES,
    ".env": CONFIG_RULES,
    ".ini": CONFIG_RULES,
    ".conf": CONFIG_RULES,
    ".cfg": CONFIG_RULES,
    ".yml": CONFIG_RULES,
    ".yaml": CONFIG_RULES,
    ".log": LOG_RULES,
}
for _ext in C_EXTENSIONS:
    RULES_BY_EXT[_ext] = C_RULES

# ---------------------------------------------------------------------------
# Binary / APK
# ---------------------------------------------------------------------------
BINARY_PATTERNS = {
    "Suspicious Windows Process Injection API": re.compile(
        r"\b(VirtualAlloc|VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|OpenProcess)\b"
    ),
    "Suspicious Command / Download API Call": re.compile(
        r"\b(ShellExecute[AW]?|WinExec|CreateProcess[AW]?|URLDownloadToFile[AW]?|RegSetValueEx[AW]?)\b"
    ),
    "Anti-Debug / Anti-Analysis API": re.compile(r"\b(IsDebuggerPresent|CheckRemoteDebuggerPresent)\b"),
    "Embedded IP / C2 Connection in Binary": re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}[^\s'\"]*"),
    "Embedded Shell Command (/bin/sh -c, cmd /c, powershell -)": re.compile(
        r"(?i)/bin/(?:ba)?sh\s+-c|\bcmd(?:\.exe)?\s+/c\b|\bpowershell(?:\.exe)?\s+-"
    ),
}

# Imported dangerous function names: NUL-delimited symbol names
_SYM = rb"(?<![\x20-\x7e])(?:%s)(?=\x00)"
UNSAFE_C_IMPORTS = re.compile(
    _SYM % rb"strcpy|strcat|stpcpy|sprintf|vsprintf|gets|wcscpy|wcscat|lstrcpyA|lstrcpyW|lstrcatA|lstrcatW|wsprintfA|wsprintfW|StrCpyA|StrCatA|tmpnam|tempnam|mktemp"
)
CMD_IMPORTS = re.compile(
    _SYM % rb"system|popen|execve|execl|execlp|execv|execvp|WinExec|ShellExecuteA|ShellExecuteW"
)
WEAK_CRYPTO_IMPORTS = re.compile(
    _SYM % rb"MD5_Init|MD5_Update|MD5Init|SHA1_Init|SHA1Init|DES_ecb_encrypt|DES_set_key|DES_crypt|RC4_set_key|RC4|EVP_md5|EVP_sha1|EVP_des_ecb|EVP_rc4|rand|srand"
)

ANDROID_DANGEROUS_PERMISSIONS = re.compile(
    r"\b("
    r"BIND_ACCESSIBILITY_SERVICE|READ_SMS|RECEIVE_SMS|SEND_SMS|"
    r"SYSTEM_ALERT_WINDOW|REQUEST_INSTALL_PACKAGES|RECORD_AUDIO|"
    r"READ_CALL_LOG|WRITE_SETTINGS|BIND_DEVICE_ADMIN|READ_CONTACTS"
    r")\b"
)

ANDROID_MALWARE_PATTERNS = {
    "Dynamic Code Loading (DexClassLoader / suspected dropper)": re.compile(
        r"(dalvik/system/DexClassLoader|dalvik/system/PathClassLoader|loadDex)"
    ),
    "Android Command Execution / Root Access": re.compile(
        r"(java/lang/Runtime;->exec|ProcessBuilder|/system/bin/su|/system/xbin/su)"
    ),
    "Data Exfiltration Channel (Telegram Bot / Discord Webhook)": re.compile(
        r"(api\.telegram\.org/bot[0-9]+:[A-Za-z0-9_-]+|discord\.com/api/webhooks/)"
    ),
    "Emulator / Sandbox Detection (Analysis Evasion)": re.compile(
        r"\b(goldfish|ranchu|generic_x86|ro\.kernel\.qemu|isDebuggerConnected)\b"
    ),
    "Gizli C2 IP Adresi": re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}[^\s'\"]*"),
}

ANDROID_VULN_PATTERNS = {
    "Weak / Insecure Cryptography (DES, ECB, RC4, MD5, SHA-1)": re.compile(
        r"(?i)^(?:DES|DESede|RC4|ARCFOUR|MD5|SHA-?1|AES/ECB/[A-Za-z0-9]+|DES/[A-Za-z0-9/]+)$"
    ),
    "SSL Verification Disabled (TrustAll / ALLOW_ALL_HOSTNAME_VERIFIER)": re.compile(
        r"(ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier|TrustAllCerts|trustAllCerts|NullHostnameVerifier|onReceivedSslError)"
    ),
    "WebView Risk (JavaScript + JavascriptInterface)": re.compile(r"(addJavascriptInterface|setJavaScriptEnabled|setAllowUniversalAccessFromFileURLs|setAllowFileAccess)"),
    "World-Readable Storage (MODE_WORLD_READABLE / WRITEABLE)": re.compile(r"(MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE|getExternalStorageDirectory)"),
    "Raw SQL Query (suspected concatenation with rawQuery / execSQL)": re.compile(r"\b(rawQuery|execSQL)\b"),
    "Unencrypted HTTP Connection (http://)": re.compile(r"^http://(?!schemas\.android\.com|www\.w3\.org|localhost|127\.0\.0\.1|10\.0\.2\.2)[A-Za-z0-9.\-]+"),
}


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------


def _shannon_entropy_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    counts = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    for count in counts.values():
        p_x = count / length
        entropy -= p_x * math.log2(p_x)
    return entropy


def _extract_binary_strings(data: bytes, min_len: int = 6) -> list[str]:
    ascii_matches = [
        m.decode("ascii", errors="ignore")
        for m in re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)
    ]
    utf16_matches = [
        m.decode("utf-16le", errors="ignore")
        for m in re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data)
    ]

    seen = set()
    extracted = []
    for s in ascii_matches + utf16_matches:
        clean = s.strip()
        if len(clean) >= min_len and clean not in seen:
            seen.add(clean)
            extracted.append(clean)
    return extracted


def _effective_ext(path: Path) -> str:
    """Classify extensionless dotfiles such as '.env' correctly."""
    name = path.name.lower()
    if name == "dockerfile" or name.startswith("dockerfile."):
        return ".dockerfile"
    if name == ".env" or name.startswith(".env.") or name.endswith(".env"):
        return ".env"
    suffix = path.suffix.lower()
    if suffix:
        return suffix
    # For files without extensions, inspect the shebang.
    try:
        with open(path, "rb") as fh:
            head = fh.read(80)
    except OSError:
        return ""
    if head.startswith(b"#!"):
        first = head.split(b"\n", 1)[0].lower()
        if b"python" in first:
            return ".py"
        if b"node" in first:
            return ".js"
        if b"php" in first:
            return ".php"
        if b"sh" in first:
            return ".sh"
    return ""


def _is_comment(stripped: str, ext: str) -> bool:
    if ext in {".py", ".sh", ".ps1", ".yml", ".yaml", ".env"}:
        return stripped.startswith("#")
    if ext in {".ini", ".conf", ".cfg"}:
        return stripped.startswith(("#", ";"))
    if ext == ".sql":
        return stripped.startswith(("--", "/*", "* ", "*/", "#"))
    if ext == ".bat":
        low = stripped.lower()
        return low.startswith(("rem ", "rem\t", "@rem", "::")) or low == "rem"
    if ext == ".php":
        return stripped.startswith(("//", "#", "/*", "* ", "*/"))
    if ext in JS_EXTENSIONS or ext in C_EXTENSIONS:
        return stripped.startswith(("//", "/*", "* ", "*/"))
    return False


def _is_default_test_file(relative_path: str) -> bool:
    parts = Path(relative_path).parts
    if any(part.casefold() in DEFAULT_EXCLUDED_TEST_DIRS for part in parts[:-1]):
        return True
    filename = parts[-1].casefold() if parts else ""
    return (
        filename.endswith((".spec.ts", ".spec.js", ".test.ts", ".test.js"))
        or (filename.startswith("test_") and filename.endswith(".py"))
        or (filename.endswith("_test.py"))
    )




def _is_example_secret_context(
    filename: str | None,
    relative_path: str | None,
    include_tests: bool = False,
) -> bool:
    parts = Path(relative_path or filename or "").parts
    lowered_parts = [part.casefold() for part in parts]
    if any(part in {"example", "examples"} for part in lowered_parts):
        return True
    in_test_directory = any(
        part in DEFAULT_EXCLUDED_TEST_DIRS for part in lowered_parts
    )
    name = Path(filename or (parts[-1] if parts else "")).name.casefold()
    is_test_filename = (
        name == "test.js"
        or name == "test.ts"
        or name.startswith(("test_", "test-", "test."))
        or EXAMPLE_TEST_NAME.search(name) is not None
        or name.endswith(("_test.js", "_test.ts"))
    )
    is_example_filename = name.endswith(
        (".example", ".example.js", ".example.ts")
    )
    return is_example_filename or (
        not include_tests and (in_test_directory or is_test_filename)
    )


def _is_obvious_natural_language(value: str) -> bool:
    return len(value.split()) >= 3


def _is_character_set(value: str) -> bool:
    return any(sequence in value for sequence in _CHARACTER_SET_SEQUENCES)


def _is_hashids_literal(line: str, start: int, end: int) -> bool:
    return any(
        call.start() <= start and end <= call.end()
        for call in _HASHIDS_CALL.finditer(line)
    )


def _secret_value_is_usable(value: str) -> bool:
    return (
        8 <= len(value) <= 512
        and not _is_obvious_natural_language(value)
        and PATH_LIKE_SECRET.match(value) is None
        and not _is_character_set(value)
        and _EVM_ADDRESS.fullmatch(value) is None
    )


def _secret_issue(line: str, allow_unquoted: bool) -> str | None:
    text = line[:MAX_LINE_LEN]
    if len(text) < 8:
        return None
    if PATH_LIKE_SECRET.match(text.strip()):
        return None

    has_secret_key = False
    has_high_entropy_candidate = False
    for candidate in SECRET_FAST_CANDIDATE.finditer(text):
        has_secret_key |= candidate.group("key") is not None
        has_high_entropy_candidate |= candidate.group("token") is not None
        if has_secret_key and has_high_entropy_candidate:
            break
    if not has_secret_key and not has_high_entropy_candidate:
        return None

    if has_secret_key:
        for match in SECRET_QUOTED.finditer(text):
            value = match.group("val")
            if (
                _secret_value_is_usable(value)
                and not _is_hashids_literal(
                    text,
                    match.start("val"),
                    match.end("val"),
                )
                and not _is_placeholder(value)
            ):
                return "Hardcoded Secret / API Key"
        if allow_unquoted:
            for match in SECRET_UNQUOTED.finditer(text):
                value = match.group("val")
                if (
                    match.group("suf").lstrip("_-").lower() in SECRET_SUFFIX_IGNORE
                    or not _secret_value_is_usable(value)
                    or _is_hashids_literal(
                        text,
                        match.start("val"),
                        match.end("val"),
                    )
                    or _is_placeholder(value)
                ):
                    continue
                return "Hardcoded Secret / API Key"

    if has_high_entropy_candidate:
        for match in HIGH_ENTROPY_QUOTED.finditer(text):
            value = match.group("val")
            if (
                PATH_LIKE_SECRET.match(value) is None
                and not _is_character_set(value)
                and _EVM_ADDRESS.fullmatch(value) is None
                and not _is_hashids_literal(
                    text,
                    match.start("val"),
                    match.end("val"),
                )
                and not _is_placeholder(value)
                and _shannon_entropy(value) >= 4.2
            ):
                return "High-Entropy Secret / Token"
    return None


def _uri_issue(line: str) -> str | None:
    if "://" not in line:
        return None
    m = URI_PASSWORD.search(line[:MAX_LINE_LEN])
    if m and not URI_PLACEHOLDER.search(m.group(0)):
        return "Cleartext Password in Database / Service URI"
    return None


def _python_rule_definition_lines(content: str) -> set[int]:
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return set()
    return _python_rule_definition_lines_from_tree(tree)


def _python_rule_definition_lines_from_tree(tree: ast.AST) -> set[int]:
    def assigned_names(target: ast.AST) -> list[str]:
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, (ast.Tuple, ast.List)):
            return [name for item in target.elts for name in assigned_names(item)]
        return []

    ignored_lines = set()
    module_assignments = set(tree.body)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            value = node.value
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            value = node.value
            targets = [node.target]
        else:
            continue

        if not isinstance(value, (ast.Dict, ast.List, ast.Set, ast.Tuple)):
            continue
        names = [name for target in targets for name in assigned_names(target)]
        is_declaration = any(
            "PATTERN" in name.upper()
            or "RULE" in name.upper()
            or name.upper().endswith("_KEYWORDS")
            for name in names
        )
        is_dangerous_function_set = any(
            name.lower() == "dangerous_funcs" for name in names
        )
        if (node in module_assignments and is_declaration) or is_dangerous_function_set:
            ignored_lines.update(
                range(node.lineno, getattr(node, "end_lineno", node.lineno) + 1)
            )
    return ignored_lines


def _python_rule_scan_lines(
    content: str,
    mask_string_literals: bool = False,
) -> list[str]:
    lines = content.splitlines()
    masked = list(lines)

    def blank_span(start: tuple[int, int], end: tuple[int, int]) -> None:
        start_row, start_column = start
        end_row, end_column = end
        for row in range(start_row, end_row + 1):
            if not 1 <= row <= len(masked):
                continue
            line = masked[row - 1]
            left = start_column if row == start_row else 0
            right = end_column if row == end_row else len(line)
            right = min(right, len(line))
            masked[row - 1] = line[:left] + (" " * max(0, right - left)) + line[right:]

    try:
        for token in tokenize.generate_tokens(io.StringIO(content).readline):
            if token.type == tokenize.COMMENT or (
                mask_string_literals and token.type == tokenize.STRING
            ):
                blank_span(token.start, token.end)
    except (IndentationError, tokenize.TokenError):
        pass

    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        tree = None
    if tree is not None:
        parents = {
            child: parent
            for parent in ast.walk(tree)
            for child in ast.iter_child_nodes(parent)
        }

        def assigned_names(target: ast.AST) -> list[str]:
            if isinstance(target, ast.Name):
                return [target.id]
            if isinstance(target, (ast.Tuple, ast.List)):
                return [
                    name
                    for item in target.elts
                    for name in assigned_names(item)
                ]
            return []

        for node in ast.walk(tree):
            if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not node.body:
                continue
            first = node.body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                value = first.value
                blank_span(
                    (value.lineno, value.col_offset),
                    (value.end_lineno, value.end_col_offset),
                )

        for node in ast.walk(tree):
            if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
                continue
            parent = parents.get(node)
            is_regex_call_argument = (
                isinstance(parent, ast.Call)
                and isinstance(parent.func, ast.Attribute)
                and parent.func.attr == "compile"
            )
            parent_assignment = (
                parent
                if isinstance(parent, (ast.Assign, ast.AnnAssign))
                and parent.value is node
                else None
            )
            assignment_targets = (
                parent_assignment.targets
                if isinstance(parent_assignment, ast.Assign)
                else [parent_assignment.target]
                if isinstance(parent_assignment, ast.AnnAssign)
                else []
            )
            is_pattern_assignment = any(
                PYTHON_RULE_NAME.search(name)
                for target in assignment_targets
                for name in assigned_names(target)
            )
            if mask_string_literals or is_regex_call_argument or is_pattern_assignment:
                blank_span(
                    (node.lineno, node.col_offset),
                    (node.end_lineno, node.end_col_offset),
                )

    for line_number in (
        _python_rule_definition_lines_from_tree(tree) if tree is not None else set()
    ):
        if 1 <= line_number <= len(masked):
            masked[line_number - 1] = ""
    return masked


def _apply_known_secrets(
    lines: list[str],
    line_issues: dict[int, str],
    documents_only: bool = False,
) -> None:
    if not KNOWN_SECRET_FAST_REJECT.search("\n".join(lines)):
        return
    for idx, line in enumerate(lines):
        lineno = idx + 1
        if len(line) > 2000 and not LONG_LINE_SECRET_PREFIX.search(line):
            continue
        if _OS_ENVIRON_UPDATE.search(line):
            continue
        text = line if len(line) > 2000 else line[:MAX_LINE_LEN]
        if not KNOWN_SECRET_FAST_REJECT.search(text):
            continue
        for name, pat in KNOWN_SECRET_RULES:
            if documents_only and name not in DOCUMENT_SECRET_RULES:
                continue
            match = pat.search(text)
            if match and not _is_placeholder(match.group(0)):
                line_issues.setdefault(lineno, name)
                break


def _skip_generic_secret_scan(
    lines: list[str],
    ext: str,
    relative_path: str | None,
) -> bool:
    if ext in {".md", ".rst"}:
        return True
    if ext != ".json":
        return False
    path = Path(relative_path or "")
    parts = {part.casefold() for part in path.parts}
    filename = path.name.casefold()
    if filename in LOCK_FILE_NAMES_CASEFOLD:
        return True
    if STATIC_DATA_DIRS.intersection(parts):
        return True
    return len(lines) >= 1000


def _apply_generic_secrets(
    lines: list[str],
    ext: str,
    line_issues: dict[int, str],
    relative_path: str | None = None,
) -> None:
    if _skip_generic_secret_scan(lines, ext, relative_path):
        return
    allow_unquoted = ext in UNQUOTED_SECRET_EXTENSIONS
    for idx, line in enumerate(lines):
        lineno = idx + 1
        if lineno in line_issues or _OS_ENVIRON_UPDATE.search(line):
            continue
        issue = _secret_issue(line, allow_unquoted) or _uri_issue(line)
        if issue:
            line_issues[lineno] = issue


_HISTORY_SECRET_TOKEN = re.compile(r"(?<![\w])([A-Za-z0-9_+/=-]{24,})(?![\w])")
_OS_ENVIRON_UPDATE = re.compile(r"\b(?:os\.)?environ\.update\s*\(", re.IGNORECASE)
















def _git_history_secret_issue(line: str, extension: str = "") -> str | None:
    if extension in {".md", ".rst"}:
        for issue, pattern in KNOWN_SECRET_RULES:
            if issue in DOCUMENT_SECRET_RULES and pattern.search(line[:MAX_LINE_LEN]):
                return issue
        return None
    for issue, pattern in KNOWN_SECRET_RULES:
        if pattern.search(line[:MAX_LINE_LEN]):
            return issue
    issue = _secret_issue(line, allow_unquoted=True) or _uri_issue(line)
    if issue:
        return issue
    for match in _HISTORY_SECRET_TOKEN.finditer(line[:MAX_LINE_LEN]):
        token = match.group(1)
        if not _is_placeholder(token) and _shannon_entropy(token) >= 4.2:
            return "High-Entropy Secret (Git History)"
    return None


def scan_git_history(target_path: str, max_commits: int = 50) -> list[dict]:
    """Scan added lines in reachable Git patches for secrets and high-entropy tokens."""
    if max_commits < 1:
        raise ValueError("max_commits must be at least 1.")
    target = Path(target_path).resolve()
    search_path = target if target.is_dir() else target.parent
    try:
        repository_root = Path(
            subprocess.run(
                ["git", "rev-parse", "--show-toplevel"],
                cwd=search_path,
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
        ).resolve()
        relative_target = target.relative_to(repository_root).as_posix()
        patch = subprocess.run(
            [
                "git", "log", "-p", "--no-ext-diff", "--no-renames",
                f"--max-count={max_commits}", "--", relative_target or ".",
            ],
            cwd=repository_root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        raise ValueError(f"Could not read Git history: {error}") from error

    findings: list[dict] = []
    commit = ""
    file_path = ""
    new_line = 0
    for line in patch.splitlines():
        if line.startswith("commit "):
            commit = line[7:].split()[0][:12]
            file_path = ""
            continue
        if line.startswith("+++ "):
            if line.startswith("+++ b/"):
                file_path = line[6:]
            else:
                file_path = ""
            continue
        hunk = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
        if hunk:
            new_line = int(hunk.group(1))
            continue
        if line.startswith("+") and not line.startswith("+++"):
            added_line = line[1:]
            issue = _git_history_secret_issue(
                added_line,
                Path(file_path).suffix.casefold(),
            )
            if issue and file_path:
                findings.append({
                    "file": file_path,
                    "abs_path": str(repository_root / file_path),
                    "line": new_line,
                    "is_binary": False,
                    "issue": issue,
                    "code": added_line[:500],
                    "context": f"Commit {commit}: {file_path}:{new_line}\n{added_line[:500]}",
                    "commit": commit,
                    "severity": "HIGH",
                    "is_history": True,
                    "is_vulnerable": True,
                    "explanation": (
                        f"Secret was added to {file_path} in Git commit {commit}."
                    ),
                    "vulnerable_code": added_line,
                    "fixed_code": "",
                    "suppressed": False,
                })
            new_line += 1
        elif line.startswith(" "):
            new_line += 1
    return findings




def _apply_rules(
    lines: list[str],
    rules,
    ext: str,
    line_issues: dict[int, str],
    skip_comments: bool = True,
) -> None:
    if ext in RULE_SCAN_EXCLUDED_EXTENSIONS:
        return

    content_lower = "\n".join(lines).casefold()
    static_eval_locations = (
        _static_javascript_eval_locations("\n".join(lines), ext)
        if ext in JS_EXTENSIONS
        else set()
    )
    prepared_rules = []
    for name, pattern, exclusion in rules:
        keyword_match = (
            RULE_KEYWORD_PREFIX.match(pattern.pattern)
            if "|" not in pattern.pattern
            else None
        )
        keyword = keyword_match.group(1).casefold() if keyword_match else None
        if keyword is None or keyword in content_lower:
            prepared_rules.append((name, pattern, exclusion, keyword))

    if not prepared_rules:
        return

    for idx, line in enumerate(lines):
        lineno = idx + 1
        if len(line) > 1500:
            continue
        minified_line = len(line) > 300
        if lineno in line_issues and not minified_line:
            continue
        stripped = line.strip()
        if not stripped:
            continue
        if skip_comments and _is_comment(stripped, ext):
            continue
        text = line if minified_line else line[:MAX_LINE_LEN]
        line_lower = text.casefold()
        for name, pat, excl, keyword in prepared_rules:
            if keyword and keyword not in line_lower:
                continue
            if name == "Code Execution Risk (eval / Function / string setTimeout)":
                matches = [
                    match for match in pat.finditer(text)
                    if not STATIC_CODE_LITERAL_CALL.match(text, match.start())
                    and (lineno, match.start()) not in static_eval_locations
                ]
                if not matches or (excl and excl.search(text)):
                    continue
                if minified_line:
                    for match in matches:
                        line_issues[(lineno, match.start(), name)] = name
                else:
                    line_issues[lineno] = name
                continue
            matches = list(pat.finditer(text)) if minified_line else []
            if minified_line:
                if not matches or (excl and excl.search(text)):
                    continue
                for match in matches:
                    line_issues[(lineno, match.start(), name)] = name
            elif pat.search(text) and not (excl and excl.search(text)):
                line_issues[lineno] = name
                break


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _apply_card_numbers(lines: list[str], line_issues: dict[int, str]) -> None:
    for idx, line in enumerate(lines):
        lineno = idx + 1
        if lineno in line_issues:
            continue
        for m in CARD_CANDIDATE.finditer(line[:MAX_LINE_LEN]):
            digits = re.sub(r"\D", "", m.group(0))
            if 13 <= len(digits) <= 19 and len(set(digits)) > 3 and _luhn_ok(digits):
                line_issues[lineno] = "Credit Card Number Written to Log (Luhn Valid)"
                break


# ---------------------------------------------------------------------------
# Python AST analizi
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# JavaScript / TypeScript
# ---------------------------------------------------------------------------
def _scan_javascript_into(
    lines: list[str],
    line_issues: dict[int, str],
    suppress_secrets: bool = False,
    ext: str = ".js",
) -> None:
    static_eval_locations = _static_javascript_eval_locations(
        "\n".join(lines),
        ext,
    )
    for idx, line in enumerate(lines):
        lineno = idx + 1
        stripped = line.strip()
        if _is_comment(stripped, ".js"):
            continue
        text = line if len(line) > 300 else line[:MAX_LINE_LEN]

        if re.search(r"\bfor\s*\(\s*(?:let|const|var)?\s*\w+\s+in\s+", text):
            block = "\n".join(lines[idx : min(len(lines), idx + 12)])
            if (
                re.search(r"\w+\s*\[\s*\w+\s*\]\s*=", block)
                and "__proto__" not in block
                and "hasOwnProperty" not in block
            ):
                line_issues[(lineno, 0, "Potential Prototype Pollution (Unsafe Object Merge)")] = (
                    "Potential Prototype Pollution (Unsafe Object Merge)"
                )

        for rule_name, pattern in JS_PATTERNS.items():
            for match in pattern.finditer(text):
                if (
                    rule_name == "Code Execution Risk (eval / Function / string setTimeout)"
                    and (
                        STATIC_CODE_LITERAL_CALL.match(text, match.start())
                        or (lineno, match.start()) in static_eval_locations
                    )
                ):
                    continue
                if rule_name == "Hardcoded Secret / API Key" and (
                    suppress_secrets
                    or _is_placeholder(match.group(2))
                    or _is_character_set(match.group(2))
                    or _EVM_ADDRESS.fullmatch(match.group(2)) is not None
                    or _is_hashids_literal(
                        text,
                        match.start(2),
                        match.end(2),
                    )
                ):
                    continue
                issue = rule_name
                if (
                    rule_name == "Potential Open Redirect (Unvalidated Redirect)"
                    and re.search(
                        r"\b(?:req|request)\s*\.\s*(?:query|body|params)\b",
                        text[match.start():],
                        re.IGNORECASE,
                    )
                ):
                    issue = "Open Redirect (Untrusted Redirect Target)"
                line_issues[(lineno, match.start(), issue)] = issue


def _apply_javascript_extended_rules(
    content: str,
    line_issues: dict[int | tuple[int, int, str], str],
) -> None:
    lowered = content.casefold()
    if "parsexml" in lowered:
        for match in _LIBXMLJS_PARSER_CALL.finditer(content):
            depth = 1
            quote = None
            escaped = False
            args_end = None
            index = match.end()
            limit = min(len(content), index + 2000)
            while index < limit:
                char = content[index]
                if quote is not None:
                    if escaped:
                        escaped = False
                    elif char == "\\":
                        escaped = True
                    elif char == quote:
                        quote = None
                elif char in {"'", '"', "`"}:
                    quote = char
                elif content.startswith("//", index):
                    newline = content.find("\n", index + 2, limit)
                    index = limit if newline < 0 else newline
                elif content.startswith("/*", index):
                    comment_end = content.find("*/", index + 2, limit)
                    index = limit if comment_end < 0 else comment_end + 1
                elif char == "(":
                    depth += 1
                elif char == ")":
                    depth -= 1
                    if depth == 0:
                        args_end = index
                        break
                index += 1
            if args_end is None or not _UNSAFE_XML_OPTIONS.search(
                content[match.end():args_end]
            ):
                continue
            line = content.count("\n", 0, match.start()) + 1
            column = match.start() - content.rfind("\n", 0, match.start()) - 1
            issue = "XXE Risk (External Entity Resolution Enabled)"
            line_issues[(line, column, issue)] = issue

    if "unzipper" in lowered or ".extract" in lowered:
        for match in _ARCHIVE_EXTRACT_CALL.finditer(content):
            context = content[max(0, match.start() - 600):match.end() + 600]
            if _ARCHIVE_PATH_VALIDATION.search(context):
                continue
            line = content.count("\n", 0, match.start()) + 1
            column = match.start() - content.rfind("\n", 0, match.start()) - 1
            issue = "Path Traversal (Zip Slip)"
            line_issues[(line, column, issue)] = issue


def _scan_javascript(lines: list[str]) -> dict[int, str]:
    """Scan JavaScript / Node.js files for vulnerability patterns."""
    line_issues: dict[int, str] = {}
    _scan_javascript_into(lines, line_issues)
    return line_issues


# ---------------------------------------------------------------------------
# C / C++ memory error heuristics (use-after-free, double free)
# ---------------------------------------------------------------------------
def _scan_c_memory(lines: list[str], line_issues: dict[int, str]) -> None:
    freed: dict[str, int] = {}
    for idx, line in enumerate(lines):
        lineno = idx + 1
        stripped = line.strip()
        if _is_comment(stripped, ".c"):
            continue
        for pattern, issue in (
            (r"\bstrcpy\s*\(", "C Buffer Overflow Risk (strcpy)"),
            (r"\bsprintf\s*\(", "C Buffer Overflow Risk (sprintf)"),
            (r"\bgets\s*\(", "C Buffer Overflow Risk (gets)"),
            (r"\bpopen\s*\(", "C Command Execution Risk (popen)"),
        ):
            for match in re.finditer(pattern, line):
                line_issues[(lineno, match.start(), issue)] = issue
        if line.startswith("}"):
            freed.clear()
            continue
        m_free = re.search(r"\bfree\s*\(\s*(\w+)\s*\)", line)
        for var in list(freed):
            if re.search(r"\b" + re.escape(var) + r"\s*=(?!=)", line) and not m_free:
                del freed[var]
        if m_free:
            var = m_free.group(1)
            if var in freed:
                line_issues[lineno] = "Double Free (Pointer Freed Twice)"
            else:
                freed[var] = lineno
            continue
        for var in list(freed):
            if re.search(r"\b" + re.escape(var) + r"\b", line):
                line_issues.setdefault(lineno, "Use-After-Free (Freed Pointer Is Used)")
                del freed[var]
                break


# ---------------------------------------------------------------------------
# Combined scanner for text files
# ---------------------------------------------------------------------------
def _scan_text_content(
    content: str,
    ext: str,
    filename: str | None = None,
    code_flows: dict[tuple[int, str], list[dict]] | None = None,
    relative_path: str | None = None,
    custom_sanitizers: set[str] | None = None,
    file_path: Path | None = None,
    include_tests: bool = False,
) -> tuple[dict[int, str], bool]:
    """Return (line -> finding name, whether parsing succeeded)."""
    lines = content.splitlines()
    line_issues: dict[int, str] = {}
    parse_ok = True
    rule_scan_lines = lines
    secret_scan_lines = lines
    if ext == ".py":
        obfuscation_rules = (
            (
                "Obfuscated Dynamic Call (eval assembled from strings)",
                re.compile(r"""(?:"ev"\s*\+\s*"al"|'ev'\s*\+\s*'al')"""),
            ),
            (
                "Obfuscated Dynamic Call (obfuscated eval)",
                re.compile(r"""(?:__builtins__|builtins)\s*\[[^\]]+\]|\bgetattr\s*\([^,]+,\s*["'][^"']*(?:ev|al)[^"']*["']"""),
            ),
            (
                "Code Execution Risk (Sink after Base64 decoding)",
                re.compile(r"""(?:base64\.b64decode|b64decode|atob)\s*\([\s\S]{0,500}?\b(?:eval|exec|os\.system|subprocess\.)\s*\("""),
            ),
        )
        for lineno, line in enumerate(lines, start=1):
            for issue, pattern in obfuscation_rules:
                match = pattern.search(line)
                if match:
                    line_issues[(lineno, match.start(), issue)] = issue
        secret_scan_lines = _python_rule_scan_lines(content)
        rule_scan_lines = _python_rule_scan_lines(
            content,
            mask_string_literals=True,
        )

    example_secret_context = _is_example_secret_context(
        filename,
        relative_path,
        include_tests=include_tests,
    )
    if not example_secret_context:
        _apply_known_secrets(
            secret_scan_lines,
            line_issues,
            documents_only=ext in {".md", ".rst"},
        )

    if ext == ".dockerfile":
        _scan_dockerfile(lines, line_issues)
    elif ext == ".py":
        findings, parse_ok = _parse_python(
            content,
            code_flows=code_flows,
            relative_path=relative_path or filename or "",
            custom_sanitizers=custom_sanitizers,
        )
        for lineno, issue in findings:
            if 1 <= lineno <= len(lines) and len(lines[lineno - 1]) > 300:
                token = re.search(
                    r"(?:execute|executemany|os\.system|subprocess\.\w+|open|eval|exec|"
                    r"redirect|render_template_string|send_file|\.md5|\.sha1|"
                    r"delete|update|filter_by)",
                    lines[lineno - 1],
                )
                offset = token.start() if token else 0
                line_issues[(lineno, offset, issue)] = issue
            else:
                line_issues.setdefault(lineno, issue)
        py_rules = [
            r for r in PY_FALLBACK_RULES
            if not (
                parse_ok
                and (
                    "SQL Injection" in r[0]
                    or r[0] == "Dangerous Code / Command Execution"
                )
            )
        ]
        _apply_rules(rule_scan_lines, py_rules, ext, line_issues)
    elif ext in JS_EXTENSIONS:
        _scan_javascript_into(
            lines,
            line_issues,
            suppress_secrets=example_secret_context,
            ext=ext,
        )
        _apply_javascript_extended_rules(content, line_issues)
        _remove_sanitized_javascript_xss_findings(content, line_issues)
    elif ext in C_EXTENSIONS:
        _scan_c_memory(lines, line_issues)
        if ext not in RULE_SCAN_EXCLUDED_EXTENSIONS:
            _apply_rules(lines, RULES_BY_EXT[ext], ext, line_issues)
    elif ext in RULES_BY_EXT:
        if ext not in RULE_SCAN_EXCLUDED_EXTENSIONS:
            _apply_rules(
                lines,
                RULES_BY_EXT[ext],
                ext,
                line_issues,
                skip_comments=ext not in {".html", ".log"},
            )
        if ext == ".log":
            _apply_card_numbers(lines, line_issues)

    if ext in JS_EXTENSIONS or ext == ".php" or ext in C_EXTENSIONS:
        line_issues.update(_tree_sitter_taint_findings(
            content,
            ext,
            code_flows=code_flows,
            relative_path=relative_path or filename or "",
            file_path=file_path,
        ))
        if ext in JS_EXTENSIONS:
            untrusted_redirect_lines = {
                key[0]
                for key, issue in line_issues.items()
                if isinstance(key, tuple)
                and "Open Redirect (Untrusted Redirect Target)" in issue
            }
            untrusted_vm_lines = {
                key[0]
                for key, issue in line_issues.items()
                if isinstance(key, tuple) and "Untrusted vm Input" in issue
            }
            line_issues = {
                key: issue
                for key, issue in line_issues.items()
                if not (
                    issue == "Potential Open Redirect (Unvalidated Redirect)"
                    and (
                        key[0] if isinstance(key, tuple) else key
                    ) in untrusted_redirect_lines
                )
                and not (
                    "Code Execution Risk" in issue
                    and "Untrusted vm Input" not in issue
                    and (key[0] if isinstance(key, tuple) else key)
                    in untrusted_vm_lines
                )
            }
        if ext == ".php":
            safe_command_lines = _php_sanitized_command_lines(content)
            line_issues = {
                key: issue
                for key, issue in line_issues.items()
                if not (
                    (key[0] if isinstance(key, tuple) else key)
                    in safe_command_lines
                    and (
                        "Dangerous Code / Command Execution" in issue
                        or "Command Injection Risk" in issue
                    )
                )
            }

    if ext in JS_EXTENSIONS:
        decoded_to_sink = re.compile(
            r"""(?:atob\s*\(|Buffer\.from\s*\([^)]*base64|base64(?:\.b64decode)?\s*\()[\s\S]{0,500}?(?P<sink>\b(?:eval|Function|exec|execSync|runInNewContext)\s*\()"""
        )
        for match in decoded_to_sink.finditer(content):
            sink_offset = match.start("sink")
            lineno = content.count("\n", 0, sink_offset) + 1
            column = sink_offset - content.rfind("\n", 0, sink_offset) - 1
            issue = "Code Execution Risk (Sink after Base64 decoding)"
            line_issues[(lineno, column, issue)] = issue

    if ext == ".py":
        decoded_to_sink = re.compile(
            r"""(?:base64\.b64decode|b64decode|atob)\s*\([\s\S]{0,500}?(?P<sink>\b(?:eval|exec|os\.system|subprocess\.)\s*\()"""
        )
        for match in decoded_to_sink.finditer(content):
            sink_offset = match.start("sink")
            lineno = content.count("\n", 0, sink_offset) + 1
            column = sink_offset - content.rfind("\n", 0, sink_offset) - 1
            issue = "Code Execution Risk (Sink after Base64 decoding)"
            line_issues[(lineno, column, issue)] = issue

    if (
        ext in {".yml", ".yaml"}
        and filename
        and filename.lower().startswith("docker-compose")
    ):
        _scan_docker_compose(lines, line_issues)

    if not example_secret_context:
        _apply_generic_secrets(
            secret_scan_lines,
            ext,
            line_issues,
            relative_path=relative_path or filename,
        )

    def finding_families(issue: str) -> set[str]:
        lowered = issue.casefold()
        families = set()
        if "sql" in lowered:
            families.add("sql-injection")
        if "xss" in lowered and "ssti" not in lowered:
            families.add("xss")
        if any(term in lowered for term in ("command", "code execution", "eval")):
            families.add("code-execution")
        if "path traversal" in lowered:
            families.add("path-traversal")
        if "ssrf" in lowered:
            families.add("ssrf")
        return families

    if code_flows:
        for tree_key, tree_issue in list(line_issues.items()):
            if "Tree-sitter Taint Flow" not in tree_issue:
                continue
            lineno = tree_key[0] if isinstance(tree_key, tuple) else tree_key
            tree_flow = code_flows.get((lineno, tree_issue))
            if not tree_flow:
                continue
            tree_families = finding_families(tree_issue)
            if not tree_families:
                continue

            matching_regex_keys = []
            for regex_key, regex_issue in line_issues.items():
                if "Tree-sitter Taint Flow" in regex_issue:
                    continue
                regex_lineno = (
                    regex_key[0] if isinstance(regex_key, tuple) else regex_key
                )
                if (
                    regex_lineno == lineno
                    and finding_families(regex_issue) & tree_families
                ):
                    matching_regex_keys.append((regex_key, regex_issue))

            if matching_regex_keys:
                for _, regex_issue in matching_regex_keys:
                    if not code_flows.get((lineno, regex_issue)):
                        code_flows[(lineno, regex_issue)] = [
                            dict(step) for step in tree_flow
                        ]

    return line_issues, parse_ok


# ---------------------------------------------------------------------------
# Binary dosyalar
# ---------------------------------------------------------------------------
def _check_elf_hardening(data: bytes) -> list[str]:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return []
    try:
        is64 = data[4] == 2
        e = "<" if data[5] == 1 else ">"
        e_type = struct.unpack_from(e + "H", data, 16)[0]
        if is64:
            e_phoff = struct.unpack_from(e + "Q", data, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from(e + "HH", data, 54)
        else:
            e_phoff = struct.unpack_from(e + "I", data, 28)[0]
            e_phentsize, e_phnum = struct.unpack_from(e + "HH", data, 42)
    except struct.error:
        return []

    has_relro = False
    nx = None
    for i in range(min(e_phnum, 128)):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(data):
            break
        p_type = struct.unpack_from(e + "I", data, off)[0]
        p_flags = struct.unpack_from(e + "I", data, off + (4 if is64 else 24))[0]
        if p_type == 0x6474E551:      # PT_GNU_STACK
            nx = not (p_flags & 1)
        elif p_type == 0x6474E552:    # PT_GNU_RELRO
            has_relro = True

    issues = []
    if e_type == 2:
        issues.append("PIE disabled (ET_EXEC): ASLR is ineffective; the load address is fixed")
    if nx is False:
        issues.append("Stack is executable (NX/DEP is missing)")
    elif nx is None:
        issues.append("PT_GNU_STACK header is missing (stack is treated as executable)")
    if not has_relro:
        issues.append("RELRO is missing (vulnerable to GOT overwrite attacks)")
    if b"__stack_chk_fail" not in data:
        issues.append("Stack canary is missing (stack buffer overflows are not detected)")
    return issues


def _check_pe_hardening(data: bytes) -> list[str]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return []
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\x00\x00":
            return []
        opt = pe + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic not in (0x10B, 0x20B):
            return []
        chars = struct.unpack_from("<H", data, opt + 70)[0]
    except struct.error:
        return []

    issues = []
    if not chars & 0x0040:
        issues.append("ASLR is disabled (DYNAMIC_BASE is missing)")
    if not chars & 0x0100:
        issues.append("DEP/NX is disabled (NX_COMPAT is missing)")
    if magic == 0x20B and not chars & 0x0020:
        issues.append("64-bit high-entropy ASLR is disabled (HIGH_ENTROPY_VA is missing)")
    if not chars & 0x4000:
        issues.append("Control Flow Guard is disabled (GUARD_CF is missing)")
    return issues


def _scan_binary_file(file_path: Path, rel_path: str) -> list[dict]:
    findings = []
    try:
        if file_path.stat().st_size > MAX_BINARY_BYTES:
            return findings
        data = file_path.read_bytes()
    except OSError:
        return findings

    def add(line, issue, code, context):
        findings.append({
            "file": rel_path,
            "abs_path": str(file_path),
            "line": line,
            "is_binary": True,
            "issue": issue,
            "code": code,
            "context": context,
        })

    entropy = _shannon_entropy_bytes(data)
    strings = _extract_binary_strings(data)

    if entropy >= 7.2:
        sample = "\n".join(strings[:15])
        add(0, f"High-Entropy Binary ({entropy:.2f}/8.0 - Possible Packed/Encrypted Malware)",
            f"Entropy={entropy:.2f}",
            f"File size: {len(data)} bytes | Entropy: {entropy:.2f}\nExample strings:\n{sample}")

    if b"UPX!" in data:
        add(0, "Packed Binary (UPX Signature)", "UPX!",
            "Binary is packed with UPX. Its actual content may be concealed; unpack it (upx -d) and scan again.")

    # Apply hardening checks based on file format.
    hardening = _check_elf_hardening(data) or _check_pe_hardening(data)
    if hardening:
        kind = "ELF" if data[:4] == b"\x7fELF" else "PE"
        add(0, f"[{kind}] Missing Security Hardening ({len(hardening)} checks)",
            "; ".join(hardening),
            f"File: {rel_path}\nMissing protections:\n- " + "\n- ".join(hardening))

    # Imported dangerous functions.
    for label, pattern in (
        ("Insecure Memory Function Imported (buffer overflow risk)", UNSAFE_C_IMPORTS),
        ("Command Execution Function Imported (command injection risk)", CMD_IMPORTS),
        ("Weak Cryptography / Randomness Function Imported", WEAK_CRYPTO_IMPORTS),
    ):
        names = sorted({m.decode("ascii", errors="ignore") for m in pattern.findall(data)})
        if names:
            add(0, f"[Binary Import] {label}", ", ".join(names),
                f"Detected symbols: {', '.join(names)}\nExample strings:\n" + "\n".join(strings[:15]))

    # String-based rules.
    string_rules = {**STATIC_PATTERNS, **BINARY_PATTERNS}
    rule_counts: dict[str, int] = {}
    for idx, s in enumerate(strings):
        hit = None
        for name, pat in KNOWN_SECRET_RULES:
            if pat.search(s):
                hit = name
                break
        if hit is None:
            for rule_name, pattern in string_rules.items():
                if pattern.search(s):
                    hit = rule_name
                    break
        if hit is None:
            continue
        if rule_counts.get(hit, 0) >= 10:
            continue
        rule_counts[hit] = rule_counts.get(hit, 0) + 1
        start = max(0, idx - 4)
        end = min(len(strings), idx + 5)
        add(idx + 1, f"[Binary String] {hit}", s, "\n".join(strings[start:end]))

    return findings


def _scan_apk_file(
    file_path: Path,
    rel_path: str,
    scan_stats: dict,
) -> list[dict]:
    findings = []
    try:
        if file_path.stat().st_size > MAX_BINARY_BYTES:
            scan_stats["skipped_large"].append(rel_path)
            return findings
    except OSError:
        return findings

    if not zipfile.is_zipfile(file_path):
        return findings

    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            entries = {info.filename: info for info in zf.infolist()}
            manifest = entries.get("AndroidManifest.xml")
            dex_entries = [
                info for name, info in entries.items()
                if name.startswith("classes") and name.endswith(".dex")
            ]
            relevant_entries = ([manifest] if manifest else []) + dex_entries
            expanded_size = sum(info.file_size for info in relevant_entries)
            if (
                any(info.file_size > MAX_APK_ENTRY_BYTES for info in relevant_entries)
                or expanded_size > MAX_APK_UNCOMPRESSED_BYTES
            ):
                scan_stats["skipped_large"].append(
                    f"{rel_path} (APK expanded content limit)"
                )
                return findings

            if manifest:
                manifest_strings = _extract_binary_strings(zf.read(manifest), min_len=4)
                found_perms = set()
                for s in manifest_strings:
                    for match in ANDROID_DANGEROUS_PERMISSIONS.findall(s):
                        found_perms.add(match)

                if found_perms:
                    perm_list = sorted(found_perms)
                    findings.append({
                        "file": f"{rel_path} -> AndroidManifest.xml",
                        "abs_path": str(file_path),
                        "line": 1,
                        "is_binary": True,
                        "issue": f"[APK Permission Analysis] Critical Android Permissions ({len(perm_list)})",
                        "code": ", ".join(perm_list),
                        "context": (
                            f"Package: {rel_path}\n"
                            f"Detected dangerous permissions: {', '.join(perm_list)}\n"
                            f"Manifest sample strings:\n" + "\n".join(manifest_strings[:20])
                        ),
                    })

            seen_rules = set()
            all_apk_rules = {
                **ANDROID_MALWARE_PATTERNS,
                **ANDROID_VULN_PATTERNS,
                **STATIC_PATTERNS,
            }

            for dex_info in dex_entries:
                dex_name = dex_info.filename
                dex_strings = _extract_binary_strings(zf.read(dex_info), min_len=4)
                for idx, s in enumerate(dex_strings):
                    hit = None
                    for name, pat in KNOWN_SECRET_RULES:
                        if pat.search(s):
                            hit = name
                            break
                    if hit is None:
                        for rule_name, pattern in all_apk_rules.items():
                            if pattern.search(s):
                                hit = rule_name
                                break
                    if hit is None or hit in seen_rules:
                        continue
                    seen_rules.add(hit)
                    start = max(0, idx - 4)
                    end = min(len(dex_strings), idx + 5)
                    findings.append({
                        "file": f"{rel_path} -> {dex_name}",
                        "abs_path": str(file_path),
                        "line": idx + 1,
                        "is_binary": True,
                        "issue": f"[APK DEX] {hit}",
                        "code": s,
                        "context": "\n".join(dex_strings[start:end]),
                    })
    except (zipfile.BadZipFile, OSError):
        return findings

    return findings


def _enclosing_function_context(content: str, lineno: int) -> str:
    try:
        tree = ast.parse(content)
        functions = [
            node for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.lineno <= lineno <= getattr(node, "end_lineno", node.lineno)
        ]
        if functions:
            function = min(
                functions,
                key=lambda node: getattr(node, "end_lineno", node.lineno) - node.lineno,
            )
            return (ast.get_source_segment(content, function) or ast.unparse(function))[:1500]
    except (SyntaxError, ValueError, RecursionError):
        pass

    lines = content.splitlines()
    if not 1 <= lineno <= len(lines):
        return ""
    candidates = []
    function_patterns = (
        re.compile(r"\bfunction\b|\b(?:async\s+)?(?!if\b|for\b|while\b|switch\b|catch\b)[\w$]+\s*\([^)]*\)\s*\{|(?:const|let|var)\s+[\w$]+\s*=\s*(?:async\s*)?(?:\([^)]*\)|[\w$]+)\s*=>"),
        re.compile(r"\bfunction\s*&?\s*\$?\w+\s*\("),
        re.compile(r"^\s*(?:[\w:*&<>]+\s+)+\w+\s*\([^;]*\)\s*\{"),
    )
    for index in range(lineno - 1, -1, -1):
        if any(pattern.search(lines[index]) for pattern in function_patterns):
            candidates.append(index)
    if not candidates:
        return ""

    start = candidates[0]
    snippet = []
    depth = 0
    opened = False
    for line in lines[start:min(len(lines), start + 80)]:
        snippet.append(line)
        depth += line.count("{") - line.count("}")
        opened = opened or "{" in line
        if opened and depth <= 0:
            break
        if sum(map(len, snippet)) > 1500:
            break
    return "\n".join(snippet)[:1500]


# ---------------------------------------------------------------------------
# Main scanning function.
# ---------------------------------------------------------------------------
def _scan_single_file(
    file_path: Path,
    rel_path: str,
    ext: str,
    project_config: ProjectConfig | None = None,
    external_rules: list[CustomRule] | None = None,
    include_tests: bool = False,
) -> tuple[list[dict], tuple[str, str] | None, dict]:
    """Analyze one file without modifying shared scan state."""
    findings: list[dict] = []
    python_source = None
    stats = {
        "scanned": 0,
        "scanned_by_ext": {},
        "unsupported": {},
        "parse_errors": [],
        "skipped_large": [],
        "capped": [],
        "js_ts_source": None,
    }

    def count_scanned() -> None:
        stats["scanned"] += 1
        stats["scanned_by_ext"][ext] = stats["scanned_by_ext"].get(ext, 0) + 1

    if ext in APK_EXTENSIONS:
        try:
            if file_path.stat().st_size > MAX_BINARY_BYTES:
                stats["skipped_large"].append(rel_path)
                return findings, python_source, stats
        except OSError:
            return findings, python_source, stats
        count_scanned()
        findings.extend(_scan_apk_file(file_path, rel_path, stats))
        return findings, python_source, stats

    if ext in BINARY_EXTENSIONS:
        try:
            if file_path.stat().st_size > MAX_BINARY_BYTES:
                stats["skipped_large"].append(rel_path)
                return findings, python_source, stats
        except OSError:
            return findings, python_source, stats
        count_scanned()
        findings.extend(_scan_binary_file(file_path, rel_path))
        return findings, python_source, stats

    if ext in TEXT_EXTENSIONS:
        try:
            if file_path.stat().st_size > MAX_TEXT_BYTES:
                stats["skipped_large"].append(rel_path)
                return findings, python_source, stats
            content, source_encoding = decode_source_bytes(file_path.read_bytes())
        except OSError:
            return findings, python_source, stats

        count_scanned()
        lines = content.splitlines()
        if ext == ".py":
            python_source = (rel_path, content)
        elif ext in JS_EXTENSIONS:
            stats["js_ts_source"] = (rel_path, content)
        file_code_flows: dict[tuple[int, str], list[dict]] = {}
        line_issues, parse_ok = _scan_text_content(
            content,
            ext,
            file_path.name,
            code_flows=file_code_flows,
            relative_path=rel_path,
            custom_sanitizers=set(project_config.custom_sanitizers)
            if project_config else None,
            file_path=file_path,
            include_tests=include_tests,
        )
        if ext in {".yml", ".yaml"}:
            _scan_kubernetes_manifest(lines, line_issues)
            if _is_github_actions_workflow(file_path):
                _scan_github_actions_workflow(lines, line_issues)
        elif ext == ".tf":
            _scan_terraform_configuration(lines, line_issues)
        if not parse_ok:
            stats["parse_errors"].append(rel_path)

        per_rule: dict[str, int] = {}
        for issue_key in sorted(
            line_issues,
            key=lambda key: (key[0], key[1]) if isinstance(key, tuple) else (key, -1),
        ):
            if isinstance(issue_key, tuple):
                lineno, match_offset, _ = issue_key
            else:
                lineno, match_offset = issue_key, None
            issue = line_issues[issue_key]
            per_rule[issue] = per_rule.get(issue, 0) + 1
            if per_rule[issue] > MAX_FINDINGS_PER_RULE:
                if per_rule[issue] == MAX_FINDINGS_PER_RULE + 1:
                    stats["capped"].append(f"{rel_path}: {issue}")
                continue

            idx = lineno - 1
            if match_offset is not None and len(lines[idx]) > 300:
                start_offset = max(0, match_offset - 250)
                end_offset = min(len(lines[idx]), match_offset + 250)
                code = lines[idx][start_offset:end_offset]
                context = code
            else:
                start = max(0, idx - 6)
                end = min(len(lines), idx + 7)
                code = lines[idx].strip()[:500] if idx < len(lines) else ""
                context = "\n".join(lines[start:end])
            finding = {
                "file": rel_path,
                "abs_path": str(file_path),
                "line": lineno,
                "is_binary": False,
                "issue": issue,
                "code": code,
                "context": context,
                "encoding": source_encoding,
            }
            if (
                "GitHub Actions Workflow Injection" in issue
                or "Insecure Kubernetes Pod Security Context" in issue
            ):
                finding["severity"] = "HIGH"
            code_flow = file_code_flows.get((lineno, issue))
            if code_flow:
                finding["code_flow"] = code_flow
            function_context = _enclosing_function_context(content, lineno)
            if function_context:
                finding["function_context"] = function_context
            findings.append(finding)
        if project_config:
            for rule in project_config.custom_rules:
                pattern = re.compile(rule["pattern"])
                for match_index, match in enumerate(pattern.finditer(content)):
                    if match_index >= MAX_FINDINGS_PER_RULE:
                        break
                    line_number = content.count("\n", 0, match.start()) + 1
                    matched_text = match.group(0)
                    line = lines[line_number - 1] if line_number <= len(lines) else ""
                    findings.append({
                        "file": rel_path,
                        "abs_path": str(file_path),
                        "line": line_number,
                        "is_binary": False,
                        "issue": rule["issue"],
                        "code": (line.strip() or matched_text)[:500],
                        "context": matched_text[:1500],
                        "severity": rule["severity"].upper(),
                        "rule_id": rule["id"],
                    })
        if external_rules:
            findings.extend(
                find_custom_rule_findings(
                    external_rules,
                    content,
                    file_path,
                    rel_path,
                    ext,
                )
            )
        return findings, python_source, stats

    if ext not in IGNORED_NON_CODE:
        key = ext or "(no extension)"
        stats["unsupported"][key] = stats["unsupported"].get(key, 0) + 1
    return findings, python_source, stats


def scan_directory(
    target_path: str,
    use_cache: bool = False,
    baseline_fingerprints: set[str] | None = None,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE,
    workers: int = min(8, os.cpu_count() or 4),
    project_config: ProjectConfig | None = None,
    external_rules: list[CustomRule] | None = None,
    include_tests: bool = False,
) -> list[dict]:
    """Scan text, code, binary, and APK files in a directory and return suspicious findings.

    Note: No findings does not mean the target is clean. Check get_scan_stats()
    for scanned and skipped file types.
    """

    baseline_manager = BaselineManager()

    def filter_baseline(findings: list[dict]) -> list[dict]:
        if baseline_fingerprints is None:
            return findings
        filtered_findings = []
        for finding in findings:
            if baseline_manager.compute_fingerprint(finding) in baseline_fingerprints:
                continue
            filtered_findings.append(finding)
        return filtered_findings

    root = Path(target_path).resolve()
    project_root = root if root.is_dir() else root.parent
    if project_config is None:
        project_config = ProjectConfig.load(project_root)
    if external_rules is None:
        external_rules = load_custom_rules([
            *project_config.rules_file,
            *discover_default_rule_paths(project_root),
        ])

    with SCAN_STATS_LOCK:
        SCAN_STATS.clear()
        SCAN_STATS.update({
            "scanned": 0,
            "scanned_by_ext": {},
            "unsupported": {},
            "parse_errors": [],
            "skipped_large": [],
            "skipped_large_files": 0,
            "skipped_minified_files": 0,
            "capped": [],
            "suppressed_findings": 0,
        })

    if not root.exists():
        raise FileNotFoundError(f"Target path not found: {root}")

    if root.is_file():
        files = [root]
    elif (
        root.is_dir()
        and not include_tests
        and root.name.casefold() in DEFAULT_EXCLUDED_TEST_DIRS
    ):
        files = ()
    elif any(part in IGNORE_DIRS for part in root.parts):
        files = ()
    else:
        def iter_files():
            for directory, dirs, filenames in os.walk(root, topdown=True):
                dirs[:] = [
                    name
                    for name in dirs
                    if name not in IGNORE_DIRS
                    and (
                        include_tests
                        or name.casefold() not in DEFAULT_EXCLUDED_TEST_DIRS
                    )
                ]
                current = Path(directory)
                for filename in filenames:
                    yield current / filename

        files = iter_files()
    file_entries: list[tuple[Path, str, str, int, int]] = []

    for file_path in files:
        if any(part in IGNORE_DIRS for part in file_path.parts):
            continue
        if file_path.name in IGNORE_FILES:
            continue
        if not file_path.is_file():
            continue

        ext = _effective_ext(file_path)
        rel_path = file_path.name if root.is_file() else str(file_path.relative_to(root))
        if root.is_dir() and rel_path.startswith(".secguard/rules/"):
            continue
        if root.is_dir() and not include_tests and _is_default_test_file(rel_path):
            continue
        if project_config.excludes(rel_path):
            continue
        try:
            file_stat = file_path.stat()
        except OSError:
            continue
        file_entries.append(
            (file_path, rel_path, ext, file_stat.st_size, file_stat.st_mtime_ns)
        )

    file_entries.sort(key=lambda item: item[1])
    if max_file_size < 0:
        raise ValueError("max_file_size must be zero or greater")
    if workers < 1:
        raise ValueError("workers must be at least 1")

    scan_entries = []
    skipped_large_paths = []
    skipped_minified_files = 0
    for entry in file_entries:
        file_path, rel_path, ext, size, _mtime_ns = entry
        if _is_skipped_filename(file_path.name, explicit_target=root.is_file()):
            skipped_minified_files += 1
            continue
        if max_file_size and size > max_file_size:
            skipped_large_paths.append(rel_path)
            continue
        if ext in JS_EXTENSIONS | {".css"} and _is_minified_content(file_path):
            skipped_minified_files += 1
            continue
        scan_entries.append(entry)

    with SCAN_STATS_LOCK:
        SCAN_STATS["skipped_large"].extend(skipped_large_paths)
        SCAN_STATS["skipped_large_files"] = len(skipped_large_paths)
        SCAN_STATS["skipped_minified_files"] = skipped_minified_files

    cache = ScanCache(root if root.is_dir() else root.parent) if use_cache else None
    if cache is not None:
        fingerprint_entries = []
        skipped_paths = set(skipped_large_paths)
        scanned_paths = {entry[1] for entry in scan_entries}
        for file_path, rel_path, ext, size, mtime_ns in file_entries:
            digest = None
            max_size = (
                MAX_TEXT_BYTES if ext in TEXT_EXTENSIONS
                else MAX_BINARY_BYTES if ext in BINARY_EXTENSIONS | APK_EXTENSIONS
                else None
            )
            if (
                max_size is not None
                and size <= max_size
                and rel_path not in skipped_paths
                and not _is_skipped_filename(
                    file_path.name,
                    explicit_target=root.is_file(),
                )
                and rel_path in scanned_paths
            ):
                try:
                    digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
                except OSError:
                    pass
            fingerprint_entries.append(
                (rel_path, size, mtime_ns, digest)
            )
        fingerprint = hashlib.sha256(
            json.dumps(
                {
                    "files": fingerprint_entries,
                    "config": {
                        "custom_sanitizers": project_config.custom_sanitizers,
                        "custom_rules": project_config.custom_rules,
                        "external_rules": [
                            rule.cache_record() for rule in external_rules
                        ],
                        "max_file_size": max_file_size,
                        "include_tests": include_tests,
                    },
                    "cross_file_js_taint": 1,
                    "cross_file_php_c_taint": 1,
                    "inline_suppressions": 1,
                    "minified_file_filter": 1,
                    "test_file_filter": 1,
                    "security_rule_set": 2,
                },
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        cached_findings = cache.get_static_findings(fingerprint)
        if isinstance(cached_findings, list):
            cached_stats = cache.get_static_stats(fingerprint)
            if (
                isinstance(cached_stats, dict)
                and isinstance(cached_stats.get("scanned"), int)
                and isinstance(cached_stats.get("scanned_by_ext"), dict)
                and isinstance(cached_stats.get("unsupported"), dict)
                and isinstance(cached_stats.get("skipped_large_files"), int)
                and isinstance(cached_stats.get("skipped_minified_files"), int)
                and isinstance(cached_stats.get("suppressed_findings", 0), int)
                and all(
                    isinstance(cached_stats.get(key), list)
                    for key in ("parse_errors", "skipped_large", "capped")
                )
            ):
                with SCAN_STATS_LOCK:
                    SCAN_STATS.update(cached_stats)
                    SCAN_STATS["suppressed_findings"] = cached_stats.get(
                        "suppressed_findings",
                        sum(bool(item.get("suppressed")) for item in cached_findings),
                    )
            for finding in cached_findings:
                ensure_finding_severity(finding)
            return filter_baseline(cached_findings)

    scan_parameters = inspect.signature(_scan_single_file).parameters.values()
    supports_project_config = any(
        parameter.name == "project_config"
        and parameter.kind is not inspect.Parameter.POSITIONAL_ONLY
        or parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in scan_parameters
    )
    supports_external_rules = any(
        parameter.name == "external_rules"
        and parameter.kind is not inspect.Parameter.POSITIONAL_ONLY
        or parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in scan_parameters
    )
    supports_include_tests = any(
        parameter.name == "include_tests"
        and parameter.kind is not inspect.Parameter.POSITIONAL_ONLY
        or parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in scan_parameters
    )

    def scan_entry(entry):
        options = {}
        if project_config is not None and supports_project_config:
            options["project_config"] = project_config
        if supports_external_rules:
            options["external_rules"] = external_rules
        if supports_include_tests:
            options["include_tests"] = include_tests
        result = _scan_single_file(entry[0], entry[1], entry[2], **options)
        return entry[1], result

    if workers > 1 and len(scan_entries) > 1:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            scanned_entries = list(executor.map(scan_entry, scan_entries))
    else:
        scanned_entries = [scan_entry(entry) for entry in scan_entries]
    scanned_entries.sort(key=lambda item: item[0])

    unfiltered_findings: list[dict] = []
    python_sources: dict[Path, tuple[str, str]] = {}
    js_ts_sources: dict[Path, tuple[str, str]] = {}
    php_c_sources: dict[Path, tuple[str, str]] = {}
    terraform_sources: dict[Path, tuple[str, str]] = {}
    for _, (file_findings, python_source, stats) in scanned_entries:
        unfiltered_findings.extend(file_findings)
        if python_source is not None:
            source_rel_path, content = python_source
            source_path = root / source_rel_path if root.is_dir() else root
            python_sources[source_path] = (source_rel_path, content)
        js_ts_source = stats.get("js_ts_source")
        if js_ts_source is not None:
            source_rel_path, content = js_ts_source
            source_path = root / source_rel_path if root.is_dir() else root
            js_ts_sources[source_path] = (source_rel_path, content)
        with SCAN_STATS_LOCK:
            SCAN_STATS["scanned"] += stats["scanned"]
            for ext, count in stats["scanned_by_ext"].items():
                SCAN_STATS["scanned_by_ext"][ext] = (
                    SCAN_STATS["scanned_by_ext"].get(ext, 0) + count
                )
            for ext, count in stats["unsupported"].items():
                SCAN_STATS["unsupported"][ext] = (
                    SCAN_STATS["unsupported"].get(ext, 0) + count
                )
            for key in ("parse_errors", "skipped_large", "capped"):
                SCAN_STATS[key].extend(stats[key])
            SCAN_STATS["skipped_large_files"] += len(stats["skipped_large"])

    for file_path, rel_path, ext, size, _mtime_ns in scan_entries:
        if (
            (ext != ".php" and ext not in C_EXTENSIONS and ext != ".tf")
            or size > MAX_TEXT_BYTES
        ):
            continue
        try:
            content, _encoding = decode_source_bytes(file_path.read_bytes())
        except OSError:
            continue
        php_c_sources[file_path.resolve()] = (rel_path, content)
        if ext == ".tf":
            terraform_sources[file_path.resolve()] = (rel_path, content)

    unfiltered_findings.extend(
        _cross_file_python_findings(
            root if root.is_dir() else root.parent,
            python_sources,
        )
    )
    js_cross_file_findings = _cross_file_js_taint_findings(
        root if root.is_dir() else root.parent,
        js_ts_sources,
    )
    cross_file_keys = {
        (
            finding.get("file"),
            finding.get("line"),
            finding.get("issue"),
        )
        for finding in js_cross_file_findings
        if finding.get("code_flow")
    }
    if cross_file_keys:
        unfiltered_findings = [
            finding
            for finding in unfiltered_findings
            if (
                finding.get("file"),
                finding.get("line"),
                finding.get("issue"),
            ) not in cross_file_keys
        ]
    unfiltered_findings.extend(js_cross_file_findings)
    php_c_cross_file_findings = _cross_file_php_c_taint_findings(
        root if root.is_dir() else root.parent,
        php_c_sources,
    )
    php_c_cross_file_keys = {
        (
            finding.get("file"),
            finding.get("line"),
        )
        for finding in php_c_cross_file_findings
    }
    if php_c_cross_file_keys:
        unfiltered_findings = [
            finding
            for finding in unfiltered_findings
            if (
                finding.get("file"),
                finding.get("line"),
            ) not in php_c_cross_file_keys
        ]
    unfiltered_findings.extend(php_c_cross_file_findings)
    safe_php_command_sinks = _php_sanitized_command_sink_lines(php_c_sources)
    if safe_php_command_sinks:
        unfiltered_findings = [
            finding for finding in unfiltered_findings
            if not (
                (finding.get("file"), finding.get("line"))
                in safe_php_command_sinks
                and "Dangerous Code / Command Execution" in finding.get("issue", "")
            )
        ]
    unfiltered_findings.extend(_terraform_module_findings(terraform_sources))
    strcpy_findings = {
        (finding.get("file"), finding.get("line"))
        for finding in unfiltered_findings
        if finding.get("issue")
        == "Buffer Overflow Risk (strcpy/strcat/wcscpy)"
    }
    if strcpy_findings:
        unfiltered_findings = [
            finding for finding in unfiltered_findings
            if not (
                finding.get("issue") == "C Buffer Overflow Risk (strcpy)"
                and (finding.get("file"), finding.get("line")) in strcpy_findings
            )
        ]
    unfiltered_findings = sorted(
        unfiltered_findings,
        key=lambda finding: (
            finding.get("file", ""),
            finding.get("line") or 0,
            finding.get("issue", ""),
        ),
    )
    unfiltered_findings = _deduplicate_findings(unfiltered_findings)
    for finding in unfiltered_findings:
        ensure_finding_severity(finding)
    suppressed_count = _mark_suppressed_findings(
        unfiltered_findings,
        max_text_bytes=MAX_TEXT_BYTES,
    )
    with SCAN_STATS_LOCK:
        SCAN_STATS["suppressed_findings"] = suppressed_count
        SCAN_STATS["parse_errors"].sort()
        SCAN_STATS["skipped_large"].sort()
        SCAN_STATS["capped"].sort()
    if cache is not None:
        with SCAN_STATS_LOCK:
            cached_stats = {
                "scanned": SCAN_STATS["scanned"],
                "scanned_by_ext": dict(SCAN_STATS["scanned_by_ext"]),
                "unsupported": dict(SCAN_STATS["unsupported"]),
                "parse_errors": list(SCAN_STATS["parse_errors"]),
                "skipped_large": list(SCAN_STATS["skipped_large"]),
                "skipped_large_files": SCAN_STATS["skipped_large_files"],
                "skipped_minified_files": SCAN_STATS["skipped_minified_files"],
                "capped": list(SCAN_STATS["capped"]),
                "suppressed_findings": SCAN_STATS["suppressed_findings"],
            }
        cache.set_static_findings(
            fingerprint,
            unfiltered_findings,
            stats=cached_stats,
        )
    return filter_baseline(unfiltered_findings)


def filter_findings_by_changed_lines(
    findings: list[dict],
    changed_lines: dict[Path, set[int]],
    scan_root: Path,
) -> list[dict]:
    """Keep findings whose location or code-flow steps touch changed lines."""
    normalized_changes = {
        path.resolve(): lines for path, lines in changed_lines.items()
    }

    def changed_line(path: Path, line: int) -> bool:
        return line in normalized_changes.get(path.resolve(), set())

    filtered = []
    for finding in findings:
        finding_path = Path(finding["abs_path"]).resolve() if finding.get("abs_path") else None
        line = finding.get("line")
        if finding_path is not None and isinstance(line, int) and changed_line(finding_path, line):
            filtered.append(finding)
            continue

        for step in finding.get("code_flow", []):
            step_line = step.get("line")
            step_file = step.get("file")
            if not isinstance(step_line, int) or not step_file:
                continue
            step_path = Path(step_file)
            if step_path.is_absolute():
                candidate = step_path
            elif finding_path is not None and step_file == finding.get("file"):
                candidate = finding_path
            else:
                candidate = scan_root / step_path
            if changed_line(candidate, step_line):
                filtered.append(finding)
                break

    return filtered
