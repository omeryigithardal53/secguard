import ast
from concurrent.futures import ThreadPoolExecutor
import hashlib
import inspect
import io
import json
import math
import re
import struct
import subprocess
import threading
import tokenize
import zipfile
from pathlib import Path
from secguard.config import BaselineManager, ProjectConfig
from secguard.cache import ScanCache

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
    _terraform_block_end,
    _terraform_brace_delta,
    _terraform_open_ingress_line,
    _terraform_without_comment,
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
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
    ".php", ".html",
    ".txt", ".log", ".md", ".env", ".json",
    ".yml", ".yaml", ".ini", ".conf", ".cfg",
    ".sh", ".ps1", ".bat", ".sql",
    ".dockerfile",
    ".tf",
    ".c", ".h", ".cpp", ".cc", ".hpp",
}
BINARY_EXTENSIONS = {".exe", ".dll", ".bin", ".elf", ".so"}
APK_EXTENSIONS = {".apk"}
IGNORE_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__"}
IGNORE_FILES = {".secguard-cache.json"}
IGNORE_FILES.update({
    ".secguard-baseline.json",
    ".secguard.yml",
    ".secguard.json",
})
DEFAULT_EXCLUDED_TEST_DIRS = {"tests", "__tests__"}

JS_EXTENSIONS = {
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
}
TS_EXTENSIONS = {".ts", ".tsx", ".mts", ".cts"}
C_EXTENSIONS = {".c", ".h", ".cpp", ".cc", ".hpp"}
CONFIG_EXTENSIONS = {".env", ".ini", ".conf", ".cfg", ".yml", ".yaml", ".json"}
# File types that may contain unquoted values (KEY=value, key: value).
UNQUOTED_SECRET_EXTENSIONS = {".env", ".ini", ".conf", ".cfg", ".yml", ".yaml", ".sh", ".bat"}

# File types that are ignored without reporting an unsupported-format warning.
IGNORED_NON_CODE = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".bmp", ".webp", ".pdf",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".pyc", ".pyo", ".lock", ".map",
    ".zip", ".gz", ".tar", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".mp3", ".mp4",
    ".o", ".a", ".class", ".jar", ".whl", ".egg", ".db", ".sqlite", ".sqlite3",
    ".css", ".scss", ".less", ".csv", ".tsv", ".dat", ".pem.pub", ".pub",
}

MAX_TEXT_BYTES = 20 * 1024 * 1024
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
    r"(?i)" + SECRET_NAME + r"""\w*["']?\s*(?::=|=>|[:=])\s*(?P<q>["'`])(?P<val>[^"'`\n]{4,}?)(?P=q)"""
)
SECRET_UNQUOTED = re.compile(
    r"""(?i)(?P<key>[\w.\-]*""" + SECRET_NAME + r"""(?P<suf>\w*))["']?\s*(?::=|[:=])\s*(?P<val>[^\s"'`#;,{}()\[\]<>]{4,})"""
)

URI_PASSWORD = re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://[^:\s'\"/@]+:[^@\s'\"]+@[^\s'\"]+")
URI_PLACEHOLDER = re.compile(r"://[^:\s]+:(?:\$|\{|<|%|\*|x{3,}@)", re.IGNORECASE)

# Secret rule labels are fixed English strings to keep findings language-independent.
KNOWN_SECRET_RULES = [
    ("AWS Access Key ID (Recognized Secret Format)", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub Token (Recognized Secret Format)", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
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
        r"""\b(?:axios|got|fetch|request|superagent|http\.get|https\.get)(?:\.(?:get|post|put|delete|request))?\s*\(\s*req\."""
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




def _is_example_secret_context(filename: str | None, relative_path: str | None) -> bool:
    parts = Path(relative_path or filename or "").parts
    lowered_parts = [part.casefold() for part in parts]
    if any(part in {"test", "tests", "__tests__", "example", "examples"} for part in lowered_parts):
        return True
    name = Path(filename or (parts[-1] if parts else "")).name.casefold()
    return (
        name == "test.js"
        or name == "test.ts"
        or name.startswith(("test_", "test-", "test."))
        or re.search(r"(?:^|[._-])tests?(?:[._-]|$)", name) is not None
        or name.endswith(("_test.js", "_test.ts", ".example", ".example.js", ".example.ts"))
    )


def _secret_issue(line: str, allow_unquoted: bool) -> str | None:
    text = line[:MAX_LINE_LEN]
    for m in SECRET_QUOTED.finditer(text):
        if not _is_placeholder(m.group("val")):
            return "Hardcoded Secret / API Key"
    if allow_unquoted:
        for m in SECRET_UNQUOTED.finditer(text):
            if m.group("suf").lstrip("_-").lower() in SECRET_SUFFIX_IGNORE:
                continue
            if _is_placeholder(m.group("val")):
                continue
            return "Hardcoded Secret / API Key"
    for match in re.finditer(r"""(?P<q>["'`])(?P<val>[A-Za-z0-9_+/=-]{32,})(?P=q)""", text):
        value = match.group("val")
        if not _is_placeholder(value) and _shannon_entropy(value) >= 4.2:
            return "High-Entropy Secret / Token"
    return None


def _uri_issue(line: str) -> str | None:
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
                re.search(r"(?i)(?:pattern|regex|rule)", name)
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


def _apply_known_secrets(lines: list[str], line_issues: dict[int, str]) -> None:
    for idx, line in enumerate(lines):
        lineno = idx + 1
        if _OS_ENVIRON_UPDATE.search(line):
            continue
        text = line[:MAX_LINE_LEN]
        for name, pat in KNOWN_SECRET_RULES:
            match = pat.search(text)
            if match and not _is_placeholder(match.group(0)):
                line_issues.setdefault(lineno, name)
                break


def _apply_generic_secrets(lines: list[str], ext: str, line_issues: dict[int, str]) -> None:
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
















def _git_history_secret_issue(line: str) -> str | None:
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
            issue = _git_history_secret_issue(added_line)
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




def _apply_rules(lines: list[str], rules, ext: str, line_issues: dict[int, str], skip_comments: bool = True) -> None:
    for idx, line in enumerate(lines):
        lineno = idx + 1
        minified_line = len(line) > 300
        if lineno in line_issues and not minified_line:
            continue
        stripped = line.strip()
        if not stripped:
            continue
        if skip_comments and _is_comment(stripped, ext):
            continue
        text = line if minified_line else line[:MAX_LINE_LEN]
        for name, pat, excl in rules:
            matches = list(pat.finditer(text)) if minified_line else []
            if minified_line:
                if excl and excl.search(text):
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
) -> None:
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
                if rule_name == "Hardcoded Secret / API Key" and (
                    suppress_secrets or _is_placeholder(match.group(2))
                ):
                    continue
                line_issues[(lineno, match.start(), rule_name)] = rule_name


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




_TREE_SITTER_SOURCES = re.compile(
    r"""(?:\b(?:req|request)\s*\.\s*(?:query|params|body|GET|POST)|"""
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


def _tree_sitter_parser(ext: str):
    if Parser is None:
        return None
    grammars = {
        **{suffix: tree_sitter_javascript for suffix in JS_EXTENSIONS},
        ".php": tree_sitter_php,
        **{suffix: tree_sitter_c for suffix in C_EXTENSIONS},
    }
    grammar = grammars.get(ext)
    if grammar is None:
        return None
    try:
        language_factory = getattr(grammar, "language", None)
        if ext in TS_EXTENSIONS and tree_sitter_typescript is not None:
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
) -> dict[tuple[int, int, str], str]:
    """Track source-to-sink flows, including summaries for same-file JS helpers."""
    parser = _tree_sitter_parser(ext)
    if parser is None:
        return {}
    tree = parser.parse(content.encode("utf-8", errors="ignore"))
    root = tree.root_node
    tainted: set[str] = set()
    taint_paths: dict[str, list[dict]] = {}
    aliases: dict[str, str] = {}
    findings: dict[tuple[int, int, str], str] = {}
    source_pattern = _TREE_SITTER_SOURCES
    sanitizer_pattern = _TREE_SITTER_SANITIZERS
    is_js = ext in JS_EXTENSIONS
    is_php = ext == ".php"
    is_c = ext in C_EXTENSIONS

    def node_text(node) -> str:
        return content_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")

    content_bytes = content.encode("utf-8", errors="ignore")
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
                issue = None
                if re.search(r"(?:^|\.)(?:eval|Function|exec|execSync|spawnSync|runInNewContext)$", callee_name):
                    issue = "Code Execution Risk (Tree-sitter Taint Flow)"
                elif re.search(r"(?:^|\.)query$", callee_name):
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
    ) -> tuple[list[dict], int] | None:
        if sanitizer_pattern.search(node_text(expression_node)):
            return None
        for call in nodes(expression_node):
            if "call" not in call.type:
                continue
            callee = call.child_by_field_name("function")
            if callee is None:
                continue
            summary = function_summaries.get(node_text(callee).strip())
            if summary is None:
                continue
            call_args = call_arguments(call)
            if summary["return_source_line"] is not None:
                call_line = call.start_point[0] + 1
                return (
                    [
                        flow_step(
                            summary["return_source_line"],
                            "Untrusted data enters the program.",
                        ),
                        flow_step(
                            call_line,
                            f"Untrusted data is returned by same-file helper '{node_text(callee).strip()}'.",
                        ),
                    ],
                    call_line,
                )
            for parameter_index in summary["return_parameters"]:
                if parameter_index >= len(call_args):
                    continue
                argument = call_args[parameter_index]
                argument_text = node_text(argument)
                source_line = summary["source_parameters"].get(
                    parameter_index,
                    source_line_in_node(argument, argument_text),
                )
                if not (
                    source_pattern.search(argument_text)
                    or any(
                        references_variable(argument_text, name)
                        for name in tainted
                    )
                    or parameter_index in summary["source_parameters"]
                ):
                    continue
                flow = taint_path_for_expression(argument_text, source_line)
                flow.append(flow_step(
                    call.start_point[0] + 1,
                    f"Untrusted data is returned by same-file helper '{node_text(callee).strip()}'.",
                ))
                return flow, call.start_point[0] + 1
        return None

    for node in nodes(root):
        node_type = node.type
        if node_type in {"variable_declarator", "init_declarator", "assignment_expression"}:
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
            if re.search(
                r"(?:^|\.)(?:eval|Function|exec|execSync|spawnSync|runInNewContext)$",
                effective_callee,
            ):
                if is_tainted:
                    issue = "Code Execution Risk (Tree-sitter Taint Flow)"
            elif re.search(r"(?:^|\.)query$", effective_callee) and is_tainted:
                issue = "SQL Injection (Tree-sitter Taint Flow)"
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

    example_secret_context = _is_example_secret_context(filename, relative_path)
    if not example_secret_context:
        _apply_known_secrets(secret_scan_lines, line_issues)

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
        )
        _remove_sanitized_javascript_xss_findings(content, line_issues)
    elif ext in C_EXTENSIONS:
        _scan_c_memory(lines, line_issues)
        _apply_rules(lines, RULES_BY_EXT[ext], ext, line_issues)
    elif ext in RULES_BY_EXT:
        _apply_rules(lines, RULES_BY_EXT[ext], ext, line_issues, skip_comments=ext not in {".html", ".log"})
        if ext == ".log":
            _apply_card_numbers(lines, line_issues)

    if ext in JS_EXTENSIONS or ext == ".php" or ext in C_EXTENSIONS:
        line_issues.update(_tree_sitter_taint_findings(
            content,
            ext,
            code_flows=code_flows,
            relative_path=relative_path or filename or "",
        ))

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
        _apply_generic_secrets(secret_scan_lines, ext, line_issues)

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
def _cross_file_js_taint_findings(
    root: Path,
    js_ts_sources: dict[Path, tuple[str, str]],
) -> list[dict]:
    """Report source-to-sink flows through imported JavaScript/TypeScript helpers."""
    parsed = {}
    source_pattern = re.compile(
        r"\b(?:req|request)\s*\.\s*(?:body|query|params|cookies|headers)\b"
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
        if node.type == "assignment_expression":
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

    def sink_kind(callee: str) -> str | None:
        name = callee.strip().rsplit(".", 1)[-1].strip()
        if name in {"exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync"}:
            return "command"
        if name in {"eval", "Function", "runInNewContext", "runInThisContext"}:
            return "code"
        if name in {"query", "execute", "executemany", "raw", "rawQuery"}:
            return "sql"
        if name == "insertAdjacentHTML" or re.search(
            r"\bdocument\s*\.\s*(?:write|writeln)$",
            callee.strip(),
        ):
            return "xss"
        return None

    def issue_name(kind: str) -> str:
        return {
            "command": "Command Injection Risk",
            "code": "Dangerous Code Execution Risk",
            "sql": "SQL Injection Risk",
            "xss": "Cross-Site Scripting (XSS) Risk",
        }[kind]

    for path, (relative_path, content) in js_ts_sources.items():
        ext = path.suffix.lower()
        if ext not in js_extensions:
            continue
        parser = _tree_sitter_parser(ext)
        if parser is None:
            continue
        content_bytes = content.encode("utf-8", errors="ignore")
        tree = parser.parse(content_bytes)
        parsed[path] = {
            "relative": relative_path,
            "content": content,
            "bytes": content_bytes,
            "root": tree.root_node,
        }

    if len(parsed) < 2:
        return []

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
    def resolve_import(path: Path, callee: str):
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
            return None
        return target, local_name, function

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
                    kind = sink_kind(node_text(callee_node, content_bytes))
                    if kind is None:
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
        results.append({
            "file": sink_relative,
            "abs_path": str(sink_path),
            "line": sink_line,
            "is_binary": False,
            "issue": (
                f"{issue_name(kind)} (Cross-File Data Flow: "
                f"{parsed[source_path]['relative']} -> {sink_relative})"
            ),
            "code": sink_code[:500],
            "context": (
                "Cross-file data flow:\n"
                f"Source {parsed[source_path]['relative']}:{source_line}\n"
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
                    variable = node_text(left, content_bytes).strip()
                    if not re.fullmatch(r"[A-Za-z_$][\w$]*", variable):
                        continue
                    expression = node_text(right, content_bytes)
                    if sanitizer_pattern.search(expression):
                        tainted_variables.pop(variable, None)
                        continue
                    source_match = external_source_match(expression)
                    if source_match:
                        tainted_variables[variable] = (
                            router_path,
                            source_location(right, expression, content_bytes),
                        )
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
                    if origin is None:
                        tainted_variables.pop(variable, None)
                    else:
                        tainted_variables[variable] = origin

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
                    kind = sink_kind(call_name)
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
            kind = sink_kind(callee)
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


def _scan_single_file(
    file_path: Path,
    rel_path: str,
    ext: str,
    project_config: ProjectConfig | None = None,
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
        return findings, python_source, stats

    if ext not in IGNORED_NON_CODE:
        key = ext or "(no extension)"
        stats["unsupported"][key] = stats["unsupported"].get(key, 0) + 1
    return findings, python_source, stats


def scan_directory(
    target_path: str,
    use_cache: bool = False,
    baseline_fingerprints: set[str] | None = None,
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
    project_config = ProjectConfig.load(project_root)

    with SCAN_STATS_LOCK:
        SCAN_STATS.clear()
        SCAN_STATS.update({
            "scanned": 0,
            "scanned_by_ext": {},
            "unsupported": {},
            "parse_errors": [],
            "skipped_large": [],
            "capped": [],
            "suppressed_findings": 0,
        })

    if not root.exists():
        raise FileNotFoundError(f"Target path not found: {root}")

    files = [root] if root.is_file() else root.rglob("*")
    scan_test_root = root.is_dir() and root.name in DEFAULT_EXCLUDED_TEST_DIRS
    file_entries: list[tuple[Path, str, str, int, int]] = []

    for file_path in files:
        if any(part in IGNORE_DIRS for part in file_path.parts):
            continue
        if file_path.name in IGNORE_FILES:
            continue
        if root.is_dir() and not scan_test_root:
            relative_parts = file_path.relative_to(root).parts
            if any(
                part in DEFAULT_EXCLUDED_TEST_DIRS
                for part in relative_parts[:-1]
            ):
                continue

        if not file_path.is_file():
            continue

        ext = _effective_ext(file_path)
        rel_path = file_path.name if root.is_file() else str(file_path.relative_to(root))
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
    cache = ScanCache(root if root.is_dir() else root.parent) if use_cache else None
    if cache is not None:
        fingerprint_entries = []
        for file_path, rel_path, ext, size, mtime_ns in file_entries:
            digest = None
            max_size = (
                MAX_TEXT_BYTES if ext in TEXT_EXTENSIONS
                else MAX_BINARY_BYTES if ext in BINARY_EXTENSIONS | APK_EXTENSIONS
                else None
            )
            if max_size is not None and size <= max_size:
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
                    },
                    "cross_file_js_taint": 1,
                    "cross_file_php_c_taint": 1,
                    "inline_suppressions": 1,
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
            return filter_baseline(cached_findings)

    scan_parameters = inspect.signature(_scan_single_file).parameters.values()
    supports_project_config = any(
        parameter.name == "project_config"
        and parameter.kind is not inspect.Parameter.POSITIONAL_ONLY
        or parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in scan_parameters
    )

    def scan_entry(entry):
        if project_config is not None and supports_project_config:
            result = _scan_single_file(
                entry[0], entry[1], entry[2], project_config=project_config
            )
        else:
            result = _scan_single_file(entry[0], entry[1], entry[2])
        return entry[1], result

    if len(file_entries) > 1:
        with ThreadPoolExecutor() as executor:
            scanned_entries = list(executor.map(scan_entry, file_entries))
    else:
        scanned_entries = [scan_entry(entry) for entry in file_entries]
    scanned_entries.sort(key=lambda item: item[0])

    unfiltered_findings: list[dict] = []
    python_sources: dict[Path, tuple[str, str]] = {}
    js_ts_sources: dict[Path, tuple[str, str]] = {}
    php_c_sources: dict[Path, tuple[str, str]] = {}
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

    for file_path, rel_path, ext, size, _mtime_ns in file_entries:
        if (ext != ".php" and ext not in C_EXTENSIONS) or size > MAX_TEXT_BYTES:
            continue
        try:
            content, _encoding = decode_source_bytes(file_path.read_bytes())
        except OSError:
            continue
        php_c_sources[file_path.resolve()] = (rel_path, content)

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
    unfiltered_findings = sorted(
        unfiltered_findings,
        key=lambda finding: (
            finding.get("file", ""),
            finding.get("line", 0),
            finding.get("issue", ""),
            finding.get("code", ""),
        ),
    )
    unfiltered_findings = _deduplicate_findings(unfiltered_findings)
    suppressed_count = _mark_suppressed_findings(
        unfiltered_findings,
        max_text_bytes=MAX_TEXT_BYTES,
    )
    with SCAN_STATS_LOCK:
        SCAN_STATS["suppressed_findings"] = suppressed_count
    if cache is not None:
        with SCAN_STATS_LOCK:
            cached_stats = {
                "scanned": SCAN_STATS["scanned"],
                "scanned_by_ext": dict(SCAN_STATS["scanned_by_ext"]),
                "unsupported": dict(SCAN_STATS["unsupported"]),
                "parse_errors": list(SCAN_STATS["parse_errors"]),
                "skipped_large": list(SCAN_STATS["skipped_large"]),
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
