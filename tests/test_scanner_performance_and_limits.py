from concurrent.futures import ThreadPoolExecutor
from time import perf_counter

from secguard import scanner
from secguard.analyzers.js_taint import _tree_sitter_parser


def test_max_file_size_skips_before_scanning_and_updates_stats(tmp_path):
    (tmp_path / "large.py").write_text(
        "eval(user_input)\n" + ("# padding\n" * 20),
        encoding="utf-8",
    )
    (tmp_path / "small.py").write_text("eval(user_input)\n", encoding="utf-8")

    findings = scanner.scan_directory(str(tmp_path), max_file_size=64)

    assert {finding["file"] for finding in findings} == {"small.py"}
    assert scanner.get_scan_stats()["skipped_large_files"] == 1
    assert scanner.get_scan_stats()["skipped_large"] == ["large.py"]

    unbounded_findings = scanner.scan_directory(
        str(tmp_path),
        max_file_size=0,
    )
    assert {finding["file"] for finding in unbounded_findings} == {
        "large.py",
        "small.py",
    }
    assert scanner.get_scan_stats()["skipped_large_files"] == 0


def test_minified_files_are_skipped_but_normal_javascript_is_scanned(tmp_path):
    for filename in (
        "vendor.min.js",
        "vendor.min.mjs",
        "vendor.min.cjs",
        "vendor.min.css",
        "vendor.bundle.js",
        "vendor.chunk.js",
        "source.map",
    ):
        (tmp_path / filename).write_text("eval(user_input);\n", encoding="utf-8")
    (tmp_path / "packed.js").write_text(
        "const payload = '" + ("x" * 2100) + "';\n",
        encoding="utf-8",
    )
    (tmp_path / "app.js").write_text(
        "eval(user_input);\n",
        encoding="utf-8",
    )
    (tmp_path / "styles.css").write_text(
        "a{" + ("color:red;" * 250) + "}\n",
        encoding="utf-8",
    )

    findings = scanner.scan_directory(str(tmp_path))

    assert any(finding["file"] == "app.js" for finding in findings)
    skipped_files = {
        "vendor.min.js",
        "vendor.min.mjs",
        "vendor.min.cjs",
        "vendor.min.css",
        "vendor.bundle.js",
        "vendor.chunk.js",
        "source.map",
        "packed.js",
        "styles.css",
    }
    assert not any(finding["file"] in skipped_files for finding in findings)
    assert scanner.get_scan_stats()["skipped_minified_files"] == len(skipped_files)


def test_worker_counts_produce_identical_multilanguage_findings(tmp_path):
    files = {
        "python/app.py": "import os\nvalue = input()\nos.system(value)\n",
        "javascript/app.js": (
            "const value = req.query.name;\n"
            "eval(value);\n"
        ),
        "typescript/app.ts": (
            "const command: string = process.argv[2];\n"
            "exec(command);\n"
        ),
        "php/app.php": (
            "<?php\n"
            "$command = $_GET['cmd'];\n"
            "shell_exec($command);\n"
        ),
        "c/app.c": (
            "#include <stdlib.h>\n"
            "void run(char *value) { system(value); }\n"
        ),
        "php/helper.php": "<?php\nfunction helper($value) { return $value; }\n",
        "c/helper.c": "void helper(char *value) { (void)value; }\n",
    }
    for relative_path, content in files.items():
        target = tmp_path / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    serial_findings = scanner.scan_directory(str(tmp_path), workers=1)
    parallel_findings = scanner.scan_directory(str(tmp_path), workers=4)

    sort_key = lambda finding: (
        finding.get("file", ""),
        finding.get("line") or 0,
        finding.get("issue", ""),
    )
    assert serial_findings == parallel_findings
    assert serial_findings == sorted(serial_findings, key=sort_key)


def test_tree_sitter_parser_instances_are_not_shared_between_threads():
    extensions = [".js", ".php", ".c"] * 4
    with ThreadPoolExecutor(max_workers=4) as executor:
        parsers = list(executor.map(_tree_sitter_parser, extensions))

    available_parsers = [parser for parser in parsers if parser is not None]
    assert len({id(parser) for parser in available_parsers}) == len(available_parsers)


def test_large_json_scan_completes_under_half_a_second(tmp_path):
    entries = [
        f'  "message_{index}": "A translated sentence for display only"'
        for index in range(2000)
    ]
    target = tmp_path / "translations.json"
    target.write_text("{\n" + ",\n".join(entries) + "\n}\n", encoding="utf-8")

    started = perf_counter()
    findings = scanner.scan_directory(str(target), workers=1)
    elapsed = perf_counter() - started

    assert findings == []
    assert elapsed < 0.5


def test_i18n_json_skips_generic_secrets_but_keeps_known_token_detection(tmp_path):
    i18n = tmp_path / "assets" / "i18n"
    i18n.mkdir(parents=True)
    target = i18n / "en.json"
    target.write_text(
        '{"password_label": "Enter your account password here",\n'
        ' "example": "AKIA1234567890ABCDEF"}\n',
        encoding="utf-8",
    )

    findings = scanner.scan_directory(str(tmp_path), workers=1)

    assert any("AWS Access Key ID" in finding["issue"] for finding in findings)
    assert not any(
        finding["issue"] == "Hardcoded Secret / API Key"
        for finding in findings
    )


def test_secret_and_rule_fast_paths_do_not_compile_regex_at_runtime(monkeypatch):
    compile_calls = []
    original_compile = scanner.re._compile

    def track_compile(pattern, flags):
        compile_calls.append(pattern)
        return original_compile(pattern, flags)

    monkeypatch.setattr(scanner.re, "_compile", track_compile)

    issue = scanner._secret_issue(
        'const api_key = "sk-proj-7F3a9K2mP8vR4xN6cD1qW5zB0hL3jS9u";',
        allow_unquoted=False,
    )
    scanner._uri_issue("postgresql://scanner:password@db.example.test/app")
    scanner._apply_known_secrets(
        ['const key = "AKIA1234567890ABCDEF";'],
        {},
    )
    scanner._apply_generic_secrets(["ordinary application text"], ".py", {})
    line_issues = {}
    scanner._apply_rules(
        ["ordinary application text"],
        scanner.JSON_RULES,
        ".json",
        line_issues,
    )

    assert issue == "Hardcoded Secret / API Key"
    assert compile_calls == []


def test_long_lines_only_run_known_secret_checks_for_token_prefixes():
    line_issues = {}
    scanner._apply_known_secrets(
        ["x" * 2100 + " password=not-a-recognized-token"],
        line_issues,
    )
    assert line_issues == {}

    scanner._apply_known_secrets(
        ["x" * 2100 + " AKIA1234567890ABCDEF"],
        line_issues,
    )
    assert line_issues == {
        1: "AWS Access Key ID (Recognized Secret Format)",
    }

    oversized_rule_line = "x" * 2100 + " eval(user_input)"
    scanner._apply_rules(
        [oversized_rule_line],
        scanner.PY_FALLBACK_RULES,
        ".py",
        line_issues,
    )
    assert len(line_issues) == 1


def test_apply_rules_skips_unmatched_keywords_long_lines_and_data_extensions():
    class TrackingPattern:
        pattern = r"\beval\b"

        def __init__(self):
            self.search_calls = 0

        def search(self, text):
            self.search_calls += 1
            return None

    pattern = TrackingPattern()
    rules = [("test rule", pattern, None)]

    scanner._apply_rules(["ordinary text"], rules, ".py", {})
    assert pattern.search_calls == 0

    scanner._apply_rules(["eval token", "ordinary text"], rules, ".py", {})
    assert pattern.search_calls == 1

    pattern.search_calls = 0
    scanner._apply_rules(["eval " + ("x" * 1500)], rules, ".py", {})
    assert pattern.search_calls == 0

    excluded_extensions = (
        ".json", ".svg", ".css", ".scss", ".less", ".md",
        ".txt", ".csv", ".lock", ".map",
    )
    for ext in excluded_extensions:
        scanner._apply_rules(["eval(user_input)"], rules, ext, {})

    assert pattern.search_calls == 0


def test_mixed_assets_and_code_directory_scans_under_one_second(tmp_path, monkeypatch):
    source_dir = tmp_path / "source"
    assets_dir = tmp_path / "assets"
    ignored_names = (
        "node_modules", ".git", "dist", "build", ".angular", ".next",
        "coverage", "__pycache__", ".venv", "vendor",
    )
    source_dir.mkdir()
    assets_dir.mkdir()

    for index in range(60):
        (source_dir / f"module_{index}.py").write_text(
            "def value():\n    return 1\n",
            encoding="utf-8",
        )
    (source_dir / "app.js").write_text("eval(user_input);\n", encoding="utf-8")

    base64_payload = "A" * 5000
    svg_path = "M 10 10 " + ("L 20 20 " * 400)
    for index in range(20):
        (assets_dir / f"payload_{index}.json").write_text(
            f'{{"payload":"{base64_payload}"}}\n',
            encoding="utf-8",
        )
        (assets_dir / f"vector_{index}.svg").write_text(
            f'<svg><path d="{svg_path}"/></svg>\n',
            encoding="utf-8",
        )
    (assets_dir / "runtime.json").write_text(
        '{"sample":"eval(user_input)"}\n',
        encoding="utf-8",
    )
    (assets_dir / "runtime.css").write_text(
        "/* eval(user_input) */\n",
        encoding="utf-8",
    )
    (assets_dir / "runtime.md").write_text(
        "Example: eval(user_input)\n",
        encoding="utf-8",
    )
    (assets_dir / "runtime.txt").write_text(
        "Example: eval(user_input)\n",
        encoding="utf-8",
    )
    (assets_dir / "runtime.lock").write_text(
        "eval(user_input)\n",
        encoding="utf-8",
    )

    ignored_files = []
    for name in ignored_names:
        ignored_dir = tmp_path / name
        ignored_dir.mkdir()
        ignored_file = ignored_dir / "must_not_stat.py"
        ignored_file.write_text("eval(user_input)\n", encoding="utf-8")
        ignored_files.append(ignored_file)

    original_stat = type(tmp_path).stat

    def reject_ignored_file_stat(path, *args, **kwargs):
        if path in ignored_files:
            raise AssertionError(f"ignored child file was stat'ed: {path}")
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(type(tmp_path), "stat", reject_ignored_file_stat)
    started = perf_counter()
    findings = scanner.scan_directory(str(tmp_path), workers=1)
    elapsed = perf_counter() - started

    assert elapsed < 1.0
    assert any(finding["file"] == "source/app.js" for finding in findings)
    assert not any(
        finding["file"].startswith("assets/")
        for finding in findings
    )
    assert not any(
        finding["file"].endswith("must_not_stat.py")
        for finding in findings
    )


def test_400_javascript_importers_share_cached_cross_file_helper_under_1_5s(
    tmp_path,
):
    features = tmp_path / "src" / "features"
    features.mkdir(parents=True)
    (tmp_path / "src" / "utils.ts").write_text(
        "export function runCode(code: string) {\n"
        "  eval(code);\n"
        "}\n",
        encoding="utf-8",
    )
    for index in range(400):
        (features / f"feature_{index:03}.ts").write_text(
            "import { runCode } from '../utils';\n"
            "export function handler(req: any) {\n"
            "  runCode(req.body.code);\n"
            "}\n",
            encoding="utf-8",
        )

    started = perf_counter()
    findings = scanner.scan_directory(str(tmp_path), workers=4)
    elapsed = perf_counter() - started

    assert elapsed < 1.5
    assert any("Cross-File Data Flow" in item["issue"] for item in findings)
