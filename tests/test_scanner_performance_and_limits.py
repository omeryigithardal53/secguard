from concurrent.futures import ThreadPoolExecutor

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
