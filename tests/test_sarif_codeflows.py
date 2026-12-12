import json

from secguard.reporter import render_sarif_report
from secguard.scanner import scan_directory


def test_python_taint_code_flow_and_sarif_thread_flow(tmp_path):
    target = tmp_path / "tainted.py"
    target.write_text(
        "import os\n"
        "\n"
        "def handler():\n"
        "    user_input = input()\n"
        "    command = user_input\n"
        "    os.system(command)\n"
    )

    findings = scan_directory(str(target))
    finding = next(
        item for item in findings
        if item["issue"].startswith("Command Injection Risk")
    )

    assert [
        (step["file"], step["line"])
        for step in finding["code_flow"]
    ] == [
        ("tainted.py", 4),
        ("tainted.py", 5),
        ("tainted.py", 6),
    ]
    assert [step["code"] for step in finding["code_flow"]] == [
        "user_input = input()",
        "command = user_input",
        "os.system(command)",
    ]

    result = json.loads(render_sarif_report([finding]))["runs"][0]["results"][0]
    locations = result["codeFlows"][0]["threadFlows"][0]["locations"]

    assert len(locations) == 3
    assert [
        (
            location["location"]["physicalLocation"]["artifactLocation"]["uri"],
            location["location"]["physicalLocation"]["region"]["startLine"],
            location["location"]["message"]["text"],
        )
        for location in locations
    ] == [
        ("tainted.py", 4, "Untrusted data enters the program."),
        ("tainted.py", 5, "Untrusted data is assigned to 'command'."),
        (
            "tainted.py",
            6,
            "Untrusted data reaches a security-sensitive sink.",
        ),
    ]


def test_interprocedural_taint_flow_ends_at_the_internal_sink(tmp_path):
    target = tmp_path / "wrapped.py"
    target.write_text(
        "import os\n"
        "\n"
        "def execute(command):\n"
        "    os.system(command)\n"
        "\n"
        "def handler():\n"
        "    value = input()\n"
        "    execute(value)\n"
    )

    findings = scan_directory(str(target))
    finding = next(
        item for item in findings
        if "Interprocedural Taint Flow" in item["issue"]
    )

    assert [
        (step["line"], step["message"])
        for step in finding["code_flow"]
    ] == [
        (7, "Untrusted data enters the program."),
        (8, "Untrusted data is passed to 'execute'."),
        (4, "Untrusted data reaches a security-sensitive sink."),
    ]


def test_intra_class_taint_flow_includes_attribute_transfer(tmp_path):
    target = tmp_path / "class_flow.py"
    target.write_text(
        "import os\n"
        "\n"
        "class Runner:\n"
        "    def __init__(self):\n"
        "        self.command = input()\n"
        "\n"
        "    def run(self):\n"
        "        os.system(self.command)\n"
    )

    finding = next(
        item for item in scan_directory(str(target))
        if "Intra-Class Data Flow" in item["issue"]
    )

    assert [
        (step["line"], step["message"])
        for step in finding["code_flow"]
    ] == [
        (5, "Untrusted data enters the program."),
        (5, "Untrusted data is stored in a class attribute."),
        (8, "Untrusted data reaches a security-sensitive sink."),
    ]


def test_cross_file_taint_flow_and_static_sarif_result(tmp_path):
    (tmp_path / "app.py").write_text(
        "from sink import execute\n"
        "\n"
        "def handler():\n"
        "    user_input = input()\n"
        "    execute(user_input)\n"
    )
    (tmp_path / "sink.py").write_text(
        "import os\n"
        "\n"
        "def execute(command):\n"
        "    os.system(command)\n"
    )

    findings = scan_directory(str(tmp_path))
    finding = next(
        item for item in findings
        if "Cross-File Data Flow" in item["issue"]
    )

    assert [
        (step["file"], step["line"])
        for step in finding["code_flow"]
    ] == [
        ("app.py", 4),
        ("app.py", 5),
        ("sink.py", 4),
    ]

    sarif = json.loads(render_sarif_report([{**finding, "cwe": "CWE-78"}]))
    run = sarif["runs"][0]
    result = run["results"][0]
    assert result["ruleId"] in {
        rule["id"] for rule in run["tool"]["driver"]["rules"]
    }
    code_flow = result["codeFlows"][0]
    thread_flow = code_flow["threadFlows"][0]
    locations = thread_flow["locations"]
    assert [
        (
            location["location"]["physicalLocation"]["artifactLocation"]["uri"],
            location["location"]["physicalLocation"]["region"]["startLine"],
            location["location"]["message"]["text"],
        )
        for location in locations
    ] == [
        ("app.py", 4, "Untrusted data enters the program."),
        (
            "app.py",
            5,
            "Untrusted data is passed to a function that propagates it.",
        ),
        ("sink.py", 4, "Untrusted data reaches a security-sensitive sink."),
    ]
    rule = next(rule for rule in run["tool"]["driver"]["rules"] if rule["id"] == result["ruleId"])
    assert "external/cwe/cwe-78" in rule["properties"]["tags"]
    assert result["properties"]["cwe"] == "CWE-78"

    static_result = json.loads(render_sarif_report([{
        "file": "settings.py",
        "line": 2,
        "issue": "Hardcoded Secret",
        "severity": "HIGH",
        "explanation": "A secret is hardcoded.",
    }]))["runs"][0]["results"][0]
    assert "codeFlows" not in static_result


def test_sarif_converts_call_chain_when_code_flow_is_missing():
    result = json.loads(render_sarif_report([{
        "file": "src/sink.py",
        "line": 9,
        "issue": "Command Injection Risk",
        "severity": "HIGH",
        "call_chain": "src/source.py:2 -> src/sink.py:9 (execute(command))",
    }]))["runs"][0]["results"][0]

    locations = result["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [
        (
            item["location"]["physicalLocation"]["artifactLocation"]["uri"],
            item["location"]["physicalLocation"]["region"]["startLine"],
        )
        for item in locations
    ] == [("src/source.py", 2), ("src/sink.py", 9)]
    assert all(item["location"]["message"]["text"] for item in locations)
