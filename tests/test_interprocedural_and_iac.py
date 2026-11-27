from pathlib import Path

import pytest

from secguard import scanner


def _issues(path: Path) -> list[dict]:
    return scanner.scan_directory(str(path))


def test_taint_summary_reports_call_site_through_helper_chain():
    source = """
def handler():
    value = request.args.get("query")
    forward_query(value)

def forward_query(query):
    execute_query(query)

def execute_query(sql):
    cursor.execute(sql)
"""

    findings = scanner._scan_python_ast(source)

    assert any(
        line == 4
        and "SQL Injection" in issue
        and "Fonksiyonlar Arası Taint Akışı: forward_query" in issue
        for line, issue in findings
    )


def test_safe_parameterized_helper_does_not_create_interprocedural_finding():
    source = """
def execute_query(sql):
    cursor.execute("SELECT * FROM users WHERE id = ?", (sql,))

def handler():
    value = request.args.get("id")
    execute_query(value)
"""

    findings = scanner._scan_python_ast(source)

    assert not any("Injection" in issue or "Fonksiyonlar Arası" in issue for _, issue in findings)


def test_summary_tracks_each_parameter_that_reaches_the_sink():
    source = """
def unsafe_query(prefix, value):
    cursor.execute("SELECT " + prefix + value)

def handler():
    user_value = input()
    unsafe_query("constant", user_value)
"""

    findings = scanner._scan_python_ast(source)

    assert any(
        "SQL Injection" in issue and "Fonksiyonlar Arası Taint Akışı" in issue
        for _, issue in findings
    )


@pytest.mark.parametrize(
    ("sink_expression", "issue_fragment"),
    [
        ("os.system(value)", "Command Injection"),
        ("subprocess.run(value, shell=True)", "Command Injection"),
        ("open(value)", "Path Traversal"),
        ("requests.get(value)", "SSRF"),
    ],
)
def test_summaries_cover_command_path_and_http_sinks(sink_expression, issue_fragment):
    source = f"""
def unsafe(value):
    {sink_expression}

def handler():
    raw = input()
    unsafe(value=raw)
"""

    findings = scanner._scan_python_ast(source)

    assert any(
        issue_fragment in issue and "Fonksiyonlar Arası Taint Akışı" in issue
        for _, issue in findings
    )


def test_dockerfile_reports_risky_directives(tmp_path):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        "\n".join(
            [
                "FROM python:latest",
                "ENV PASSWORD=plaintext",
                "ARG API_TOKEN=hardcoded-token",
                "RUN curl https://example.test/install.sh | bash",
                "USER root",
            ]
        ),
        encoding="utf-8",
    )

    issues = [finding["issue"] for finding in _issues(dockerfile)]

    assert any(":latest" in issue for issue in issues)
    assert any("ENV/ARG" in issue for issue in issues)
    assert any("curl/wget" in issue for issue in issues)
    assert any("root" in issue for issue in issues)


def test_dockerfile_without_user_defaults_to_root(tmp_path):
    dockerfile = tmp_path / "Dockerfile.prod"
    dockerfile.write_text("FROM python:latest\nCMD [\"python\"]\n", encoding="utf-8")

    issues = [finding["issue"] for finding in _issues(dockerfile)]

    assert any("USER yönergesi yok" in issue for issue in issues)
    assert any(":latest" in issue for issue in issues)


def test_dockerfile_pinned_image_and_referenced_secrets_are_not_flagged(tmp_path):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        "\n".join(
            [
                "FROM python:3.12-slim@sha256:123456",
                "ARG PASSWORD",
                "ENV API_TOKEN=${API_TOKEN}",
                "USER app",
                "RUN curl https://example.test/install.sh -o /tmp/install.sh",
            ]
        ),
        encoding="utf-8",
    )

    issues = [finding["issue"] for finding in _issues(dockerfile)]

    assert not any(issue.startswith("Dockerfile:") for issue in issues)


def test_docker_compose_reports_privilege_host_network_secrets_and_mounts(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  app:
    privileged: true
    network_mode: host
    environment:
      DB_PASSWORD: plaintext
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /etc:/host/etc:ro
      - /:/host
""",
        encoding="utf-8",
    )

    issues = [finding["issue"] for finding in _issues(compose)]

    assert any("privileged: true" in issue for issue in issues)
    assert any("network_mode: host" in issue for issue in issues)
    assert any("düz metin" in issue for issue in issues)
    assert sum("hassas host dizini" in issue for issue in issues) == 3


def test_compose_safe_values_and_non_compose_yaml_are_not_flagged(tmp_path):
    compose = tmp_path / "docker-compose.dev.yaml"
    compose.write_text(
        """
services:
  app:
    privileged: false
    network_mode: bridge
    environment:
      DB_PASSWORD: ${DB_PASSWORD}
    volumes:
      - ./data:/data
""",
        encoding="utf-8",
    )
    ordinary_yaml = tmp_path / "settings.yaml"
    ordinary_yaml.write_text(
        "privileged: true\nnetwork_mode: host\n",
        encoding="utf-8",
    )

    findings = _issues(tmp_path)

    assert not any(
        finding["issue"].startswith("Docker Compose:")
        for finding in findings
    )
