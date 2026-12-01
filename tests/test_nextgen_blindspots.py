from secguard.scanner import scan_directory


def test_github_actions_direct_expression_is_reported_but_env_indirection_is_not(
    tmp_path,
):
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "unsafe.yml").write_text(
        "name: unsafe\n"
        "jobs:\n"
        "  build:\n"
        "    steps:\n"
        "      - name: Run title\n"
        '        run: echo "${{ github.event.issue.title }}"\n',
        encoding="utf-8",
    )
    (workflows / "safe.yaml").write_text(
        "name: safe\n"
        "jobs:\n"
        "  build:\n"
        "    steps:\n"
        "      - name: Run title\n"
        "        env:\n"
        "          ISSUE_TITLE: ${{ github.event.issue.title }}\n"
        '        run: echo "$ISSUE_TITLE"\n',
        encoding="utf-8",
    )

    findings = scan_directory(str(tmp_path))
    workflow_findings = [
        finding for finding in findings
        if finding["issue"] == "GitHub Actions Workflow Injection"
    ]

    assert len(workflow_findings) == 1
    assert workflow_findings[0]["file"] == ".github/workflows/unsafe.yml"
    assert workflow_findings[0]["severity"] == "HIGH"
    assert workflow_findings[0]["issue"].isascii()


def test_github_actions_multiline_run_expression_is_reported(tmp_path):
    workflow = tmp_path / ".github" / "workflows" / "comment.yaml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "jobs:\n"
        "  comment:\n"
        "    steps:\n"
        "      - name: Use comment body\n"
        "        run: |\n"
        '          echo "${{ github.event.comment.body }}"\n',
        encoding="utf-8",
    )

    findings = scan_directory(str(tmp_path))

    assert any(
        finding["issue"] == "GitHub Actions Workflow Injection"
        and finding["severity"] == "HIGH"
        for finding in findings
    )


def test_insecure_kubernetes_pod_security_settings_are_reported(tmp_path):
    manifest = tmp_path / "deployment.yaml"
    manifest.write_text(
        "apiVersion: v1\n"
        "kind: Pod\n"
        "metadata:\n"
        "  name: insecure\n"
        "spec:\n"
        "  hostNetwork: true\n"
        "  containers:\n"
        "    - name: app\n"
        "      image: example/app:1\n"
        "      securityContext:\n"
        "        privileged: true\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(tmp_path))
    security_findings = [
        finding for finding in findings
        if finding["issue"] == "Insecure Kubernetes Pod Security Context"
    ]

    assert len(security_findings) == 2
    assert {finding["code"] for finding in security_findings} == {
        "hostNetwork: true",
        "privileged: true",
    }
    assert all(finding["severity"] == "HIGH" for finding in security_findings)
    assert all(finding["issue"].isascii() for finding in security_findings)


def test_pre_commit_hook_has_valid_secguard_configuration():
    from pathlib import Path

    hook_file = Path(__file__).resolve().parents[1] / ".pre-commit-hooks.yaml"
    assert hook_file.read_text(encoding="utf-8") == (
        "- id: secguard\n"
        "  name: SecGuard SAST Scan\n"
        "  entry: secguard scan --diff --no-ai --no-deps\n"
        "  language: python\n"
        "  pass_filenames: false\n"
    )
